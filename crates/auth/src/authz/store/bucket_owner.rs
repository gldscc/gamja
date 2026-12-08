//! Identity-checked, two-phase persistent S3 bucket ownership lifecycle in `AuthzStore`.

use super::{AuthzStore, bucket_owner_s3_key, condition_for, decode_json, encode_json};
use crate::{
    authz::types::{BucketOwnerRecord, BucketOwnerState},
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate},
    table_store::{AuthRecordMutation, RecordCondition},
};
use contracts::{authz::validate_namespace, validation::validate_bucket_name};
use model::{ChunkId, Error, Result, time::now_secs};

impl AuthzStore {
    /// Phase 1 of `CreateBucket`: reserve ownership with a monotonic `generation` BEFORE
    /// publishing the bucket in the catalog.
    ///
    /// When `live_bucket_id` is `None` (confirmed absent from the catalog), any leftover record
    /// from an interrupted create or delete is safely superseded with `generation + 1`.
    pub fn reserve_bucket_owner(
        &self,
        bucket: &str,
        owner_namespace: &str,
        live_bucket_id: Option<&str>,
    ) -> Result<BucketOwnerRecord> {
        validate_bucket_name(bucket)?;
        validate_namespace(owner_namespace)?;
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner reserve CAS contention",
            || {
                let existing =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?;
                let (generation, condition) = match existing {
                    Some((rec, raw)) => {
                        if let Some(live_id) = live_bucket_id
                            && rec.state == BucketOwnerState::Active
                            && rec.bucket_id.as_deref() == Some(live_id)
                        {
                            return Err(Error::Conflict("bucket already exists".into()));
                        }
                        let next_gen = rec.generation.saturating_add(1).max(1);
                        (next_gen, condition_for(Some(&raw)))
                    }
                    None => (1, RecordCondition::Missing),
                };
                let record = BucketOwnerRecord {
                    bucket: bucket.to_owned(),
                    owner_namespace: owner_namespace.to_owned(),
                    bucket_id: None,
                    generation,
                    state: BucketOwnerState::Creating,
                    created_at: now_secs(),
                };
                let encoded = encode_json(&record)?;
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::put(key.clone(), condition, encoded)],
                    output: record,
                })
            },
        )
    }

    /// Phase 2 of `CreateBucket`: bind a reserved `Creating` ownership record to the published
    /// catalog `bucket_id` and transition it to `Active`. Fails with `Error::Conflict` if the
    /// reservation was superseded by a newer generation.
    pub fn activate_bucket_owner(
        &self,
        bucket: &str,
        generation: u64,
        bucket_id: &str,
    ) -> Result<BucketOwnerRecord> {
        validate_bucket_name(bucket)?;
        if bucket_id.is_empty() {
            return Err(Error::InvalidArgument("bucket_id must not be empty".into()));
        }
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner activate CAS contention",
            || {
                let Some((mut rec, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Err(Error::Conflict(
                        "bucket ownership reservation missing during activation".into(),
                    ));
                };
                if rec.generation != generation || rec.state != BucketOwnerState::Creating {
                    return Err(Error::Conflict(
                        "bucket ownership reservation superseded during activation".into(),
                    ));
                }
                rec.bucket_id = Some(bucket_id.to_owned());
                rec.state = BucketOwnerState::Active;
                let encoded = encode_json(&rec)?;
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::put(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        encoded,
                    )],
                    output: rec,
                })
            },
        )
    }

    /// Roll back an uncommitted `Creating` reservation for `generation`. No-op if superseded.
    pub fn abort_bucket_owner_create(&self, bucket: &str, generation: u64) -> Result<()> {
        validate_bucket_name(bucket)?;
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner abort CAS contention",
            || {
                let Some((rec, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Ok(CasStep::Done(()));
                };
                if rec.generation != generation || rec.state != BucketOwnerState::Creating {
                    return Ok(CasStep::Done(()));
                }
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::delete(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                    )],
                    output: (),
                })
            },
        )
    }

    /// Phase 1 of `DeleteBucket`: mark the ownership record for `bucket_id` as `Deleting` BEFORE
    /// removing the bucket from the catalog, immediately failing closed any new lookups.
    ///
    /// Returns `Some(generation)` when a matching record was marked `Deleting`, or `None` if no
    /// record belongs to `bucket_id`.
    pub fn mark_bucket_owner_deleting(&self, bucket: &str, bucket_id: &str) -> Result<Option<u64>> {
        validate_bucket_name(bucket)?;
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner mark-deleting CAS contention",
            || {
                let Some((mut rec, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Ok(CasStep::Done(None));
                };
                let matches_instance = rec.bucket_id.as_deref() == Some(bucket_id)
                    || (rec.state == BucketOwnerState::Creating && rec.bucket_id.is_none());
                if !matches_instance {
                    return Ok(CasStep::Done(None));
                }
                if rec.state == BucketOwnerState::Deleting {
                    return Ok(CasStep::Done(Some(rec.generation)));
                }
                rec.bucket_id = Some(bucket_id.to_owned());
                rec.state = BucketOwnerState::Deleting;
                let generation = rec.generation;
                let encoded = encode_json(&rec)?;
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::put(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        encoded,
                    )],
                    output: Some(generation),
                })
            },
        )
    }

    /// Roll back `mark_bucket_owner_deleting` if catalog `dir.delete` fails (e.g. `BucketNotEmpty`).
    pub fn restore_bucket_owner_active(
        &self,
        bucket: &str,
        bucket_id: &str,
        generation: u64,
    ) -> Result<()> {
        validate_bucket_name(bucket)?;
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner restore CAS contention",
            || {
                let Some((mut rec, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Ok(CasStep::Done(()));
                };
                if rec.state != BucketOwnerState::Deleting
                    || rec.generation != generation
                    || rec.bucket_id.as_deref() != Some(bucket_id)
                {
                    return Ok(CasStep::Done(()));
                }
                rec.state = BucketOwnerState::Active;
                let encoded = encode_json(&rec)?;
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::put(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        encoded,
                    )],
                    output: (),
                })
            },
        )
    }

    /// Phase 3 of `DeleteBucket`: remove the `Deleting` ownership record ONLY if its
    /// `(bucket_id, generation)` still matches, so a slow delete racing a same-name recreation can
    /// never remove or clobber the recreated bucket's owner record.
    pub fn finalize_delete_bucket_owner(
        &self,
        bucket: &str,
        bucket_id: &str,
        generation: u64,
    ) -> Result<()> {
        validate_bucket_name(bucket)?;
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner finalize-delete CAS contention",
            || {
                let Some((rec, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Ok(CasStep::Done(()));
                };
                if rec.state != BucketOwnerState::Deleting
                    || rec.generation != generation
                    || rec.bucket_id.as_deref() != Some(bucket_id)
                {
                    return Ok(CasStep::Done(()));
                }
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::delete(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                    )],
                    output: (),
                })
            },
        )
    }

    /// Convenience helper for recording an active bucket ownership entry for a known `bucket_id`.
    pub fn record_bucket_owner(
        &self,
        bucket: &str,
        owner_namespace: &str,
        bucket_id: &str,
    ) -> Result<BucketOwnerRecord> {
        let reserved = self.reserve_bucket_owner(bucket, owner_namespace, None)?;
        self.activate_bucket_owner(bucket, reserved.generation, bucket_id)
    }

    /// Load active persistent S3 bucket ownership. Fails closed (`None`) when no record exists or
    /// when the bucket is in `Creating` or `Deleting` state.
    pub fn get_bucket_owner(&self, bucket: &str) -> Result<Option<BucketOwnerRecord>> {
        validate_bucket_name(bucket)?;
        let record = self
            .resources
            .load(&bucket_owner_s3_key(bucket))?
            .map(|raw| decode_json::<BucketOwnerRecord>(&raw))
            .transpose()?;
        Ok(record.filter(|rec| rec.state == BucketOwnerState::Active && rec.bucket_id.is_some()))
    }
}
