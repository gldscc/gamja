//! Identity-checked, leased two-phase persistent S3 bucket ownership lifecycle in `AuthzStore`.

use super::{AuthzStore, bucket_owner_s3_key, condition_for, decode_json, encode_json};
use crate::{
    authz::types::{BucketOwnerRecord, BucketOwnerState},
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate},
    table_store::{AuthRecordMutation, RecordCondition},
};
use contracts::{authz::validate_namespace, validation::validate_bucket_name};
use model::{
    ChunkId, Error, Result,
    time::{now_ms, now_secs},
};

/// Default lease duration (ms) protecting an in-flight `Creating` or `Deleting` transition from
/// being superseded by a concurrent request.
pub const DEFAULT_BUCKET_OWNER_LEASE_MS: u64 = 30_000;

impl AuthzStore {
    /// Phase 1 of `CreateBucket`: reserve ownership with a monotonic `generation` and lease
    /// BEFORE publishing the bucket in the catalog.
    pub fn reserve_bucket_owner(
        &self,
        bucket: &str,
        owner_namespace: &str,
        live_bucket_id: Option<&str>,
    ) -> Result<BucketOwnerRecord> {
        self.reserve_bucket_owner_at(
            bucket,
            owner_namespace,
            live_bucket_id,
            now_ms(),
            DEFAULT_BUCKET_OWNER_LEASE_MS,
        )
    }

    /// Time-parameterized [`Self::reserve_bucket_owner`] for deterministic lease tests.
    ///
    /// Rejects with `Error::Conflict` if an in-flight `Creating` reservation has an unexpired
    /// lease, so concurrent creates cannot supersede each other based on an earlier absence check.
    /// Once a `Creating` lease expires (abandoned create) or when the bucket is absent after a
    /// delete, a new reservation supersedes it with `generation + 1`.
    pub fn reserve_bucket_owner_at(
        &self,
        bucket: &str,
        owner_namespace: &str,
        live_bucket_id: Option<&str>,
        current_ms: u64,
        lease_ms: u64,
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
                let (generation, attempt_id, condition) = match existing {
                    Some((rec, raw)) => {
                        if let Some(live_id) = live_bucket_id
                            && rec.state == BucketOwnerState::Active
                            && rec.bucket_id.as_deref() == Some(live_id)
                        {
                            return Err(Error::Conflict("bucket already exists".into()));
                        }
                        if rec.state == BucketOwnerState::Creating
                            && rec.lease_expires_at_ms.is_some_and(|exp| current_ms < exp)
                        {
                            return Err(Error::Conflict(
                                "bucket creation is already in progress".into(),
                            ));
                        }
                        let next_gen = rec.generation.saturating_add(1).max(1);
                        let next_attempt = rec.attempt_id.unwrap_or(0).saturating_add(1).max(1);
                        (next_gen, next_attempt, condition_for(Some(&raw)))
                    }
                    None => (1, 1, RecordCondition::Missing),
                };
                let record = BucketOwnerRecord {
                    bucket: bucket.to_owned(),
                    owner_namespace: owner_namespace.to_owned(),
                    bucket_id: None,
                    generation,
                    state: BucketOwnerState::Creating,
                    attempt_id: Some(attempt_id),
                    lease_expires_at_ms: Some(current_ms.saturating_add(lease_ms)),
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
    /// catalog `bucket_id` and transition it to `Active`. Idempotent if already healed to `Active`
    /// for the exact same `(generation, bucket_id)`.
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
                if rec.state == BucketOwnerState::Active
                    && rec.generation == generation
                    && rec.bucket_id.as_deref() == Some(bucket_id)
                {
                    return Ok(CasStep::Done(rec));
                }
                if rec.generation != generation || rec.state != BucketOwnerState::Creating {
                    return Err(Error::Conflict(
                        "bucket ownership reservation superseded during activation".into(),
                    ));
                }
                rec.bucket_id = Some(bucket_id.to_owned());
                rec.state = BucketOwnerState::Active;
                rec.attempt_id = None;
                rec.lease_expires_at_ms = None;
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

    /// Recover a create that crashed AFTER catalog publication (`dir.create`) and BEFORE
    /// `activate_bucket_owner`: if a live `bucket_id` exists in the catalog while its ownership
    /// record is stuck in `Creating` (`bucket_id: None`), heal it to `Active` preserving the
    /// recorded `owner_namespace`.
    ///
    /// Returns `Ok(Some(record))` when a `Creating` record was healed into `Active`, or `Ok(None)`
    /// when the record was not in the published-but-inactive `Creating` state.
    pub fn reconcile_published_bucket_owner(
        &self,
        bucket: &str,
        live_bucket_id: &str,
    ) -> Result<Option<BucketOwnerRecord>> {
        validate_bucket_name(bucket)?;
        if live_bucket_id.is_empty() {
            return Err(Error::InvalidArgument("bucket_id must not be empty".into()));
        }
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner reconcile CAS contention",
            || {
                let Some((mut rec, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Ok(CasStep::Done(None));
                };
                if rec.state != BucketOwnerState::Creating || rec.bucket_id.is_some() {
                    return Ok(CasStep::Done(None));
                }
                rec.bucket_id = Some(live_bucket_id.to_owned());
                rec.state = BucketOwnerState::Active;
                rec.attempt_id = None;
                rec.lease_expires_at_ms = None;
                let encoded = encode_json(&rec)?;
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::put(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        encoded,
                    )],
                    output: Some(rec),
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

    /// Phase 1 of `DeleteBucket`: exclusively mark `bucket_id`'s ownership as `Deleting` with a
    /// unique per-attempt token (`attempt_id`) and lease BEFORE removing the bucket from the
    /// catalog.
    pub fn mark_bucket_owner_deleting(
        &self,
        bucket: &str,
        bucket_id: &str,
    ) -> Result<Option<(u64, u64)>> {
        self.mark_bucket_owner_deleting_at(
            bucket,
            bucket_id,
            now_ms(),
            DEFAULT_BUCKET_OWNER_LEASE_MS,
        )
    }

    /// Time-parameterized [`Self::mark_bucket_owner_deleting`] for deterministic concurrency tests.
    ///
    /// Rejects with `Error::Conflict` if another delete attempt holds an unexpired lease on this
    /// bucket instance, preventing concurrent deletes from sharing a deleting token or restoring
    /// `Active` after a peer removes the bucket.
    pub fn mark_bucket_owner_deleting_at(
        &self,
        bucket: &str,
        bucket_id: &str,
        current_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<(u64, u64)>> {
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
                if rec.state == BucketOwnerState::Deleting
                    && rec.lease_expires_at_ms.is_some_and(|exp| current_ms < exp)
                {
                    return Err(Error::Conflict(
                        "bucket deletion is already in progress".into(),
                    ));
                }
                let attempt_id = rec.attempt_id.unwrap_or(0).saturating_add(1).max(1);
                rec.bucket_id = Some(bucket_id.to_owned());
                rec.state = BucketOwnerState::Deleting;
                rec.attempt_id = Some(attempt_id);
                rec.lease_expires_at_ms = Some(current_ms.saturating_add(lease_ms));
                let generation = rec.generation;
                let encoded = encode_json(&rec)?;
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::put(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        encoded,
                    )],
                    output: Some((generation, attempt_id)),
                })
            },
        )
    }

    /// Roll back `mark_bucket_owner_deleting` ONLY for the exact `(bucket_id, generation,
    /// attempt_id)` that failed AND only after the caller confirmed `bucket_id` is still live.
    pub fn restore_bucket_owner_active(
        &self,
        bucket: &str,
        bucket_id: &str,
        generation: u64,
        attempt_id: u64,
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
                    || rec.attempt_id != Some(attempt_id)
                    || rec.bucket_id.as_deref() != Some(bucket_id)
                {
                    return Ok(CasStep::Done(()));
                }
                rec.state = BucketOwnerState::Active;
                rec.attempt_id = None;
                rec.lease_expires_at_ms = None;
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
    /// `(bucket_id, generation, attempt_id)` still matches.
    pub fn finalize_delete_bucket_owner(
        &self,
        bucket: &str,
        bucket_id: &str,
        generation: u64,
        attempt_id: u64,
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
                    || rec.attempt_id != Some(attempt_id)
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
