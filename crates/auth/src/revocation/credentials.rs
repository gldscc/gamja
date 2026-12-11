//! Single canonical owner for credential revocation/disable writes and atomic
//! `auth/revocation_epoch` CAS bumps.
//!
//! Every revocation path in the workspace (static IAM key update/revoke, gateway STS session
//! revoke, function-runtime `revoke_service_sts_credential`, SCIM user deletion, and `id-vault`
//! user suspension) executes through this module. No other module may mark a credential row
//! revoked/disabled or write `AUTH_REVOCATION_EPOCH_KEY`.

use super::{
    AUTH_REVOCATION_EPOCH_KEY, LocalInvalidation, append_epoch_bump, build_epoch_bump_mutation,
    decode_epoch,
};
use crate::{
    Authority,
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate, cas_mutate_authority},
    identity::IdentityProvider,
    records::{self, Kind},
    static_key::{StaticKeyRecord, StaticKeySummary},
    sts::{CREDENTIAL_PREFIX, Issued, key as sts_key},
    table_store::{AuthRecordMutation, RecordCondition},
};
use model::{ChunkId, Error, Result};
use std::sync::atomic::Ordering;

impl Authority {
    async fn load_epoch_mutation(&self) -> Result<(AuthRecordMutation, u64)> {
        let local = self.local_revocation_epoch.load(Ordering::Acquire);
        let raw = self.load(AUTH_REVOCATION_EPOCH_KEY.to_owned(), 8).await?;
        let remote = match raw.as_deref() {
            Some(bytes) => decode_epoch(bytes)?,
            None => 0,
        };
        Ok(build_epoch_bump_mutation(remote, raw, local))
    }

    fn finish_epoch_bump(&self, next: u64, scope: LocalInvalidation<'_>) {
        self.local_revocation_epoch
            .fetch_max(next, Ordering::AcqRel);
        self.apply_local_invalidation(scope);
    }

    /// Atomically update a static IAM access key record (including `disabled` transitions) and
    /// CAS-bump `auth/revocation_epoch` in the same `TransactWrite`.
    pub(crate) async fn commit_static_key_update(
        &self,
        storage_key: &str,
        access_key: &str,
        disabled: Option<bool>,
        apply_edit: impl Fn(&mut StaticKeyRecord) -> Result<()>,
    ) -> Result<StaticKeySummary> {
        let apply_edit = &apply_edit;
        let (summary, next_epoch) = cas_mutate_authority(
            self,
            DEFAULT_CAS_RETRIES,
            "static access key update contention",
            || async {
                let (mut record, raw) = self
                    .json::<StaticKeyRecord>(storage_key.to_owned())
                    .await?
                    .ok_or(Error::NotFound)?;
                apply_edit(&mut record)?;
                if let Some(d) = disabled {
                    record.disabled = d;
                }
                let (epoch_mut, next) = self.load_epoch_mutation().await?;
                let summary = record.to_summary();
                Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::put(
                            storage_key.to_owned(),
                            RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                            records::encode(&record)?,
                        ),
                        epoch_mut,
                    ],
                    output: (summary, next),
                })
            },
        )
        .await?;
        self.finish_epoch_bump(next_epoch, LocalInvalidation::Access(access_key));
        Ok(summary)
    }

    /// Atomically revoke a static IAM access key (`revoked = true`, `disabled = true`) and
    /// CAS-bump `auth/revocation_epoch` in the same `TransactWrite`.
    pub(crate) async fn commit_static_key_revocation(
        &self,
        storage_key: &str,
        access_key: &str,
        authorize: impl Fn(&StaticKeyRecord) -> Result<()>,
    ) -> Result<()> {
        let bumped = cas_mutate_authority(
            self,
            DEFAULT_CAS_RETRIES,
            "static access key revocation contention",
            || async {
                let (mut record, raw) = self
                    .json::<StaticKeyRecord>(storage_key.to_owned())
                    .await?
                    .ok_or(Error::NotFound)?;
                authorize(&record)?;
                if record.revoked {
                    return Ok(CasStep::Done(None));
                }
                record.revoked = true;
                record.disabled = true;
                let (epoch_mut, next) = self.load_epoch_mutation().await?;
                Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::put(
                            storage_key.to_owned(),
                            RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                            records::encode(&record)?,
                        ),
                        epoch_mut,
                    ],
                    output: Some(next),
                })
            },
        )
        .await?;
        if let Some(next) = bumped {
            self.finish_epoch_bump(next, LocalInvalidation::Access(access_key));
        } else {
            self.apply_local_invalidation(LocalInvalidation::Access(access_key));
        }
        Ok(())
    }

    /// Atomically revoke an STS session (`revoked = true`) and CAS-bump `auth/revocation_epoch`
    /// in the same `TransactWrite`.
    pub(crate) async fn commit_sts_session_revocation(&self, access: &str) -> Result<()> {
        let key = sts_key(access)?;
        let bumped = cas_mutate_authority(
            self,
            DEFAULT_CAS_RETRIES,
            "sts session revocation contention",
            || async {
                let (mut issued, raw) = self
                    .json::<Issued>(key.clone())
                    .await?
                    .ok_or(Error::NotFound)?;
                issued.normalize_loaded_role()?;
                if issued.revoked {
                    return Ok(CasStep::Done(None));
                }
                issued.revoked = true;
                let (epoch_mut, next) = self.load_epoch_mutation().await?;
                Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::put(
                            key.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                            records::encode(&issued)?,
                        ),
                        epoch_mut,
                    ],
                    output: Some(next),
                })
            },
        )
        .await?;
        if let Some(next) = bumped {
            self.finish_epoch_bump(next, LocalInvalidation::Access(access));
        } else {
            self.apply_local_invalidation(LocalInvalidation::Access(access));
        }
        Ok(())
    }

    /// Delete an STS session that [`Self::assume_role_as_service`] minted for
    /// `service_principal`, CAS-bump `auth/revocation_epoch`, and release its authority quota.
    ///
    /// A missing session is already revoked; a session minted for any other principal is
    /// `Unauthorized` and left intact without bumping the epoch. The epoch bump executes BEFORE
    /// the row deletion so a lost bump fails closed and a deleted row can never outlive a stale
    /// peer cache.
    pub async fn revoke_service_sts_credential(
        &self,
        service_principal: &str,
        access_key_id: &str,
    ) -> Result<()> {
        let _request = self.enter()?;
        let key = sts_key(access_key_id)?;
        let owned = |issued: &Issued| {
            issued.identity.provider == IdentityProvider::Local
                && issued.identity.issuer == service_principal
        };

        let Some((issued, _)) = self.json::<Issued>(key.clone()).await? else {
            self.sts_cache.invalidate_access(access_key_id);
            return Ok(());
        };
        if !owned(&issued) {
            return Err(Error::Unauthorized);
        }

        // Fail-closed ordering: bump the shared revocation epoch BEFORE deleting the row so
        // any concurrent peer sync invalidates its cache and a failed bump aborts revocation.
        self.bump_revocation_epoch_for_access(access_key_id).await?;

        let result = self.delete_issued_credential(&key, owned).await;
        self.sts_cache.invalidate_access(access_key_id);
        result
    }

    async fn delete_issued_credential(
        &self,
        key: &str,
        owned: impl Fn(&Issued) -> bool,
    ) -> Result<()> {
        for _ in 0..DEFAULT_CAS_RETRIES {
            let Some((issued, raw)) = self.json::<Issued>(key.to_owned()).await? else {
                return Ok(());
            };
            if !owned(&issued) {
                return Err(Error::Unauthorized);
            }
            match self.delete_counted(Kind::Credential, key, &raw).await {
                Err(Error::Conflict(_)) => continue,
                result => return result,
            }
        }
        Err(Error::ResourceExhausted(
            "STS credential revocation CAS contention".into(),
        ))
    }

    /// Synchronously revoke every active `ASIA...` STS session minted for `user_id` and bump
    /// `auth/revocation_epoch` via CAS (called on `id-vault` user suspension).
    ///
    /// Each revoked session commits `revoked = true` + epoch bump atomically in one `TransactWrite`;
    /// if the user has zero active STS sessions, `auth/revocation_epoch` is still bumped once.
    pub fn revoke_sts_sessions_for_user(&self, user_id: &str) -> Result<usize> {
        let max_items = self.config.limits.max_credentials as usize;
        let mut cursor = None;
        let mut scanned = 0usize;
        let mut revoked_count = 0usize;

        loop {
            let page = self
                .records
                .list(CREDENTIAL_PREFIX, cursor.as_deref(), 128)?;
            for key in page.keys {
                if scanned >= max_items {
                    break;
                }
                scanned += 1;
                let bumped = cas_mutate(
                    &self.records,
                    DEFAULT_CAS_RETRIES,
                    "user suspension STS revocation CAS contention",
                    || {
                        let Some(raw) = self.records.load(&key)? else {
                            return Ok(CasStep::Done(None));
                        };
                        let mut issued: Issued = records::decode(&raw)?;
                        if issued.revoked || issued.identity.subject != user_id {
                            return Ok(CasStep::Done(None));
                        }
                        issued.normalize_loaded_role()?;
                        issued.revoked = true;
                        let local = self.local_revocation_epoch.load(Ordering::Acquire);
                        let mut changes = vec![AuthRecordMutation::put(
                            key.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                            records::encode(&issued)?,
                        )];
                        let next = append_epoch_bump(&self.records, local, &mut changes)?;
                        Ok(CasStep::Apply {
                            changes,
                            output: Some(next),
                        })
                    },
                )?;
                if let Some(next) = bumped {
                    self.local_revocation_epoch
                        .fetch_max(next, Ordering::AcqRel);
                    revoked_count += 1;
                }
            }
            if page.next_cursor.is_none() || scanned >= max_items {
                break;
            }
            cursor = page.next_cursor;
        }

        if revoked_count == 0 {
            self.bump_revocation_epoch()?;
        } else {
            self.apply_local_invalidation(LocalInvalidation::All);
        }
        Ok(revoked_count)
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) async fn revoke_sts_for_scim_user(
        &self,
        user: &crate::scim::ScimUserRecord,
    ) -> Result<()> {
        let max_items = self.config.limits.max_credentials as usize;
        let mut cursor = None;
        let mut scanned = 0usize;
        loop {
            let page = self.list(CREDENTIAL_PREFIX, cursor, 128).await?;
            for key in page.keys {
                if scanned >= max_items {
                    break;
                }
                scanned += 1;
                match cas_mutate_authority(
                    self,
                    DEFAULT_CAS_RETRIES,
                    "sts scim revocation CAS contention",
                    || async {
                        let Some((mut issued, raw)) = self.json::<Issued>(key.clone()).await?
                        else {
                            return Ok(CasStep::Done(None));
                        };
                        if issued.revoked
                            || issued.identity.provider == IdentityProvider::Local
                            || !crate::scim::matches_scim_user(user, &issued.identity)
                        {
                            return Ok(CasStep::Done(None));
                        }
                        issued.normalize_loaded_role()?;
                        issued.revoked = true;
                        let (epoch_mut, next) = self.load_epoch_mutation().await?;
                        Ok(CasStep::Apply {
                            changes: vec![
                                AuthRecordMutation::put(
                                    key.clone(),
                                    RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                                    records::encode(&issued)?,
                                ),
                                epoch_mut,
                            ],
                            output: Some(next),
                        })
                    },
                )
                .await
                {
                    Ok(Some(next)) => {
                        self.local_revocation_epoch
                            .fetch_max(next, Ordering::AcqRel);
                    }
                    Ok(None) | Err(Error::ResourceExhausted(_)) => {}
                    Err(err) => return Err(err),
                }
            }
            if page.next_cursor.is_none() || scanned >= max_items {
                break;
            }
            cursor = page.next_cursor;
        }
        self.apply_local_invalidation(LocalInvalidation::All);
        Ok(())
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) async fn revoke_static_keys_for_scim_user(
        &self,
        user: &crate::scim::ScimUserRecord,
    ) -> Result<()> {
        let max_items = self.config.limits.max_static_keys as usize;
        let mut cursor = None;
        let mut scanned = 0usize;
        loop {
            let page = self
                .list(crate::static_key::STATIC_KEY_PREFIX, cursor, 128)
                .await?;
            for key in page.keys {
                if scanned >= max_items {
                    break;
                }
                scanned += 1;
                match cas_mutate_authority(
                    self,
                    DEFAULT_CAS_RETRIES,
                    "static key scim revocation contention",
                    || async {
                        let Some((mut record, raw)) =
                            self.json::<StaticKeyRecord>(key.clone()).await?
                        else {
                            return Ok(CasStep::Done(None));
                        };
                        if record.revoked
                            || record.owner_identity.provider == IdentityProvider::Local
                            || !crate::scim::matches_scim_user(user, &record.owner_identity)
                        {
                            return Ok(CasStep::Done(None));
                        }
                        record.revoked = true;
                        record.disabled = true;
                        let (epoch_mut, next) = self.load_epoch_mutation().await?;
                        Ok(CasStep::Apply {
                            changes: vec![
                                AuthRecordMutation::put(
                                    key.clone(),
                                    RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                                    records::encode(&record)?,
                                ),
                                epoch_mut,
                            ],
                            output: Some(next),
                        })
                    },
                )
                .await
                {
                    Ok(Some(next)) => {
                        self.local_revocation_epoch
                            .fetch_max(next, Ordering::AcqRel);
                    }
                    Ok(None) | Err(Error::ResourceExhausted(_)) => {}
                    Err(err) => return Err(err),
                }
            }
            if page.next_cursor.is_none() || scanned >= max_items {
                break;
            }
            cursor = page.next_cursor;
        }
        self.apply_local_invalidation(LocalInvalidation::All);
        Ok(())
    }
}
