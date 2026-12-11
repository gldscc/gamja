//! Durable local IdP issuer registry and hard-cut invalidation of pre-change tenant-less
//! local IdP user sessions.
//!
//! Pre-hard-cut local IdP STS sessions did not carry `identity.tenant`, preventing tenant-scoped
//! suspension scans and non-root directory status gates from matching them. Registering a local
//! IdP issuer durably persists it in `_gamja.auth.sessions` (`auth/local_idp_issuers`) so every
//! node (including read-only stateless gateways) immediately rejects unscoped local IdP user
//! sessions fail-closed, and runs an idempotent, crash-resumable CAS scan that marks pre-change
//! unscoped local IdP user sessions `revoked = true` without touching tenant-scoped sessions,
//! M2M client-credentials sessions, external OIDC issuers, or service identities.

use super::{LocalInvalidation, append_epoch_bump};
use crate::{
    Authority,
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate},
    identity::{Identity, IdentityProvider},
    records,
    sts::{CREDENTIAL_PREFIX, Issued},
    table_store::{AuthRecordMutation, AuthTable, RecordCondition},
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::atomic::Ordering};

pub(crate) const LOCAL_IDP_ISSUERS_KEY: &str = "auth/local_idp_issuers";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalIdpIssuerRegistry {
    #[serde(default)]
    issuers: BTreeSet<String>,
    #[serde(default)]
    migrated_issuers: BTreeSet<String>,
}

fn decode_registry(raw: &[u8]) -> Result<LocalIdpIssuerRegistry> {
    serde_json::from_slice(raw)
        .map_err(|_| Error::Corruption("corrupt local IdP issuer registry".into()))
}

fn encode_registry(reg: &LocalIdpIssuerRegistry) -> Result<Vec<u8>> {
    serde_json::to_vec(reg).map_err(Error::backend)
}

pub(crate) fn load_local_idp_issuers(store: &AuthTable) -> Result<BTreeSet<String>> {
    let Some(raw) = store.load(LOCAL_IDP_ISSUERS_KEY)? else {
        return Ok(BTreeSet::new());
    };
    Ok(decode_registry(&raw)?.issuers)
}

impl Authority {
    /// Register a trusted local issuer (such as `gamja-id`'s OIDC 1.0 IdP issuer URL)
    /// so `Authorizer` Stage 1 always recognizes tokens issued by it.
    pub fn register_local_issuer(&self, issuer: &str) {
        let norm = issuer.trim().trim_end_matches('/');
        if !norm.is_empty() {
            self.trusted_local_issuers.write().insert(norm.to_owned());
        }
    }

    pub(crate) fn refresh_local_idp_issuers_from_store(&self) -> Result<()> {
        let persisted = load_local_idp_issuers(&self.records)?;
        if !persisted.is_empty() {
            let mut guard = self.trusted_local_issuers.write();
            for iss in persisted {
                guard.insert(iss);
            }
        }
        Ok(())
    }

    /// True iff `identity` is a pre-change tenant-less local IdP user identity (not an M2M
    /// `client_credentials` client) whose issuer is registered as a local IdP issuer.
    pub(crate) fn is_unscoped_local_idp_user(&self, identity: &Identity) -> bool {
        if identity.provider != IdentityProvider::Oidc
            || identity.tenant.is_some()
            || identity.is_local_idp_client()
        {
            return false;
        }
        let norm = identity.issuer.trim().trim_end_matches('/');
        !norm.is_empty() && self.trusted_local_issuers.read().contains(norm)
    }

    /// Live `consistent_read: true` check for whether `identity` is a pre-change tenant-less
    /// local IdP user identity, refreshing from `auth/local_idp_issuers` so stateless gateways
    /// never miss a newly activated local IdP issuer even before background epoch sync.
    pub(crate) async fn is_unscoped_local_idp_user_live(
        &self,
        identity: &Identity,
    ) -> Result<bool> {
        if identity.provider != IdentityProvider::Oidc
            || identity.tenant.is_some()
            || identity.is_local_idp_client()
        {
            return Ok(false);
        }
        let norm = identity.issuer.trim().trim_end_matches('/');
        if norm.is_empty() {
            return Ok(false);
        }
        if self.trusted_local_issuers.read().contains(norm) {
            return Ok(true);
        }
        let store = self.records.clone();
        let persisted = self
            .run_state_blocking("local IdP issuer load worker failed", move || {
                load_local_idp_issuers(&store)
            })
            .await?;
        if !persisted.is_empty() {
            let mut guard = self.trusted_local_issuers.write();
            for iss in &persisted {
                guard.insert(iss.clone());
            }
        }
        Ok(persisted.contains(norm))
    }

    /// Durably register `issuer` as a local IdP issuer in `_gamja.auth.sessions` and complete
    /// the crash-resumable hard-cut invalidation of any pre-change unscoped local IdP user STS
    /// sessions (`identity.tenant.is_none()` and not an M2M client).
    ///
    /// Safe and idempotent on restart:
    /// 1. Persists `issuer` into `auth/local_idp_issuers` first (+ bumps revocation epoch) so
    ///    all gateways immediately enforce the fail-closed unscoped-session gate even on crash.
    /// 2. Marks any pre-change unscoped local IdP user STS sessions `revoked = true` without
    ///    affecting tenant-scoped sessions (`tenant.is_some()`), M2M clients, external issuers,
    ///    or `Local` service identities.
    /// 3. Records `issuer` in `migrated_issuers` once the scan finishes.
    pub fn activate_local_idp_issuer(&self, issuer: &str) -> Result<usize> {
        let norm = issuer.trim().trim_end_matches('/');
        if norm.is_empty() {
            return Err(Error::InvalidArgument(
                "local IdP issuer must not be empty".into(),
            ));
        }
        self.register_local_issuer(norm);

        let (already_migrated, bumped_on_register) = cas_mutate(
            &self.records,
            DEFAULT_CAS_RETRIES,
            "local IdP issuer registry CAS contention",
            || {
                let raw = self.records.load(LOCAL_IDP_ISSUERS_KEY)?;
                let mut reg = match raw.as_deref() {
                    Some(bytes) => decode_registry(bytes)?,
                    None => LocalIdpIssuerRegistry::default(),
                };
                let already_migrated = reg.migrated_issuers.contains(norm);
                if reg.issuers.contains(norm) {
                    return Ok(CasStep::Done((already_migrated, None)));
                }
                reg.issuers.insert(norm.to_owned());
                let cond = match raw.as_deref() {
                    Some(bytes) => RecordCondition::Revision(ChunkId::from_bytes(bytes)),
                    None => RecordCondition::Missing,
                };
                let local = self.local_revocation_epoch.load(Ordering::Acquire);
                let mut changes = vec![AuthRecordMutation::put(
                    LOCAL_IDP_ISSUERS_KEY,
                    cond,
                    encode_registry(&reg)?,
                )];
                let next = append_epoch_bump(&self.records, local, &mut changes)?;
                Ok(CasStep::Apply {
                    changes,
                    output: (already_migrated, Some(next)),
                })
            },
        )?;
        if let Some(next) = bumped_on_register {
            self.local_revocation_epoch
                .fetch_max(next, Ordering::AcqRel);
            self.apply_local_invalidation(LocalInvalidation::All);
        }
        if already_migrated {
            return Ok(0);
        }

        let revoked = self.revoke_unscoped_local_idp_sessions(norm)?;

        cas_mutate(
            &self.records,
            DEFAULT_CAS_RETRIES,
            "local IdP migration marker CAS contention",
            || {
                let raw = self.records.load(LOCAL_IDP_ISSUERS_KEY)?;
                let mut reg = match raw.as_deref() {
                    Some(bytes) => decode_registry(bytes)?,
                    None => LocalIdpIssuerRegistry::default(),
                };
                if reg.issuers.contains(norm) && reg.migrated_issuers.contains(norm) {
                    return Ok(CasStep::Done(()));
                }
                reg.issuers.insert(norm.to_owned());
                reg.migrated_issuers.insert(norm.to_owned());
                let cond = match raw.as_deref() {
                    Some(bytes) => RecordCondition::Revision(ChunkId::from_bytes(bytes)),
                    None => RecordCondition::Missing,
                };
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::put(
                        LOCAL_IDP_ISSUERS_KEY,
                        cond,
                        encode_registry(&reg)?,
                    )],
                    output: (),
                })
            },
        )?;
        Ok(revoked)
    }

    /// Synchronously revoke all pre-change unscoped (`identity.tenant.is_none()`) local IdP user
    /// STS sessions minted by `issuer`, leaving tenant-scoped sessions (`tenant.is_some()`),
    /// M2M client-credentials sessions, external issuers, and `Local` service identities intact.
    pub fn revoke_unscoped_local_idp_sessions(&self, issuer: &str) -> Result<usize> {
        let expected_issuer = issuer.trim().trim_end_matches('/');
        if expected_issuer.is_empty() {
            return Err(Error::InvalidArgument(
                "issuer is required for unscoped local IdP session invalidation".into(),
            ));
        }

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
                    "unscoped local IdP STS revocation CAS contention",
                    || {
                        let Some(raw) = self.records.load(&key)? else {
                            return Ok(CasStep::Done(None));
                        };
                        let mut issued: Issued = records::decode(&raw)?;
                        let is_unscoped_legacy_user = issued.identity.provider
                            == IdentityProvider::Oidc
                            && issued.identity.issuer.trim_end_matches('/') == expected_issuer
                            && issued.identity.tenant.is_none()
                            && !issued.identity.is_local_idp_client();
                        if issued.revoked || !is_unscoped_legacy_user {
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
        if revoked_count > 0 {
            self.apply_local_invalidation(LocalInvalidation::All);
        }
        Ok(revoked_count)
    }
}
