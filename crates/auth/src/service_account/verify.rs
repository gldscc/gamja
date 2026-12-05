#![forbid(unsafe_code)]
//! Signing-session verification, policy resolution, and cache hydration for `GJSA...` keys.

use super::{ServiceAccountRecord, compile_policy_json, is_service_account_key, sa_storage_key};
use crate::{
    Authority,
    identity::IdentityProvider,
    policy::Policy,
    rbac::Policy as RbacPolicy,
    records,
    sts::{CachedServiceAccountInput, CachedSigningSession, SigningSession},
};
use contracts::state::{RecordLookup, StateStore};
use model::{Error, Result};
use std::sync::Arc;

struct ResolvedServiceAccount {
    record: ServiceAccountRecord,
    mapping_policy: Option<Arc<Policy>>,
    inline_policy: Option<Arc<Policy>>,
}

enum MappingPolicyResolution {
    Resolved(Option<Arc<Policy>>),
    Inactive,
}

impl Authority {
    /// Resolve and cache a `GJSA...` service account signing session on cache miss.
    ///
    /// Callers must already hold `self.enter()` admission and have checked `self.sts_cache`.
    pub(crate) async fn service_account_signing_session(
        &self,
        access: &str,
    ) -> Result<Option<SigningSession>> {
        if !is_service_account_key(access) {
            return Ok(None);
        }

        let cache_epoch = self.sts_cache.epoch();
        let storage_key = sa_storage_key(access)?;
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        let access_owned = access.to_owned();
        let active_rbac = self.active_rbac();
        let admin_claim = self.with_external_auth(|ext| ext.admin_claim.clone());
        let has_rbac = active_rbac.is_some();

        let Some(resolved) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            load_service_account_bundle(
                store.as_ref(),
                &storage_key,
                &access_owned,
                active_rbac.as_ref(),
                admin_claim.as_ref(),
            )
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))??
        else {
            return Ok(None);
        };

        let is_local = resolved.record.owner_identity.provider == IdentityProvider::Local;
        if !is_local
            && self
                .scim_enrichment(&resolved.record.owner_identity)
                .await?
                .is_some_and(|s| !s.active)
        {
            self.sts_cache.invalidate_access(access);
            return Ok(None);
        }

        let (policy, session_policy) = resolve_effective_policies(
            resolved.mapping_policy,
            resolved.inline_policy,
            is_local,
            has_rbac,
        )?;
        Ok(Some(self.cache_service_account_session(
            access,
            &resolved.record,
            policy,
            session_policy,
            cache_epoch,
        )))
    }

    fn cache_service_account_session(
        &self,
        access: &str,
        record: &ServiceAccountRecord,
        policy: Arc<Policy>,
        session_policy: Option<Arc<Policy>>,
        cache_epoch: u64,
    ) -> SigningSession {
        let secret = self.derive_service_account_secret(&record.access_key, &record.secret_salt);
        let cached = Arc::new(CachedSigningSession::from_service_account(
            CachedServiceAccountInput {
                access_key: record.access_key.clone(),
                secret_key: secret.as_str().to_owned(),
                expires_at: record.expires_at,
                principal: format!("sa:{}", record.access_key),
                role_arn: record.role_arn.clone().unwrap_or_default(),
                identity: record.owner_identity.clone(),
                policy,
                session_policy,
            },
        ));
        self.sts_cache
            .insert_if_epoch(access, Arc::clone(&cached), cache_epoch);
        self.signing_session_from_cached(&cached)
    }
}

fn load_service_account_bundle(
    store: &dyn StateStore,
    storage_key: &str,
    access_owned: &str,
    active_rbac: Option<&Arc<RbacPolicy>>,
    admin_claim: Option<&(String, String)>,
) -> Result<Option<ResolvedServiceAccount>> {
    let mut resolved = None;
    store.read_inline(&mut |lookup| {
        let Some((record, is_local)) =
            load_active_service_account(lookup, storage_key, access_owned)?
        else {
            return Ok(());
        };
        let MappingPolicyResolution::Resolved(mapping_policy) =
            resolve_role_mapping_policy(lookup, &record, is_local, active_rbac, admin_claim)?
        else {
            return Ok(());
        };
        let inline_policy = compile_inline_policy(&record)?;
        resolved = Some(ResolvedServiceAccount {
            record,
            mapping_policy,
            inline_policy,
        });
        Ok(())
    })?;
    Ok(resolved)
}

fn load_active_service_account(
    lookup: &RecordLookup<'_>,
    storage_key: &str,
    access_owned: &str,
) -> Result<Option<(ServiceAccountRecord, bool)>> {
    let Some(raw) = lookup(storage_key)? else {
        return Ok(None);
    };
    let record: ServiceAccountRecord = records::decode(&raw)?;
    drop(raw);
    if record.access_key != access_owned {
        return Err(Error::Corruption("service account key mismatch".into()));
    }
    record
        .owner_identity
        .validate()
        .map_err(|_| Error::Corruption("invalid stored service account identity".into()))?;
    let now = crate::now()?;
    if record.disabled || record.revoked || record.expires_at.is_some_and(|exp| exp <= now) {
        return Ok(None);
    }

    let is_local = record.owner_identity.provider == IdentityProvider::Local;
    if is_local {
        let Some(admin_raw) = lookup("auth/v1/admin")? else {
            return Ok(None);
        };
        let admin: crate::local::Admin = records::decode(&admin_raw)?;
        if admin.disabled {
            return Ok(None);
        }
    }
    Ok(Some((record, is_local)))
}

fn resolve_role_mapping_policy(
    lookup: &RecordLookup<'_>,
    record: &ServiceAccountRecord,
    is_local: bool,
    active_rbac: Option<&Arc<RbacPolicy>>,
    admin_claim: Option<&(String, String)>,
) -> Result<MappingPolicyResolution> {
    let Some(role_arn) = &record.role_arn else {
        return Ok(MappingPolicyResolution::Resolved(None));
    };
    if !crate::policy::valid_role(role_arn) {
        return Err(Error::Unauthorized);
    }
    let Some(raw) = lookup(&crate::session::mapping_key(role_arn))? else {
        return Ok(MappingPolicyResolution::Inactive);
    };
    let mapping: crate::policy::Mapping = records::decode(&raw)?;
    let policy = mapping
        .validated_policy()
        .map_err(|_| Error::Corruption("invalid stored permission mapping".into()))?;
    if mapping.role_arn != *role_arn {
        return Err(Error::Corruption("permission mapping key mismatch".into()));
    }
    if !mapping.enabled {
        return Ok(MappingPolicyResolution::Inactive);
    }
    let is_admin_owner = is_local
        || active_rbac.is_some_and(|p| {
            p.bind(&record.owner_identity)
                .allows("admin", "access", "*")
        })
        || crate::external::matches_admin_claim(&record.owner_identity, admin_claim);
    if !is_admin_owner && !mapping.matches(&record.owner_identity) {
        return Ok(MappingPolicyResolution::Inactive);
    }
    Ok(MappingPolicyResolution::Resolved(Some(Arc::new(policy))))
}

fn compile_inline_policy(record: &ServiceAccountRecord) -> Result<Option<Arc<Policy>>> {
    let Some(policy_json) = &record.policy_json else {
        return Ok(None);
    };
    let compiled = compile_policy_json(policy_json)
        .map_err(|_| Error::Corruption("invalid stored service account policy".into()))?;
    Ok(Some(Arc::new(compiled)))
}

fn resolve_effective_policies(
    mapping_policy: Option<Arc<Policy>>,
    inline_policy: Option<Arc<Policy>>,
    is_local: bool,
    has_rbac: bool,
) -> Result<(Arc<Policy>, Option<Arc<Policy>>)> {
    match (mapping_policy, inline_policy) {
        (Some(mp), Some(ip)) => Ok((mp, Some(ip))),
        (Some(mp), None) => Ok((mp, None)),
        (None, Some(ip)) => Ok((ip, None)),
        (None, None) => {
            let fallback = if !is_local && has_rbac {
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#
            } else {
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#
            };
            let compiled = Policy::parse(fallback)
                .map_err(|_| Error::Corruption("invalid fallback service account policy".into()))?;
            Ok((Arc::new(compiled), None))
        }
    }
}
