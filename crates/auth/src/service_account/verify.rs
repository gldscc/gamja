#![forbid(unsafe_code)]
//! Signing-session verification, policy resolution, and cache hydration for `GJSA...` keys.

use super::{ServiceAccountRecord, compile_policy_json, is_service_account_key, sa_storage_key};
use crate::{
    Authority,
    identity::IdentityProvider,
    policy::Policy,
    records,
    sts::{CachedServiceAccountInput, CachedSigningSession, SigningSession},
};
use model::{Error, Result};
use std::sync::Arc;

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

        let Some((record, mapping_policy, inline_policy)) =
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let mut resolved = None;
                store.read_inline(&mut |lookup| {
                    let Some(raw) = lookup(&storage_key)? else {
                        return Ok(());
                    };
                    let record: ServiceAccountRecord = records::decode(&raw)?;
                    drop(raw);
                    if record.access_key != access_owned {
                        return Err(Error::Corruption("service account key mismatch".into()));
                    }
                    record.owner_identity.validate().map_err(|_| {
                        Error::Corruption("invalid stored service account identity".into())
                    })?;
                    let now = crate::now()?;
                    if record.disabled
                        || record.revoked
                        || record.expires_at.is_some_and(|exp| exp <= now)
                    {
                        return Ok(());
                    }

                    let is_local = record.owner_identity.provider == IdentityProvider::Local;
                    if is_local {
                        let Some(admin_raw) = lookup("auth/v1/admin")? else {
                            return Ok(());
                        };
                        let admin: crate::local::Admin = records::decode(&admin_raw)?;
                        if admin.disabled {
                            return Ok(());
                        }
                    }

                    let mapping_policy = if let Some(role_arn) = &record.role_arn {
                        if !crate::policy::valid_role(role_arn) {
                            return Err(Error::Unauthorized);
                        }
                        let Some(raw) = lookup(&crate::session::mapping_key(role_arn))? else {
                            return Ok(());
                        };
                        let mapping: crate::policy::Mapping = records::decode(&raw)?;
                        let policy = mapping.validated_policy().map_err(|_| {
                            Error::Corruption("invalid stored permission mapping".into())
                        })?;
                        if mapping.role_arn != *role_arn {
                            return Err(Error::Corruption(
                                "permission mapping key mismatch".into(),
                            ));
                        }
                        if !mapping.enabled {
                            return Ok(());
                        }
                        let is_admin_owner = is_local
                            || active_rbac.as_ref().is_some_and(|p| {
                                p.bind(&record.owner_identity)
                                    .allows("admin", "access", "*")
                            })
                            || crate::external::matches_admin_claim(
                                &record.owner_identity,
                                admin_claim.as_ref(),
                            );
                        if !is_admin_owner && !mapping.matches(&record.owner_identity) {
                            return Ok(());
                        }
                        Some(Arc::new(policy))
                    } else {
                        None
                    };

                    let inline_policy = if let Some(policy_json) = &record.policy_json {
                        let compiled = compile_policy_json(policy_json).map_err(|_| {
                            Error::Corruption("invalid stored service account policy".into())
                        })?;
                        Some(Arc::new(compiled))
                    } else {
                        None
                    };

                    resolved = Some((record, mapping_policy, inline_policy));
                    Ok(())
                })?;
                Ok::<_, Error>(resolved)
            })
            .await
            .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))??
        else {
            return Ok(None);
        };

        let is_local = record.owner_identity.provider == IdentityProvider::Local;
        if !is_local
            && self
                .scim_enrichment(&record.owner_identity)
                .await?
                .is_some_and(|s| !s.active)
        {
            self.sts_cache.invalidate_access(access);
            return Ok(None);
        }
        let (policy, session_policy) = match (mapping_policy, inline_policy) {
            (Some(mp), Some(ip)) => (mp, Some(ip)),
            (Some(mp), None) => (mp, None),
            (None, Some(ip)) => (ip, None),
            (None, None) => {
                let fallback = if !is_local && has_rbac {
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#
                } else {
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#
                };
                let compiled = Policy::parse(fallback).map_err(|_| {
                    Error::Corruption("invalid fallback service account policy".into())
                })?;
                (Arc::new(compiled), None)
            }
        };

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
        Ok(Some(self.signing_session_from_cached(&cached)))
    }
}
