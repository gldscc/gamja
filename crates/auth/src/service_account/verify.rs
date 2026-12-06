#![forbid(unsafe_code)]
//! Signing-session verification, policy resolution, and cache hydration for `GJSA...` keys.

use super::{ServiceAccountRecord, compile_policy_json, is_service_account_key, sa_storage_key};
use crate::{
    Authority,
    authz::AuthzStore,
    identity::IdentityProvider,
    records,
    sts::{CachedServiceAccountInput, CachedSigningSession, SigningSession},
};
use contracts::{
    authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
    state::{RecordLookup, StateStore},
};
use model::{Error, Result};
use std::sync::Arc;

const DENY_ALL_POLICY_JSON: &str =
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#;

struct ResolvedServiceAccount {
    record: ServiceAccountRecord,
    inline_policy_json: Option<String>,
    session_policy_json: Option<String>,
    authz_principal: Principal,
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
        let authz_store = self.authz_store.clone();
        let access_owned = access.to_owned();

        let Some(resolved) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            load_service_account_bundle(store.as_ref(), &authz_store, &storage_key, &access_owned)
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

        Ok(Some(self.cache_service_account_session(
            access,
            resolved,
            cache_epoch,
        )))
    }

    fn cache_service_account_session(
        &self,
        access: &str,
        resolved: ResolvedServiceAccount,
        cache_epoch: u64,
    ) -> SigningSession {
        let record = &resolved.record;
        let secret = self.derive_service_account_secret(&record.access_key, &record.secret_salt);
        let cached = Arc::new(CachedSigningSession::from_service_account(
            CachedServiceAccountInput {
                access_key: record.access_key.clone(),
                secret_key: secret.as_str().to_owned(),
                expires_at: record.expires_at,
                principal: format!("sa:{}", record.access_key),
                role_arn: record.role_arn.clone().unwrap_or_default(),
                identity: record.owner_identity.clone(),
                inline_policy_json: resolved.inline_policy_json,
                session_policy_json: resolved.session_policy_json,
                authz_principal: Some(resolved.authz_principal),
            },
        ));
        self.sts_cache
            .insert_if_epoch(access, Arc::clone(&cached), cache_epoch);
        self.signing_session_from_cached(&cached)
    }
}

fn load_service_account_bundle(
    store: &dyn StateStore,
    authz_store: &AuthzStore,
    storage_key: &str,
    access_owned: &str,
) -> Result<Option<ResolvedServiceAccount>> {
    let mut record_opt = None;
    store.read_inline(&mut |lookup| {
        record_opt = load_active_service_account(lookup, storage_key, access_owned)?;
        Ok(())
    })?;
    let Some(record) = record_opt else {
        return Ok(None);
    };

    if let Some(policy_json) = &record.policy_json {
        compile_policy_json(policy_json)
            .map_err(|_| Error::Corruption("invalid stored service account policy".into()))?;
    }

    if let Some(role_arn) = &record.role_arn {
        if contracts::authz::canonical_role_key(role_arn).is_err() {
            return Err(Error::Unauthorized);
        }
        let Some(role) = authz_store
            .resolve_role_by_arn(role_arn)?
            .filter(|r| r.enabled)
        else {
            return Ok(None);
        };
        let authz_principal = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: format!(
                "arn:gamja:sts::{}:assumed-role/{}/{}",
                role.namespace, role.name, record.access_key
            ),
            namespace: role.namespace.clone(),
            userid: format!("{}:{}", role.name, record.access_key),
            role_name: Some(role.name.clone()),
            role_session_name: Some(record.access_key.clone()),
            source_identity: record.owner_identity.source_identity.clone(),
            issuer: (!record.owner_identity.issuer.is_empty())
                .then(|| record.owner_identity.issuer.clone()),
            sub: (!record.owner_identity.subject.is_empty())
                .then(|| record.owner_identity.subject.clone()),
            aud: record.owner_identity.aud.clone(),
            tags: record.owner_identity.tags.clone(),
            transitive_tag_keys: record.owner_identity.transitive_tag_keys.clone(),
            claims: crate::authz::principal_claims(&record.owner_identity),
            auth_method: AuthMethod::SigV4,
            expires_at: record.expires_at,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: Some(record.access_key.clone()),
            service_account_id: Some(record.access_key.clone()),
            peer_node_id: None,
        })?;
        let session_policy_json = record.policy_json.clone();
        return Ok(Some(ResolvedServiceAccount {
            record,
            inline_policy_json: None,
            session_policy_json,
            authz_principal,
        }));
    }

    let authz_principal = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::StaticKey,
        arn: format!("arn:gamja:iam::root:static/{}", record.access_key),
        namespace: "root".to_owned(),
        userid: record.access_key.clone(),
        role_name: None,
        role_session_name: Some(record.access_key.clone()),
        source_identity: record.owner_identity.source_identity.clone(),
        issuer: (!record.owner_identity.issuer.is_empty())
            .then(|| record.owner_identity.issuer.clone()),
        sub: (!record.owner_identity.subject.is_empty())
            .then(|| record.owner_identity.subject.clone()),
        aud: record.owner_identity.aud.clone(),
        tags: record.owner_identity.tags.clone(),
        transitive_tag_keys: record.owner_identity.transitive_tag_keys.clone(),
        claims: crate::authz::principal_claims(&record.owner_identity),
        auth_method: AuthMethod::SigV4,
        expires_at: record.expires_at,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: Some(record.access_key.clone()),
        service_account_id: Some(record.access_key.clone()),
        peer_node_id: None,
    })?;
    let inline_policy_json = Some(
        record
            .policy_json
            .clone()
            .unwrap_or_else(|| DENY_ALL_POLICY_JSON.to_owned()),
    );
    Ok(Some(ResolvedServiceAccount {
        record,
        inline_policy_json,
        session_policy_json: None,
        authz_principal,
    }))
}

fn load_active_service_account(
    lookup: &RecordLookup<'_>,
    storage_key: &str,
    access_owned: &str,
) -> Result<Option<ServiceAccountRecord>> {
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

    if record.owner_identity.provider == IdentityProvider::Local {
        let Some(admin_raw) = lookup("auth/v1/admin")? else {
            return Ok(None);
        };
        let admin: crate::local::Admin = records::decode(&admin_raw)?;
        if admin.disabled {
            return Ok(None);
        }
    }
    Ok(Some(record))
}
