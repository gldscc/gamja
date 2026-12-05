use super::{
    CreateServiceAccountRequest, SA_COUNTER_KEY, SA_PREFIX, ServiceAccountCreated,
    ServiceAccountRecord, ServiceAccountSummary, UpdateServiceAccountRequest, compile_policy_json,
    generate_access_key, generate_secret_salt, is_service_account_key, sa_storage_key,
    validate_description, validate_name,
};
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
    policy::Policy,
    records,
    sts::{CachedServiceAccountInput, CachedSigningSession, SigningSession},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{StateCondition, StateMutation};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SaCounter {
    count: u64,
}

impl Authority {
    pub(crate) fn derive_service_account_secret(
        &self,
        access_key: &str,
        secret_salt: &[u8; 16],
    ) -> Zeroizing<String> {
        let mut msg = Vec::with_capacity(access_key.len() + 1 + secret_salt.len());
        msg.extend_from_slice(access_key.as_bytes());
        msg.push(0);
        msg.extend_from_slice(secret_salt);
        let mac = Zeroizing::new(self.signature("sa-secret", &msg));
        msg.zeroize();
        Zeroizing::new(STANDARD.encode(*mac))
    }

    fn service_account_owner_identity(
        access: &crate::user::Access,
        identity: Option<Identity>,
    ) -> Identity {
        identity.unwrap_or_else(|| Identity {
            provider: IdentityProvider::Local,
            issuer: "local".to_owned(),
            subject: access.principal.clone(),
            ..Identity::default()
        })
    }

    async fn create_sa_counted(&self, record: &ServiceAccountRecord) -> Result<()> {
        let bytes = records::encode(record)?;
        let key = sa_storage_key(&record.access_key)?;
        for _ in 0..4 {
            let (count, condition) = match self.json::<SaCounter>(SA_COUNTER_KEY.into()).await? {
                Some((counter, raw)) => (
                    counter.count,
                    StateCondition::Revision(ChunkId::from_bytes(&raw)),
                ),
                None => (0, StateCondition::Missing),
            };
            if count >= self.config.limits.max_service_accounts {
                return Err(Error::ResourceExhausted(
                    "service account limit reached".into(),
                ));
            }
            let next = count
                .checked_add(1)
                .ok_or_else(|| Error::Corruption("service account count overflow".into()))?;
            let changes = vec![
                StateMutation {
                    key: SA_COUNTER_KEY.into(),
                    condition,
                    value: Some(records::encode(&SaCounter { count: next })?),
                },
                StateMutation {
                    key: key.clone(),
                    condition: StateCondition::Missing,
                    value: Some(bytes.clone()),
                },
            ];
            match self.apply(changes).await {
                Ok(()) => return Ok(()),
                Err(Error::Conflict(_)) => {
                    if self.load(key.clone(), records::MAX_RECORD).await?.is_some() {
                        return Err(Error::Conflict("service account already exists".into()));
                    }
                }
                Err(error @ Error::OutcomeUnknown(_)) => {
                    if self
                        .load(key.clone(), records::MAX_RECORD)
                        .await?
                        .as_deref()
                        == Some(bytes.as_slice())
                    {
                        return Ok(());
                    }
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "service account counter contention".into(),
        ))
    }

    /// Create a managed workload service account (`POST /auth/service-accounts`).
    ///
    /// Returns the plaintext `secret_access_key` exactly once in [`ServiceAccountCreated`].
    pub async fn create_service_account(
        &self,
        cookie: &str,
        csrf: &str,
        req: CreateServiceAccountRequest,
    ) -> Result<ServiceAccountCreated> {
        let _permit = self.enter()?;
        let (access, identity_opt, _) =
            self.session_access_with_context(cookie, Some(csrf)).await?;
        self.check_write_allowed(&access.principal, Some(&access.upload_owner))?;

        let name = validate_name(&req.name)?;
        let description = validate_description(&req.description)?;
        let created_at = crate::now()?;
        if let Some(exp) = req.expires_at
            && exp <= created_at
        {
            return Err(Error::InvalidArgument(
                "service account expires_at must be in the future".into(),
            ));
        }
        if let Some(policy) = &req.policy_json {
            compile_policy_json(policy)?;
        }

        let rbac_target = req.role_arn.as_deref().unwrap_or(&name);
        if !access.resource("credentials", "create", rbac_target) {
            return Err(Error::Unauthorized);
        }

        let owner_identity = Self::service_account_owner_identity(&access, identity_opt);
        if let Some(role_arn) = &req.role_arn {
            if !crate::policy::valid_role(role_arn) {
                return Err(Error::InvalidArgument(
                    "invalid service account role_arn".into(),
                ));
            }
            let mapping = self
                .mapping(role_arn)
                .await?
                .filter(|m| m.enabled)
                .ok_or(Error::Unauthorized)?;
            if !access.is_admin && !mapping.matches(&owner_identity) {
                return Err(Error::Unauthorized);
            }
        }

        let access_key = generate_access_key()?;
        let secret_salt = generate_secret_salt()?;
        let record = ServiceAccountRecord {
            access_key: access_key.clone(),
            name: name.clone(),
            description: description.clone(),
            owner_subject: owner_identity.subject.clone(),
            owner_identity: owner_identity.clone(),
            role_arn: req.role_arn,
            policy_json: req.policy_json,
            secret_salt,
            created_at,
            expires_at: req.expires_at,
            disabled: false,
            revoked: false,
        };
        self.create_sa_counted(&record).await?;

        let secret = self.derive_service_account_secret(&record.access_key, &record.secret_salt);
        Ok(ServiceAccountCreated {
            access_key: record.access_key.clone(),
            secret_access_key: contracts::SecretString::new(secret.as_str()),
            name: record.name.clone(),
            description: record.description.clone(),
            owner_subject: record.owner_subject.clone(),
            owner_provider: record.owner_identity.provider,
            owner_issuer: record.owner_identity.issuer.clone(),
            role_arn: record.role_arn.clone(),
            policy_json: record.policy_json.clone(),
            created_at: record.created_at,
            expires_at: record.expires_at,
            disabled: record.disabled,
            revoked: record.revoked,
        })
    }

    /// List managed service accounts visible to the caller (owner-only or all for admins).
    pub async fn list_service_accounts(&self, cookie: &str) -> Result<Vec<ServiceAccountSummary>> {
        let _permit = self.enter()?;
        let (access, identity_opt, _) = self.session_access_with_context(cookie, None).await?;
        self.check_read_allowed(&access.principal, Some(&access.upload_owner))?;
        let caller = Self::service_account_owner_identity(&access, identity_opt);

        let max_items = self.config.limits.max_service_accounts as usize;
        let mut out = Vec::new();
        let mut cursor = None;
        let mut scanned = 0usize;
        loop {
            let page = self.list(SA_PREFIX, cursor, 128).await?;
            for key in page.keys {
                if scanned >= max_items {
                    break;
                }
                scanned += 1;
                if let Some((record, _)) = self.json::<ServiceAccountRecord>(key).await?
                    && (access.is_admin || record.is_owned_by(&caller))
                {
                    out.push(record.to_summary());
                }
            }
            if page.next_cursor.is_none() || scanned >= max_items {
                break;
            }
            cursor = page.next_cursor;
        }
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.access_key.cmp(&b.access_key))
        });
        Ok(out)
    }

    /// Inspect one managed service account (owner or admin only; never returns secrets).
    pub async fn get_service_account(
        &self,
        cookie: &str,
        access_key: &str,
    ) -> Result<ServiceAccountSummary> {
        let _permit = self.enter()?;
        let (access, identity_opt, _) = self.session_access_with_context(cookie, None).await?;
        self.check_read_allowed(&access.principal, Some(&access.upload_owner))?;
        let caller = Self::service_account_owner_identity(&access, identity_opt);

        let key = sa_storage_key(access_key)?;
        let (record, _) = self
            .json::<ServiceAccountRecord>(key)
            .await?
            .ok_or(Error::NotFound)?;
        if !access.is_admin && !record.is_owned_by(&caller) {
            return Err(Error::Unauthorized);
        }
        Ok(record.to_summary())
    }

    /// Update a managed service account and immediately invalidate any cached signing session.
    pub async fn update_service_account(
        &self,
        cookie: &str,
        csrf: &str,
        access_key: &str,
        req: UpdateServiceAccountRequest,
    ) -> Result<ServiceAccountSummary> {
        let _permit = self.enter()?;
        let (access, identity_opt, _) =
            self.session_access_with_context(cookie, Some(csrf)).await?;
        self.check_write_allowed(&access.principal, Some(&access.upload_owner))?;
        let caller = Self::service_account_owner_identity(&access, identity_opt);

        let key = sa_storage_key(access_key)?;
        let (mut record, raw) = self
            .json::<ServiceAccountRecord>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        if !access.is_admin && !record.is_owned_by(&caller) {
            return Err(Error::Unauthorized);
        }
        if record.revoked {
            return Err(Error::Conflict(
                "service account is permanently revoked".into(),
            ));
        }

        if let Some(name) = req.name {
            record.name = validate_name(&name)?;
        }
        if let Some(description) = req.description {
            record.description = validate_description(&description)?;
        }
        if let Some(policy_opt) = req.policy_json {
            match policy_opt {
                Some(policy) => {
                    compile_policy_json(&policy)?;
                    record.policy_json = Some(policy);
                }
                None => {
                    record.policy_json = None;
                }
            }
        }
        if let Some(expires_opt) = req.expires_at {
            match expires_opt {
                Some(exp) => {
                    if exp <= crate::now()? {
                        return Err(Error::InvalidArgument(
                            "service account expires_at must be in the future".into(),
                        ));
                    }
                    record.expires_at = Some(exp);
                }
                None => {
                    record.expires_at = None;
                }
            }
        }
        if let Some(disabled) = req.disabled {
            record.disabled = disabled;
        }

        self.apply(vec![StateMutation {
            key,
            condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
            value: Some(records::encode(&record)?),
        }])
        .await?;
        self.bump_revocation_epoch_for_access(access_key).await?;
        Ok(record.to_summary())
    }

    /// Permanently revoke a managed service account and immediately invalidate its cache entry.
    pub async fn revoke_service_account(
        &self,
        cookie: &str,
        csrf: &str,
        access_key: &str,
    ) -> Result<()> {
        let _permit = self.enter()?;
        let (access, identity_opt, _) =
            self.session_access_with_context(cookie, Some(csrf)).await?;
        self.check_write_allowed(&access.principal, Some(&access.upload_owner))?;
        let caller = Self::service_account_owner_identity(&access, identity_opt);

        let key = sa_storage_key(access_key)?;
        let (mut record, raw) = self
            .json::<ServiceAccountRecord>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        if !access.is_admin && !record.is_owned_by(&caller) {
            return Err(Error::Unauthorized);
        }

        if !record.revoked {
            record.revoked = true;
            self.apply(vec![StateMutation {
                key,
                condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
                value: Some(records::encode(&record)?),
            }])
            .await?;
        }
        self.bump_revocation_epoch_for_access(access_key).await?;
        Ok(())
    }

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

    pub(crate) async fn revoke_service_accounts_for_scim_user(
        &self,
        user: &crate::scim::ScimUserRecord,
    ) -> Result<()> {
        let max_items = self.config.limits.max_service_accounts as usize;
        let mut cursor = None;
        let mut scanned = 0usize;
        loop {
            let page = self.list(SA_PREFIX, cursor, 128).await?;
            for key in page.keys {
                if scanned >= max_items {
                    break;
                }
                scanned += 1;
                for _ in 0..2 {
                    let Some((mut record, raw)) =
                        self.json::<ServiceAccountRecord>(key.clone()).await?
                    else {
                        break;
                    };
                    if record.revoked
                        || record.owner_identity.provider == IdentityProvider::Local
                        || !crate::scim::matches_scim_user(user, &record.owner_identity)
                    {
                        break;
                    }
                    record.revoked = true;
                    match self
                        .apply(vec![StateMutation {
                            key: key.clone(),
                            condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
                            value: Some(records::encode(&record)?),
                        }])
                        .await
                    {
                        Ok(()) => break,
                        Err(Error::Conflict(_)) => continue,
                        Err(err) => return Err(err),
                    }
                }
            }
            if page.next_cursor.is_none() || scanned >= max_items {
                break;
            }
            cursor = page.next_cursor;
        }
        Ok(())
    }
}
