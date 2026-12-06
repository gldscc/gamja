#![forbid(unsafe_code)]
//! Persistent CRUD and secret derivation for managed workload service accounts.

use super::{
    CreateServiceAccountRequest, SA_COUNTER_KEY, SA_PREFIX, ServiceAccountCreated,
    ServiceAccountRecord, ServiceAccountSummary, UpdateServiceAccountRequest, compile_policy_json,
    generate_access_key, generate_secret_salt, sa_storage_key, validate_description, validate_name,
};
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
    records,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{StateCondition, StateMutation};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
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
        let (access, identity_opt) = self.session_access_with_context(cookie, Some(csrf)).await?;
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

        let target_arn = req
            .role_arn
            .as_deref()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("arn:gamja:iam::root:service-account/{name}"));
        if !access.allows("iam:CreateServiceAccount", &target_arn) {
            return Err(Error::Unauthorized);
        }

        let owner_identity = Self::service_account_owner_identity(&access, identity_opt);
        if let Some(role_arn) = &req.role_arn {
            if contracts::authz::canonical_role_key(role_arn).is_err() {
                return Err(Error::InvalidArgument(
                    "invalid service account role_arn".into(),
                ));
            }
            let role = self
                .authz_store
                .resolve_role_by_arn(role_arn)?
                .filter(|r| r.enabled)
                .ok_or(Error::Unauthorized)?;
            if !access.is_admin && !access.allows("iam:PassRole", &role.arn()) {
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
        let (access, identity_opt) = self.session_access_with_context(cookie, None).await?;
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
        let (access, identity_opt) = self.session_access_with_context(cookie, None).await?;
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
        let (access, identity_opt) = self.session_access_with_context(cookie, Some(csrf)).await?;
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
        let (access, identity_opt) = self.session_access_with_context(cookie, Some(csrf)).await?;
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
}
