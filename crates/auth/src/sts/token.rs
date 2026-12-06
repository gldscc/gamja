//! STS credential types, signing sessions, token derivation, and issued-record persistence.

use super::{CachedSigningSession, assume};
use crate::{
    Authority,
    identity::Identity,
    policy::{Mapping, Policy},
    records::Kind,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Serialize)]
pub struct TemporaryCredentials {
    pub access_key_id: String,
    #[serde(serialize_with = "contracts::secret::serialize_exposed")]
    pub secret_access_key: contracts::SecretString,
    pub session_token: String,
    pub expiration: u64,
    pub principal: String,
}

#[derive(Clone, Debug)]
pub struct SigningCredential {
    pub secret_key: contracts::SecretString,
    pub session_token: Option<String>,
    pub expires_at: Option<u64>,
    pub principal: String,
}

/// A signing identity and policy evaluated against one published authority view.
pub struct SigningSession {
    pub credential: SigningCredential,
    pub(super) policy: Arc<Policy>,
    pub(super) session_policy: Option<Arc<Policy>>,
    pub(super) session_policy_json: Option<String>,
    pub(super) identity: Option<Arc<Identity>>,
    pub(super) authz_principal: Option<contracts::authz::Principal>,
    pub(super) authorizer: Option<Arc<crate::authz::Authorizer>>,
    pub(super) rbac: Option<Arc<crate::rbac::Policy>>,
    pub(super) quarantine: Arc<contracts::QuarantineSet>,
    pub(crate) chain_depth: u8,
    pub(crate) role_arn: String,
    pub(crate) account_id: String,
    pub(crate) user_id: String,
    pub(crate) session_name: Option<String>,
}

impl SigningSession {
    pub fn role_arn(&self) -> &str {
        &self.role_arn
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    pub fn chain_depth(&self) -> u8 {
        self.chain_depth
    }

    pub fn session_policy(&self) -> Option<&Policy> {
        self.session_policy.as_deref()
    }

    /// Return the resolved role-only [`contracts::authz::Principal`] if issued against `AuthzStore`.
    pub fn authz_principal(&self) -> Option<&contracts::authz::Principal> {
        self.authz_principal.as_ref()
    }

    pub fn caller_arn(&self) -> String {
        assume::build_caller_identity_arn(
            &self.account_id,
            &self.role_arn,
            self.session_name.as_deref(),
            &self.user_id,
        )
    }

    /// Wait-free check whether this signing identity or its subject is quarantined.
    pub fn is_quarantined(&self) -> bool {
        self.quarantine.is_quarantined(&self.credential.principal)
            || self
                .identity
                .as_ref()
                .is_some_and(|id| self.quarantine.is_quarantined(&id.subject))
            || self.quarantine.is_quarantined(&self.user_id)
    }

    /// Enforce wait-free quarantine on a SigV4 action; returns canonical quarantine error on denial.
    pub fn check_quarantine(&self, action: &str) -> Result<()> {
        if self.is_quarantined()
            && (!contracts::iam_actions::is_read_only_s3_action(action)
                || self.quarantine.block_reads())
        {
            return Err(contracts::QuarantineSet::denied_error());
        }
        Ok(())
    }

    pub fn allows(&self, action: &str, resource: &str) -> Result<bool> {
        if let (Some(authorizer), Some(principal)) = (&self.authorizer, &self.authz_principal) {
            if self.check_quarantine(action).is_err() {
                return Ok(false);
            }
            let mut req = crate::authz::AuthzRequest::new(action, resource);
            if let Some(sp_json) = &self.session_policy_json {
                req = req.with_session_policy(sp_json);
            }
            let decision = authorizer.authorize(principal, &req)?;
            return Ok(decision.is_allow());
        }
        if self.check_quarantine(action).is_err() {
            return Ok(false);
        }
        let now = crate::now()?;
        if action.len() > 128
            || resource.len() > 4096
            || self.credential.expires_at.is_some_and(|exp| exp <= now)
            || !self.policy.allows(action, resource)
            || !self
                .session_policy
                .as_ref()
                .is_none_or(|sp| sp.allows(action, resource))
        {
            return Ok(false);
        }
        if let Some(rbac) = &self.rbac {
            let Some(identity) = &self.identity else {
                return Ok(false);
            };
            if identity.provider != crate::identity::IdentityProvider::Local {
                return Ok(rbac.bind(identity).service_action(action, resource, true));
            }
        }
        Ok(true)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Issued {
    pub(super) identity: Identity,
    pub(super) role_arn: String,
    pub(super) session_name: String,
    pub(super) expires: u64,
    pub(super) revoked: bool,
    #[serde(default)]
    pub(super) inline_policy_json: Option<String>,
    #[serde(default)]
    pub(super) session_policy_json: Option<String>,
    #[serde(default)]
    pub(super) chain_depth: u8,
    #[serde(default)]
    pub(super) assumed_via_sts: bool,
    #[serde(default)]
    pub(super) caller_principals: Vec<String>,
    #[serde(default)]
    pub(super) revocation_epoch: Option<u64>,
}

impl Issued {
    pub(super) fn authorized_by_mapping(&self, mapping: &Mapping) -> bool {
        if !mapping.enabled {
            return false;
        }
        if self.assumed_via_sts {
            let refs: Vec<&str> = self.caller_principals.iter().map(String::as_str).collect();
            mapping.trusts_principal(&refs)
        } else {
            mapping.matches(&self.identity)
        }
    }
}

pub(crate) const CREDENTIAL_PREFIX: &str = "auth/v1/credential/";

pub(crate) fn key(access: &str) -> Result<String> {
    if access.len() != 36
        || !access.starts_with("GJAS")
        || !access[4..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
    {
        return Err(Error::Unauthorized);
    }
    Ok(format!("{CREDENTIAL_PREFIX}{access}"))
}

pub(crate) fn validate_session_name(session_name: &str) -> Result<()> {
    if !(2..=64).contains(&session_name.len())
        || !session_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
    {
        return Err(Error::InvalidArgument(
            "invalid STS duration or role session name".into(),
        ));
    }
    Ok(())
}

impl Authority {
    pub(super) async fn persist_issued_credentials(
        &self,
        issued: Issued,
    ) -> Result<TemporaryCredentials> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(Error::backend)?;
        let access = format!(
            "GJAS{}",
            random
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>()
        );
        let principal = issued.identity.principal(&issued.role_arn);
        self.check_write_allowed(&principal, Some(&issued.identity.subject))?;
        let expires = issued.expires;
        self.create_counted(
            Kind::Credential,
            key(&access)?,
            &issued,
            self.config.limits.max_credentials,
        )
        .await?;
        if expires <= crate::now()? {
            return Err(Error::Unauthorized);
        }
        Ok(TemporaryCredentials {
            secret_access_key: contracts::SecretString::new(self.secret(&access)),
            session_token: self.token(&access),
            access_key_id: access,
            expiration: expires,
            principal,
        })
    }

    pub(super) fn secret(&self, access: &str) -> String {
        STANDARD.encode(self.signature("sts-secret", access.as_bytes()))
    }

    pub(super) fn token(&self, access: &str) -> String {
        URL_SAFE_NO_PAD.encode(self.signature("sts-token", access.as_bytes()))
    }

    pub(super) async fn issued(&self, access: &str) -> Result<Option<Issued>> {
        let key = match key(access) {
            Ok(key) => key,
            Err(Error::Unauthorized) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Some((issued, _)) = self.json::<Issued>(key).await? else {
            return Ok(None);
        };
        issued
            .identity
            .validate()
            .map_err(|_| Error::Corruption("invalid stored STS identity".into()))?;
        if issued.revoked || issued.expires <= crate::now()? {
            return Ok(None);
        }
        if issued.identity.provider != crate::identity::IdentityProvider::Local
            && self
                .scim_enrichment(&issued.identity)
                .await?
                .is_some_and(|s| !s.active)
        {
            self.sts_cache.invalidate_access(access);
            return Ok(None);
        }
        if let Some(inline_json) = issued.inline_policy_json.as_deref() {
            if issued.identity.provider == crate::identity::IdentityProvider::Local
                && self
                    .admin_record()
                    .await?
                    .is_none_or(|admin| admin.disabled)
            {
                return Ok(None);
            }
            Policy::parse(inline_json)
                .map_err(|_| Error::Corruption("invalid stored STS inline policy".into()))?;
            return Ok(Some(issued));
        }
        if let Some(role) = self.authz_store.resolve_role_by_arn(&issued.role_arn)? {
            if !role.enabled {
                return Ok(None);
            }
            return Ok(Some(issued));
        }
        if self
            .mapping(&issued.role_arn)
            .await?
            .is_none_or(|mapping| !issued.authorized_by_mapping(&mapping))
        {
            return Ok(None);
        }
        Ok(Some(issued))
    }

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
                for _ in 0..2 {
                    let Some((mut issued, raw)) = self.json::<Issued>(key.clone()).await? else {
                        break;
                    };
                    if issued.revoked
                        || issued.identity.provider == crate::identity::IdentityProvider::Local
                        || !crate::scim::matches_scim_user(user, &issued.identity)
                    {
                        break;
                    }
                    issued.revoked = true;
                    match self
                        .apply(vec![contracts::StateMutation {
                            key: key.clone(),
                            condition: contracts::StateCondition::Revision(
                                model::ChunkId::from_bytes(&raw),
                            ),
                            value: Some(crate::records::encode(&issued)?),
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

    pub(crate) fn signing_session_from_cached(
        &self,
        cached: &CachedSigningSession,
    ) -> SigningSession {
        SigningSession {
            credential: SigningCredential {
                secret_key: contracts::SecretString::new(cached.secret_key.clone()),
                session_token: cached.session_token.clone(),
                expires_at: cached.expires_at,
                principal: cached.principal.clone(),
            },
            policy: Arc::clone(&cached.policy),
            session_policy: cached.session_policy.as_ref().map(Arc::clone),
            session_policy_json: cached.session_policy_json.clone(),
            identity: cached.identity.as_ref().map(Arc::clone),
            authz_principal: cached.authz_principal.clone(),
            authorizer: cached
                .authz_principal
                .as_ref()
                .map(|_| Arc::clone(&self.authorizer)),
            rbac: self.active_rbac(),
            quarantine: Arc::clone(&self.quarantine),
            chain_depth: cached.chain_depth,
            role_arn: cached.role_arn.clone(),
            account_id: cached.account_id.clone(),
            user_id: cached.user_id.clone(),
            session_name: cached.session_name.clone(),
        }
    }
}
