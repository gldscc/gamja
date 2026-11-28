//! Local temporary S3 credentials issued only after external JWT and mapping checks.
use crate::{
    Authority,
    identity::Identity,
    policy::Policy,
    records::{self, Kind},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
#[derive(Serialize)]
pub struct TemporaryCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expiration: u64,
    pub principal: String,
}
pub struct SigningCredential {
    pub secret_key: String,
    pub session_token: Option<String>,
    pub expires_at: Option<u64>,
    pub principal: String,
}
/// A signing identity and policy evaluated against one published authority view.
pub struct SigningSession {
    pub credential: SigningCredential,
    policy: Policy,
    issued: Issued,
    rbac: Option<Arc<crate::rbac::Policy>>,
    quarantine: Arc<crate::quarantine::QuarantineSet>,
}
impl SigningSession {
    /// Wait-free check whether this signing identity or its subject is quarantined.
    pub fn is_quarantined(&self) -> bool {
        self.quarantine.is_quarantined(&self.credential.principal)
            || self
                .quarantine
                .is_quarantined(&self.issued.identity.subject)
    }

    /// Enforce wait-free quarantine on a SigV4 action; returns canonical quarantine error on denial.
    pub fn check_quarantine(&self, action: &str) -> Result<()> {
        if self.is_quarantined()
            && (!crate::quarantine::is_read_only_s3_action(action) || self.quarantine.block_reads())
        {
            return Err(crate::quarantine::QuarantineSet::denied_error());
        }
        Ok(())
    }

    pub fn allows(&self, action: &str, resource: &str) -> Result<bool> {
        if self.check_quarantine(action).is_err() {
            return Ok(false);
        }
        Ok(action.len() <= 128
            && resource.len() <= 4096
            && self.issued.expires > crate::now()?
            && self.policy.allows(action, resource)
            && self
                .rbac
                .as_ref()
                .is_none_or(|p| p.bind(&self.issued.identity).s3(action, resource, true)))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Issued {
    identity: Identity,
    role_arn: String,
    session_name: String,
    expires: u64,
    revoked: bool,
}
fn key(access: &str) -> Result<String> {
    if access.len() != 36
        || !access.starts_with("GJAS")
        || !access[4..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
    {
        return Err(Error::Unauthorized);
    }
    Ok(format!("auth/v1/credential/{access}"))
}
impl Authority {
    pub async fn assume_role_with_web_identity(
        &self,
        token: &str,
        role: &str,
        session_name: &str,
        duration_seconds: u64,
    ) -> Result<TemporaryCredentials> {
        let _permit = self.enter()?;
        if duration_seconds > self.config.credential_max_ttl.as_secs()
            || !(900..=3600).contains(&duration_seconds)
            || !(2..=64).contains(&session_name.len())
            || !session_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
        {
            return Err(Error::InvalidArgument(
                "invalid STS duration or role session name",
            ));
        }
        let (identity, token_exp) = self.verify_external(token, None).await?;
        let mapping = self
            .mapping(role)
            .await?
            .filter(|mapping| mapping.matches(&identity))
            .ok_or(Error::Unauthorized)?;
        let expires = (crate::now()?
            + duration_seconds.min(self.config.credential_max_ttl.as_secs()))
        .min(token_exp);
        if expires <= crate::now()? {
            return Err(Error::Unauthorized);
        }
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|e| Error::Backend(Box::new(e)))?;
        let access = format!(
            "GJAS{}",
            random
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>()
        );
        let principal = identity.principal(role);
        self.check_write_allowed(&principal, Some(&identity.subject))?;
        self.create_counted(
            Kind::Credential,
            key(&access)?,
            &Issued {
                identity,
                role_arn: mapping.role_arn,
                session_name: session_name.into(),
                expires,
                revoked: false,
            },
            self.config.max_credentials,
        )
        .await?;
        if expires <= crate::now()? {
            return Err(Error::Unauthorized);
        }
        Ok(TemporaryCredentials {
            secret_access_key: self.secret(&access),
            session_token: self.token(&access),
            access_key_id: access,
            expiration: expires,
            principal,
        })
    }
    fn secret(&self, access: &str) -> String {
        STANDARD.encode(self.signature("sts-secret", access.as_bytes()))
    }
    fn token(&self, access: &str) -> String {
        URL_SAFE_NO_PAD.encode(self.signature("sts-token", access.as_bytes()))
    }
    async fn issued(&self, access: &str) -> Result<Option<Issued>> {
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
        if self
            .mapping(&issued.role_arn)
            .await?
            .is_none_or(|mapping| !mapping.matches(&issued.identity))
        {
            return Ok(None);
        }
        Ok(Some(issued))
    }
    pub async fn signing_session(&self, access: &str) -> Result<Option<SigningSession>> {
        let _request = self.enter()?;
        let key = match key(access) {
            Ok(key) => key,
            Err(Error::Unauthorized) => return Ok(None),
            Err(error) => return Err(error),
        };
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        let (issued, policy) = match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut session = None;
            store.read_inline(&mut |lookup| {
                let Some(raw) = lookup(&key)? else {
                    return Ok(());
                };
                let issued: Issued = records::decode(&raw)?;
                drop(raw);
                issued
                    .identity
                    .validate()
                    .map_err(|_| Error::Corruption("invalid stored STS identity".into()))?;
                if issued.revoked || issued.expires <= crate::now()? {
                    return Ok(());
                }
                if !crate::policy::valid_role(&issued.role_arn) {
                    return Err(Error::Unauthorized);
                }
                let Some(raw) = lookup(&crate::session::mapping_key(&issued.role_arn))? else {
                    return Ok(());
                };
                let mapping: crate::policy::Mapping = records::decode(&raw)?;
                let policy = mapping
                    .validated_policy()
                    .map_err(|_| Error::Corruption("invalid stored permission mapping".into()))?;
                if mapping.role_arn != issued.role_arn {
                    return Err(Error::Corruption("permission mapping key mismatch".into()));
                }
                if mapping.matches(&issued.identity) {
                    session = Some((issued, policy));
                }
                Ok(())
            })?;
            Ok::<_, Error>(session)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))??
        {
            Some(session) => session,
            None => return Ok(None),
        };
        Ok(Some(SigningSession {
            credential: SigningCredential {
                secret_key: self.secret(access),
                session_token: Some(self.token(access)),
                expires_at: Some(issued.expires),
                principal: issued.identity.principal(&issued.role_arn),
            },
            issued,
            policy,
            rbac: self.active_rbac(),
            quarantine: Arc::clone(&self.quarantine),
        }))
    }

    pub async fn lookup(&self, access: &str) -> Result<Option<SigningCredential>> {
        let _permit = self.enter()?;
        Ok(self.issued(access).await?.map(|issued| SigningCredential {
            secret_key: self.secret(access),
            session_token: Some(self.token(access)),
            expires_at: Some(issued.expires),
            principal: issued.identity.principal(&issued.role_arn),
        }))
    }
    pub async fn authorize(
        &self,
        access: &str,
        token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        let _permit = self.enter()?;
        if action.len() > 128 || resource.len() > 4096 {
            return Ok(false);
        }
        let Some(issued) = self.issued(access).await? else {
            return Ok(false);
        };
        let Some(tag) = token
            .filter(|token| token.len() <= 64)
            .and_then(|token| URL_SAFE_NO_PAD.decode(token).ok())
        else {
            return Ok(false);
        };
        if !self.verify_signature("sts-token", access.as_bytes(), &tag) {
            return Ok(false);
        }
        let principal = issued.identity.principal(&issued.role_arn);
        if (self.quarantine.is_quarantined(&principal)
            || self.quarantine.is_quarantined(&issued.identity.subject))
            && (!crate::quarantine::is_read_only_s3_action(action) || self.quarantine.block_reads())
        {
            return Ok(false);
        }
        let mapping = self
            .mapping(&issued.role_arn)
            .await?
            .ok_or(Error::Unauthorized)?;
        Ok(mapping.matches(&issued.identity)
            && Policy::parse(&mapping.policy_json)?.allows(action, resource)
            && self
                .config
                .rbac
                .as_ref()
                .is_none_or(|p| p.bind(&issued.identity).s3(action, resource, true)))
    }
    pub async fn revoke(&self, cookie: &str, csrf: &str, access: &str) -> Result<()> {
        let _permit = self.enter()?;
        self.require_resource(cookie, Some(csrf), "credentials", "delete", access)
            .await?;
        let key = key(access)?;
        let (mut issued, raw) = self
            .json::<Issued>(key.clone())
            .await?
            .ok_or(Error::NotFound)?;
        issued.revoked = true;
        self.apply(vec![contracts::StateMutation {
            key,
            condition: contracts::StateCondition::Revision(model::ChunkId::from_bytes(&raw)),
            value: Some(records::encode(&issued)?),
        }])
        .await
    }
}
