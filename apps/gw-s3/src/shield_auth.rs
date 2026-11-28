#![forbid(unsafe_code)]
//! SigV4 `CredentialProvider` with fail-closed `QuarantineSet` enforcement and agent sync.

use crate::shield::{GatewayShieldDetector, RecentWriterTracker};
use contracts::{StateStore, security_shield::QuarantinedPrincipal};
use model::{Error, Result};
use std::sync::Arc;

const SHIELD_STATE_NS: &str = "__gamja_shield";

pub(crate) struct GatewayCredentialProvider {
    pub authority: Option<Arc<auth::Authority>>,
    pub static_credentials: Vec<s3::Credential>,
    pub quarantine: Arc<auth::QuarantineSet>,
    pub writers: Arc<RecentWriterTracker>,
    pub shield: Arc<GatewayShieldDetector>,
}

impl GatewayCredentialProvider {
    fn is_quarantined_for_action(
        &self,
        principal: &str,
        access_key: &str,
        action: &str,
        resource: &str,
    ) -> bool {
        let bucket = parse_s3_resource(resource).0.unwrap_or("");
        if self.shield.is_exempt(principal, bucket) || self.shield.is_exempt(access_key, bucket) {
            return false;
        }
        let read_only = is_read_only_s3_action(action);
        let local_blocked = (self.quarantine.is_quarantined(principal)
            || self.quarantine.is_quarantined(access_key))
            && (!read_only || self.quarantine.block_reads());
        if local_blocked {
            return true;
        }
        if let Some(auth) = &self.authority {
            let auth_blocked = (auth.is_quarantined(principal) || auth.is_quarantined(access_key))
                && (!read_only || auth.quarantine_blocks_reads());
            if auth_blocked {
                return true;
            }
        }
        false
    }

    fn record_writer_if_mutating(&self, principal: &str, action: &str, resource: &str) {
        if is_read_only_s3_action(action) {
            return;
        }
        if let (Some(bucket), Some(key)) = parse_s3_resource(resource) {
            self.writers.record(bucket, key, principal);
        }
    }

    fn static_grant(&self, access: &str) -> Option<&s3::Credential> {
        self.static_credentials
            .iter()
            .find(|c| c.access_key == access)
    }

    fn static_allows(grant: &s3::Credential, action: &str, resource: &str) -> bool {
        let is_write = !is_read_only_s3_action(action);
        match parse_s3_resource(resource) {
            (Some(bucket), _) => {
                grant.buckets.iter().any(|b| b == bucket)
                    && if is_write { grant.write } else { grant.read }
            }
            (None, _) => !is_write && grant.read,
        }
    }
}

#[async_trait::async_trait]
impl s3::CredentialProvider for GatewayCredentialProvider {
    async fn request_credential(&self, access: &str) -> Result<Option<s3::RequestCredential>> {
        if let Some(auth) = &self.authority {
            let mut session = auth.signing_session(access).await?.ok_or(Error::NotFound)?;
            let principal = std::mem::take(&mut session.credential.principal);
            let secret_key = std::mem::take(&mut session.credential.secret_key);
            let session_token = session.credential.session_token.take();
            let expires_at = session.credential.expires_at;
            let quarantine = Arc::clone(&self.quarantine);
            let authority = Arc::clone(auth);
            let writers = Arc::clone(&self.writers);
            let shield = Arc::clone(&self.shield);
            let access_owned = access.to_owned();
            let principal_for_policy = principal.clone();

            return Ok(Some(s3::RequestCredential {
                credential: s3::SigningCredential {
                    secret_key,
                    session_token,
                    expires_at,
                    principal,
                },
                policy: Box::new(move |action, resource| {
                    let read_only = is_read_only_s3_action(action);
                    let bucket = parse_s3_resource(resource).0.unwrap_or("");
                    let exempt = shield.is_exempt(&principal_for_policy, bucket)
                        || shield.is_exempt(&access_owned, bucket);
                    if !exempt
                        && (quarantine.is_quarantined(&principal_for_policy)
                            || quarantine.is_quarantined(&access_owned))
                        && (!read_only || quarantine.block_reads())
                    {
                        return Ok(false);
                    }
                    if !exempt
                        && (authority.is_quarantined(&principal_for_policy)
                            || authority.is_quarantined(&access_owned))
                        && (!read_only || authority.quarantine_blocks_reads())
                    {
                        return Ok(false);
                    }
                    let allowed = session.allows(action, resource)?;
                    if allowed
                        && !read_only
                        && let (Some(bucket), Some(key)) = parse_s3_resource(resource)
                    {
                        writers.record(bucket, key, &principal_for_policy);
                    }
                    Ok(allowed)
                }),
            }));
        }

        let grant = self.static_grant(access).cloned().ok_or(Error::NotFound)?;
        let quarantine = Arc::clone(&self.quarantine);
        let writers = Arc::clone(&self.writers);
        let shield = Arc::clone(&self.shield);
        let principal = grant.access_key.clone();
        Ok(Some(s3::RequestCredential {
            credential: s3::SigningCredential {
                secret_key: grant.secret_key.clone(),
                session_token: None,
                expires_at: None,
                principal: principal.clone(),
            },
            policy: Box::new(move |action, resource| {
                let read_only = is_read_only_s3_action(action);
                let bucket = parse_s3_resource(resource).0.unwrap_or("");
                if !shield.is_exempt(&principal, bucket)
                    && quarantine.is_quarantined(&principal)
                    && (!read_only || quarantine.block_reads())
                {
                    return Ok(false);
                }
                let allowed = Self::static_allows(&grant, action, resource);
                if allowed
                    && !read_only
                    && let (Some(bucket), Some(key)) = parse_s3_resource(resource)
                {
                    writers.record(bucket, key, &principal);
                }
                Ok(allowed)
            }),
        }))
    }

    async fn lookup(&self, access: &str) -> Result<Option<s3::SigningCredential>> {
        if let Some(auth) = &self.authority {
            return Ok(auth
                .lookup(access)
                .await?
                .map(|credential| s3::SigningCredential {
                    secret_key: credential.secret_key,
                    session_token: credential.session_token,
                    expires_at: credential.expires_at,
                    principal: credential.principal,
                }));
        }
        Ok(self
            .static_grant(access)
            .map(|grant| s3::SigningCredential {
                secret_key: grant.secret_key.clone(),
                session_token: None,
                expires_at: None,
                principal: grant.access_key.clone(),
            }))
    }

    async fn authorize(
        &self,
        access: &str,
        token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        if let Some(auth) = &self.authority {
            let principal = auth
                .lookup(access)
                .await?
                .map(|c| c.principal)
                .unwrap_or_else(|| access.to_owned());
            if self.is_quarantined_for_action(&principal, access, action, resource) {
                return Ok(false);
            }
            let allowed = auth.authorize(access, token, action, resource).await?;
            if allowed {
                self.record_writer_if_mutating(&principal, action, resource);
            }
            return Ok(allowed);
        }
        let Some(grant) = self.static_grant(access) else {
            return Ok(false);
        };
        if self.is_quarantined_for_action(&grant.access_key, access, action, resource) {
            return Ok(false);
        }
        let allowed = Self::static_allows(grant, action, resource);
        if allowed {
            self.record_writer_if_mutating(&grant.access_key, action, resource);
        }
        Ok(allowed)
    }
}

pub(crate) fn is_read_only_s3_action(action: &str) -> bool {
    matches!(
        action,
        "s3:GetObject"
            | "s3:GetObjectVersion"
            | "s3:GetObjectAttributes"
            | "s3:GetObjectTagging"
            | "s3:GetBucketLocation"
            | "s3:ListBucket"
            | "s3:ListBucketVersions"
            | "s3:ListBucketMultipartUploads"
            | "s3:ListMultipartUploadParts"
            | "s3:ListAllMyBuckets"
            | "s3:HeadObject"
            | "s3:HeadBucket"
    )
}

pub(crate) fn parse_s3_resource(resource: &str) -> (Option<&str>, Option<&str>) {
    let Some(rest) = resource.strip_prefix("arn:aws:s3:::") else {
        return (None, None);
    };
    if rest.is_empty() {
        return (None, None);
    }
    match rest.split_once('/') {
        Some((bucket, key)) => (Some(bucket), (!key.is_empty()).then_some(key)),
        None => (Some(rest), None),
    }
}

pub(crate) fn sync_quarantine_from_agent(
    pool: &transport::AgentPool,
    quarantine: &auth::QuarantineSet,
    authority: Option<&auth::Authority>,
) -> Result<()> {
    let store = pool.pooled_state(SHIELD_STATE_NS)?;
    let Some(bytes) = store.load("quarantine_list")? else {
        return Ok(());
    };
    let records: Vec<QuarantinedPrincipal> = serde_json::from_slice(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid quarantine_list JSON from agent"))?;
    quarantine.replace_list(records.clone())?;
    if let Some(auth) = authority {
        auth.replace_quarantine_list(records)?;
    }
    Ok(())
}
