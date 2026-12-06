#![forbid(unsafe_code)]
//! SigV4 `CredentialProvider` with fail-closed `QuarantineSet` enforcement.

use crate::shield::{GatewayShieldDetector, RecentWriterTracker};
use contracts::iam_actions::is_read_only_s3_action;
use gateway_kit::security::SecuritySyncTracker;
use model::{Error, Result, crypto::ct_eq, time::now_ms};
use std::{collections::HashMap, sync::Arc};

pub(crate) struct GatewayCredentialProvider {
    authority: Option<Arc<auth::Authority>>,
    static_credentials: HashMap<String, Arc<s3::Credential>>,
    quarantine: Arc<contracts::QuarantineSet>,
    writers: Arc<RecentWriterTracker>,
    shield: Arc<GatewayShieldDetector>,
    sync_tracker: Arc<SecuritySyncTracker>,
}

impl GatewayCredentialProvider {
    pub(crate) fn new(
        authority: Option<Arc<auth::Authority>>,
        credentials: &[s3::Credential],
        quarantine: Arc<contracts::QuarantineSet>,
        writers: Arc<RecentWriterTracker>,
        shield: Arc<GatewayShieldDetector>,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Self {
        let mut static_credentials = HashMap::with_capacity(credentials.len());
        for grant in credentials {
            static_credentials
                .entry(grant.access_key.clone())
                .or_insert_with(|| Arc::new(grant.clone()));
        }
        Self {
            authority,
            static_credentials,
            quarantine,
            writers,
            shield,
            sync_tracker,
        }
    }

    fn is_quarantined_for_action(
        &self,
        principal: &str,
        access_key: &str,
        action: &str,
        resource: &str,
    ) -> bool {
        let read_only = is_read_only_s3_action(action);
        let check_local = !read_only || self.quarantine.block_reads();
        let check_auth = self
            .authority
            .as_ref()
            .is_some_and(|a| !read_only || a.quarantine_blocks_reads());
        if !check_local && !check_auth {
            return false;
        }
        let bucket = parse_s3_resource(resource).0.unwrap_or("");
        if self.shield.is_exempt(principal, bucket) || self.shield.is_exempt(access_key, bucket) {
            return false;
        }
        if check_local
            && (self.quarantine.is_quarantined(principal)
                || self.quarantine.is_quarantined(access_key))
        {
            return true;
        }
        if check_auth
            && let Some(auth) = &self.authority
            && (auth.is_quarantined(principal) || auth.is_quarantined(access_key))
        {
            return true;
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

    fn static_grant(&self, access: &str) -> Option<&Arc<s3::Credential>> {
        self.static_credentials.get(access)
    }

    fn static_allows(grant: &s3::Credential, is_write: bool, bucket: Option<&str>) -> bool {
        match bucket {
            Some(bucket) => {
                grant.buckets.iter().any(|b| b == bucket)
                    && if is_write { grant.write } else { grant.read }
            }
            None => !is_write && grant.read,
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
            let sync_tracker = Arc::clone(&self.sync_tracker);
            let access_owned = access.to_owned();
            let principal_for_policy = principal.clone();

            return Ok(Some(s3::RequestCredential {
                credential: s3::SigningCredential {
                    secret_key,
                    session_token,
                    expires_at,
                    principal,
                },
                policy: Box::new(move |ctx: &s3::S3AuthContext<'_>| {
                    if sync_tracker.is_stale_configured(now_ms()) {
                        return Ok(false);
                    }
                    let read_only = is_read_only_s3_action(ctx.action);
                    let (parsed_bucket, parsed_key) = parse_s3_resource(ctx.resource);
                    let check_local = !read_only || quarantine.block_reads();
                    let check_auth = !read_only || authority.quarantine_blocks_reads();
                    if check_local || check_auth {
                        let bucket = parsed_bucket.unwrap_or("");
                        let exempt = shield.is_exempt(&principal_for_policy, bucket)
                            || shield.is_exempt(&access_owned, bucket);
                        if !exempt {
                            if check_local
                                && (quarantine.is_quarantined(&principal_for_policy)
                                    || quarantine.is_quarantined(&access_owned))
                            {
                                return Ok(false);
                            }
                            if check_auth
                                && (authority.is_quarantined(&principal_for_policy)
                                    || authority.is_quarantined(&access_owned))
                            {
                                return Ok(false);
                            }
                        }
                    }
                    let allowed = if let Some(authz_principal) = session.authz_principal() {
                        eval_authorizer_with_policies(
                            authority.authorizer(),
                            authz_principal,
                            ctx,
                            session.inline_policy_json(),
                            session.session_policy_json(),
                        )?
                    } else {
                        session.allows(ctx.action, ctx.resource)?
                    };
                    if allowed
                        && !read_only
                        && let (Some(bucket), Some(key)) = (parsed_bucket, parsed_key)
                    {
                        writers.record(bucket, key, &principal_for_policy);
                    }
                    Ok(allowed)
                }),
            }));
        }

        let grant = Arc::clone(self.static_grant(access).ok_or(Error::NotFound)?);
        let quarantine = Arc::clone(&self.quarantine);
        let writers = Arc::clone(&self.writers);
        let shield = Arc::clone(&self.shield);
        let sync_tracker = Arc::clone(&self.sync_tracker);
        let principal = grant.access_key.clone();
        Ok(Some(s3::RequestCredential {
            credential: s3::SigningCredential {
                secret_key: grant.secret_key.clone(),
                session_token: None,
                expires_at: None,
                principal,
            },
            policy: Box::new(move |ctx: &s3::S3AuthContext<'_>| {
                if sync_tracker.is_stale_configured(now_ms()) {
                    return Ok(false);
                }
                let read_only = is_read_only_s3_action(ctx.action);
                let (parsed_bucket, parsed_key) = parse_s3_resource(ctx.resource);
                if (!read_only || quarantine.block_reads())
                    && !shield.is_exempt(&grant.access_key, parsed_bucket.unwrap_or(""))
                    && quarantine.is_quarantined(&grant.access_key)
                {
                    return Ok(false);
                }
                let allowed = Self::static_allows(&grant, !read_only, parsed_bucket);
                if allowed
                    && !read_only
                    && let (Some(bucket), Some(key)) = (parsed_bucket, parsed_key)
                {
                    writers.record(bucket, key, &grant.access_key);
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
        let ctx = s3::S3AuthContext::new(action, resource);
        self.authorize_context(access, token, &ctx).await
    }

    async fn authorize_context(
        &self,
        access: &str,
        token: Option<&str>,
        ctx: &s3::S3AuthContext<'_>,
    ) -> Result<bool> {
        if self.sync_tracker.is_stale_configured(now_ms()) {
            return Ok(false);
        }
        if let Some(auth) = &self.authority {
            let Some(session) = auth.signing_session(access).await? else {
                return Ok(false);
            };
            let token_ok = match (session.credential.session_token.as_deref(), token) {
                (Some(expected), Some(supplied)) => ct_eq(expected.as_bytes(), supplied.as_bytes()),
                (None, None) => true,
                _ => false,
            };
            if !token_ok {
                return Ok(false);
            }
            let principal_str = session.credential.principal.as_str();
            if self.is_quarantined_for_action(principal_str, access, ctx.action, ctx.resource) {
                return Ok(false);
            }
            let allowed = if let Some(authz_principal) = session.authz_principal() {
                eval_authorizer_blocking(
                    auth.authorizer(),
                    authz_principal,
                    ctx,
                    session.inline_policy_json(),
                    session.session_policy_json(),
                )?
            } else {
                session.allows(ctx.action, ctx.resource)?
            };
            if allowed {
                self.record_writer_if_mutating(principal_str, ctx.action, ctx.resource);
            }
            return Ok(allowed);
        }
        let Some(grant) = self.static_grant(access) else {
            return Ok(false);
        };
        if self.is_quarantined_for_action(&grant.access_key, access, ctx.action, ctx.resource) {
            return Ok(false);
        }
        let read_only = is_read_only_s3_action(ctx.action);
        let (parsed_bucket, parsed_key) = parse_s3_resource(ctx.resource);
        let allowed = Self::static_allows(grant, !read_only, parsed_bucket);
        if allowed
            && !read_only
            && let (Some(bucket), Some(key)) = (parsed_bucket, parsed_key)
        {
            self.writers.record(bucket, key, &grant.access_key);
        }
        Ok(allowed)
    }

    async fn resolve_principal(
        &self,
        access: &str,
        token: Option<&str>,
    ) -> Result<Option<contracts::authz::Principal>> {
        let Some(auth) = &self.authority else {
            return Ok(None);
        };
        let Some(session) = auth.signing_session(access).await? else {
            return Ok(None);
        };
        let token_ok = match (session.credential.session_token.as_deref(), token) {
            (Some(expected), Some(supplied)) => ct_eq(expected.as_bytes(), supplied.as_bytes()),
            (None, None) => true,
            _ => false,
        };
        if !token_ok {
            return Ok(None);
        }
        Ok(session.authz_principal().cloned())
    }
}

fn eval_authorizer_with_policies(
    authorizer: &auth::authz::Authorizer,
    principal: &contracts::authz::Principal,
    ctx: &s3::S3AuthContext<'_>,
    inline_policy_json: Option<&str>,
    session_policy_json: Option<&str>,
) -> Result<bool> {
    ctx.with_authz_request(session_policy_json, |req| {
        let req = match inline_policy_json {
            Some(inline) => req.with_inline_policy(inline),
            None => req,
        };
        authorizer.authorize(principal, &req)
    })
    .map(|decision| decision.is_allow())
}

fn eval_authorizer_blocking(
    authorizer: &auth::authz::Authorizer,
    principal: &contracts::authz::Principal,
    ctx: &s3::S3AuthContext<'_>,
    inline_policy_json: Option<&str>,
    session_policy_json: Option<&str>,
) -> Result<bool> {
    let run = || {
        eval_authorizer_with_policies(
            authorizer,
            principal,
            ctx,
            inline_policy_json,
            session_policy_json,
        )
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(run)
        }
        _ => run(),
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::security_shield::{QuarantineTarget, QuarantinedPrincipal};
    use s3::CredentialProvider;

    #[tokio::test]
    async fn static_provider_enforces_quarantine_short_circuits_reads_and_tracks_writers() {
        let quarantine = Arc::new(contracts::QuarantineSet::new());
        let writers = Arc::new(RecentWriterTracker::new());
        let shield = Arc::new(GatewayShieldDetector::with_defaults());
        let creds = vec![s3::Credential {
            access_key: "ak-hot".into(),
            secret_key: "sk-hot".into(),
            buckets: vec!["docs".into()],
            read: true,
            write: true,
        }];
        let sync_tracker = Arc::new(SecuritySyncTracker::with_default_staleness(now_ms()));
        let provider = GatewayCredentialProvider::new(
            None,
            &creds,
            Arc::clone(&quarantine),
            Arc::clone(&writers),
            Arc::clone(&shield),
            sync_tracker,
        );

        let rc = provider
            .request_credential("ak-hot")
            .await
            .unwrap()
            .unwrap();
        assert!(
            (rc.policy)(&s3::S3AuthContext::new(
                "s3:GetObject",
                "arn:aws:s3:::docs/a.txt"
            ))
            .unwrap()
        );
        assert!(
            (rc.policy)(&s3::S3AuthContext::new(
                "s3:PutObject",
                "arn:aws:s3:::docs/a.txt"
            ))
            .unwrap()
        );
        assert_eq!(writers.take_or_fallback("docs", "a.txt"), "ak-hot");

        quarantine
            .quarantine(QuarantinedPrincipal {
                target: QuarantineTarget {
                    principal_id: "ak-hot".into(),
                    reason: "burst".into(),
                    worm_lock_id: None,
                },
                incident_id: "inc-1".into(),
                quarantined_at_ms: 1_700_000_000_000,
                quarantined_by: "test".into(),
            })
            .unwrap();
        // Default block_reads == false: reads remain allowed, writes blocked.
        assert!(
            (rc.policy)(&s3::S3AuthContext::new(
                "s3:GetObject",
                "arn:aws:s3:::docs/a.txt"
            ))
            .unwrap()
        );
        assert!(
            !(rc.policy)(&s3::S3AuthContext::new(
                "s3:PutObject",
                "arn:aws:s3:::docs/a.txt"
            ))
            .unwrap()
        );
        // With block_reads == true: reads are also blocked.
        quarantine.set_block_reads(true);
        assert!(
            !(rc.policy)(&s3::S3AuthContext::new(
                "s3:GetObject",
                "arn:aws:s3:::docs/a.txt"
            ))
            .unwrap()
        );
        assert!(provider.request_credential("missing").await.is_err());
    }
}
