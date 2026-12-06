#![forbid(unsafe_code)]
//! SigV4 `CredentialProvider` with fail-closed `QuarantineSet` enforcement.

use crate::shield::{GatewayShieldDetector, RecentWriterTracker};
use contracts::iam_actions::is_read_only_s3_action;
use gateway_kit::security::SecuritySyncTracker;
use model::{Error, Result, crypto::ct_eq, time::now_ms};
use std::sync::Arc;

pub(crate) struct GatewayCredentialProvider {
    authority: Arc<auth::Authority>,
    quarantine: Arc<contracts::QuarantineSet>,
    writers: Arc<RecentWriterTracker>,
    shield: Arc<GatewayShieldDetector>,
    sync_tracker: Arc<SecuritySyncTracker>,
}

impl GatewayCredentialProvider {
    pub(crate) fn new(
        authority: Arc<auth::Authority>,
        quarantine: Arc<contracts::QuarantineSet>,
        writers: Arc<RecentWriterTracker>,
        shield: Arc<GatewayShieldDetector>,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Self {
        Self {
            authority,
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
        let check_auth = !read_only || self.authority.quarantine_blocks_reads();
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
        check_auth
            && (self.authority.is_quarantined(principal)
                || self.authority.is_quarantined(access_key))
    }

    fn record_writer_if_mutating(&self, principal: &str, action: &str, resource: &str) {
        if is_read_only_s3_action(action) {
            return;
        }
        if let (Some(bucket), Some(key)) = parse_s3_resource(resource) {
            self.writers.record(bucket, key, principal);
        }
    }
}

#[async_trait::async_trait]
impl s3::CredentialProvider for GatewayCredentialProvider {
    async fn request_credential(&self, access: &str) -> Result<Option<s3::RequestCredential>> {
        let mut session = self
            .authority
            .signing_session(access)
            .await?
            .ok_or(Error::NotFound)?;
        let principal = std::mem::take(&mut session.credential.principal);
        let secret_key = std::mem::take(&mut session.credential.secret_key);
        let session_token = session.credential.session_token.take();
        let expires_at = session.credential.expires_at;
        let quarantine = Arc::clone(&self.quarantine);
        let authority = Arc::clone(&self.authority);
        let writers = Arc::clone(&self.writers);
        let shield = Arc::clone(&self.shield);
        let sync_tracker = Arc::clone(&self.sync_tracker);
        let access_owned = access.to_owned();
        let principal_for_policy = principal.clone();

        Ok(Some(s3::RequestCredential {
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
        }))
    }

    async fn lookup(&self, access: &str) -> Result<Option<s3::SigningCredential>> {
        Ok(self
            .authority
            .lookup(access)
            .await?
            .map(|credential| s3::SigningCredential {
                secret_key: credential.secret_key,
                session_token: credential.session_token,
                expires_at: credential.expires_at,
                principal: credential.principal,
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
        let Some(session) = self.authority.signing_session(access).await? else {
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
                self.authority.authorizer(),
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
        Ok(allowed)
    }

    async fn resolve_principal(
        &self,
        access: &str,
        token: Option<&str>,
    ) -> Result<Option<contracts::authz::Principal>> {
        let Some(session) = self.authority.signing_session(access).await? else {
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
    use bytes::Bytes;
    use contracts::{
        StateCondition, StateMutation, StatePage, StateStore, StateValue,
        security_shield::{QuarantineTarget, QuarantinedPrincipal},
    };
    use parking_lot::Mutex;
    use s3::CredentialProvider;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct TestState(Mutex<BTreeMap<String, Vec<u8>>>);

    impl StateStore for TestState {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            Ok(self.0.lock().get(key).cloned().map(Bytes::from))
        }
        fn save(&self, key: &str, value: &[u8]) -> Result<()> {
            self.0.lock().insert(key.to_owned(), value.to_vec());
            Ok(())
        }
        fn remove(&self, key: &str) -> Result<()> {
            self.0.lock().remove(key);
            Ok(())
        }
        fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
            let g = self.0.lock();
            let mut keys: Vec<String> = g
                .keys()
                .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
                .take(limit + 1)
                .cloned()
                .collect();
            let more = keys.len() > limit;
            keys.truncate(limit);
            Ok(StatePage {
                next_cursor: more.then(|| keys.last().cloned()).flatten(),
                keys,
            })
        }
        fn apply(&self, changes: &[StateMutation]) -> Result<()> {
            let mut g = self.0.lock();
            for c in changes {
                match &c.condition {
                    StateCondition::Any => {}
                    StateCondition::Missing if g.contains_key(&c.key) => {
                        return Err(Error::Conflict("exists".into()));
                    }
                    StateCondition::Missing => {}
                    StateCondition::Revision(r)
                        if g.get(&c.key).map(|v| model::ChunkId::from_bytes(v)) != Some(*r) =>
                    {
                        return Err(Error::Conflict("rev".into()));
                    }
                    StateCondition::Revision(_) => {}
                }
            }
            for c in changes {
                match &c.value {
                    Some(v) => _ = g.insert(c.key.clone(), v.clone()),
                    None => _ = g.remove(&c.key),
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn authority_provider_enforces_quarantine_short_circuits_reads_and_tracks_writers() {
        let mut auth_cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        auth_cfg.network.allow_insecure_loopback = true;
        auth_cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("GwS3-Unit-Test-Admin-1234!".into()));
        auth_cfg.ports.authz_state = Some(Arc::new(TestState::default()));
        auth_cfg.ports.authz_resource_state = Some(Arc::new(TestState::default()));
        let authority = auth::Authority::new(Arc::new(TestState::default()), auth_cfg)
            .await
            .unwrap();
        let sess = authority
            .local_login(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                "admin",
                zeroize::Zeroizing::new("GwS3-Unit-Test-Admin-1234!".into()),
            )
            .await
            .unwrap();
        let created = authority
            .create_service_account(
                &sess.cookie,
                &sess.csrf_token,
                auth::service_account::CreateServiceAccountRequest {
                    name: "s3-shield-unit".into(),
                    description: "unit".into(),
                    role_arn: None,
                    policy_json: Some(
                        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":["arn:aws:s3:::docs","arn:aws:s3:::docs/*"]}]}"#.into(),
                    ),
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let ak = created.access_key;
        let expected_principal = format!("sa:{ak}");

        let quarantine = Arc::new(contracts::QuarantineSet::new());
        let writers = Arc::new(RecentWriterTracker::new());
        let shield = Arc::new(GatewayShieldDetector::with_defaults());
        let sync_tracker = Arc::new(SecuritySyncTracker::with_default_staleness(now_ms()));
        let provider = GatewayCredentialProvider::new(
            authority,
            Arc::clone(&quarantine),
            Arc::clone(&writers),
            Arc::clone(&shield),
            sync_tracker,
        );

        let rc = provider.request_credential(&ak).await.unwrap().unwrap();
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
        assert_eq!(
            writers.take_or_fallback("docs", "a.txt"),
            expected_principal
        );

        quarantine
            .quarantine(QuarantinedPrincipal {
                target: QuarantineTarget {
                    principal_id: expected_principal,
                    reason: "burst".into(),
                    worm_lock_id: None,
                },
                incident_id: "inc-1".into(),
                quarantined_at_ms: 1_700_000_000_000,
                quarantined_by: "test".into(),
            })
            .unwrap();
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
