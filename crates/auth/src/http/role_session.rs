//! Shared Role-First JWT / WebIdentity session resolution for protocol gateways.

use crate::{Authority, http::front_door::ParsedAuthorization, sts::VerifiedWebIdentityInput};
use ::http::HeaderMap;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::authz::Principal;
use model::{ChunkId, Error, Result, cache::ShardedTtlClockCache, time::now_secs};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use zeroize::Zeroizing;

const ROLE_SESSION_CACHE_CAP: usize = 4_096;
const ROLE_SESSION_CACHE_TTL: Duration = Duration::from_secs(300);
const MAX_JWT_BYTES: usize = 16 * 1024;
const MAX_ROLE_ALIAS_BYTES: usize = 256;

/// Verified and cached IAM `RoleSession` derived from an OIDC JWT / WebIdentity presentation.
pub struct CachedRoleSession {
    pub principal: Principal,
    pub principal_id: String,
    pub subject: Option<String>,
    pub expires_at: u64,
    pub authz_epoch: u64,
    pub revocation_epoch: u64,
}

/// Shared Role-First WebIdentity authenticator with authz/revocation-epoch-aware caching.
pub struct RoleSessionResolver {
    authority: Arc<Authority>,
    role_claim: String,
    session_name: &'static str,
    session_cache: ShardedTtlClockCache<ChunkId, Arc<CachedRoleSession>>,
}

impl RoleSessionResolver {
    pub fn new(authority: Arc<Authority>, role_claim: String, session_name: &'static str) -> Self {
        Self {
            authority,
            role_claim,
            session_name,
            session_cache: ShardedTtlClockCache::new(
                ROLE_SESSION_CACHE_CAP,
                ROLE_SESSION_CACHE_TTL,
            ),
        }
    }

    pub fn authority(&self) -> &Arc<Authority> {
        &self.authority
    }

    /// Authenticate `Authorization: Bearer|Basic` headers and enforce quarantine allow checks.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        is_write: bool,
    ) -> Result<Option<Arc<CachedRoleSession>>> {
        let Some((alias, jwt)) = extract_role_jwt_credentials(headers) else {
            return Ok(None);
        };
        let Some(role_arn) = self.resolve_authz_role_arn(alias.as_deref(), &jwt)? else {
            return Ok(None);
        };
        let Some(session) = self.resolve_role_session(&role_arn, &jwt).await? else {
            return Ok(None);
        };
        let sub = session.subject.as_deref();
        if is_write {
            self.authority
                .check_write_allowed(&session.principal_id, sub)?;
        } else {
            self.authority
                .check_read_allowed(&session.principal_id, sub)?;
        }
        Ok(Some(session))
    }

    /// Resolve a target IAM role ARN from an optional Basic username alias or untrusted JWT claims.
    pub fn resolve_authz_role_arn(&self, alias: Option<&str>, jwt: &str) -> Result<Option<String>> {
        let (claim_role, claim_ns) = untrusted_jwt_role_hints(jwt, &self.role_claim);
        let hint = alias.or(claim_role.as_deref());
        let Some(raw) = hint else {
            return Ok(None);
        };
        for candidate in candidate_role_arns(raw, claim_ns.as_deref()) {
            if self
                .authority
                .authz_store()
                .resolve_role_by_arn(&candidate)?
                .is_some()
            {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }

    /// Verify and cache a WebIdentity session for `(role_arn, jwt)`.
    pub async fn resolve_role_session(
        &self,
        role_arn: &str,
        jwt: &str,
    ) -> Result<Option<Arc<CachedRoleSession>>> {
        let authz_epoch = self.authority.authz_store().epoch()?;
        let revocation_epoch = self.authority.local_revocation_epoch();
        let cache_key = session_cache_digest(role_arn, jwt);
        let now = now_secs();
        if let Some(hit) = self.session_cache.get(&cache_key)
            && hit.authz_epoch == authz_epoch
            && hit.revocation_epoch == revocation_epoch
            && hit.expires_at > now
        {
            return Ok(Some(hit));
        }

        let (identity, token_exp) = match self.authority.verify_external_workload_token(jwt).await {
            Ok(v) => v,
            Err(Error::Unauthorized | Error::InvalidArgument(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        let email_verified = identity
            .claims
            .get("email_verified")
            .and_then(|v| v.first())
            .and_then(|s| s.parse::<bool>().ok());
        let assumed = match self
            .authority
            .issue_verified_web_identity(VerifiedWebIdentityInput {
                identity,
                token_exp,
                email_verified,
                role_arn,
                session_name: self.session_name,
                duration_seconds: None,
                session_policy_json: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .await
        {
            Ok(assumed) => assumed,
            Err(Error::Unauthorized | Error::InvalidArgument(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        let creds = assumed.credentials;
        let Some(session) = self.authority.signing_session(&creds.access_key_id).await? else {
            return Ok(None);
        };
        let Some(principal) = session.authz_principal().cloned() else {
            return Ok(None);
        };
        let cached = Arc::new(CachedRoleSession {
            subject: principal.sub().map(str::to_owned),
            principal_id: session.credential.principal,
            expires_at: creds.expiration,
            principal,
            authz_epoch,
            revocation_epoch,
        });
        self.session_cache.insert(cache_key, Arc::clone(&cached));
        Ok(Some(cached))
    }
}

/// Extract `(optional_role_alias, jwt)` from HTTP `Authorization: Bearer|Basic` headers.
pub fn extract_role_jwt_credentials(
    headers: &HeaderMap,
) -> Option<(Option<String>, Zeroizing<String>)> {
    match ParsedAuthorization::from_headers(headers).ok()?? {
        ParsedAuthorization::Bearer(tok) => {
            let secret = tok.expose_secret();
            (secret.len() <= MAX_JWT_BYTES).then(|| (None, Zeroizing::new(secret.to_owned())))
        }
        ParsedAuthorization::Basic(creds) => {
            let jwt = creds.password.expose_secret();
            let alias = creds.username.as_str();
            if alias.len() > MAX_ROLE_ALIAS_BYTES
                || !alias
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-:/".contains(&b))
                || jwt.len() > MAX_JWT_BYTES
            {
                return None;
            }
            let role_hint = (!matches!(alias, "bearer" | "_jwt")).then_some(creds.username);
            Some((role_hint, Zeroizing::new(jwt.to_owned())))
        }
    }
}

/// Read untrusted `(role, namespace)` lookup hints from a JWT payload prior to signature verification.
pub fn untrusted_jwt_role_hints(jwt: &str, role_claim: &str) -> (Option<String>, Option<String>) {
    let Some(payload_b64) = jwt.split('.').nth(1) else {
        return (None, None);
    };
    let Ok(raw) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return (None, None);
    };
    let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
        return (None, None);
    };
    let role = val
        .get(role_claim)
        .and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Array(arr) => arr.first().and_then(|e| e.as_str()).map(str::to_owned),
            _ => None,
        })
        .or_else(|| {
            val.get("roles")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    let ns = val
        .get("ns")
        .or_else(|| val.get("namespace"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    (role, ns)
}

/// Expand a role alias or ARN plus optional namespace hint into candidate Gamja IAM role ARNs.
pub fn candidate_role_arns(raw: &str, claim_ns: Option<&str>) -> Vec<String> {
    if raw.starts_with("arn:") {
        return vec![raw.to_owned()];
    }
    if let Some((ns, name)) = raw.split_once('/')
        && !ns.is_empty()
        && !name.is_empty()
    {
        return vec![format!("arn:gamja:iam::{ns}:role/{name}")];
    }
    let mut out = Vec::with_capacity(2);
    if let Some(ns) = claim_ns.filter(|ns| !ns.is_empty() && *ns != "root") {
        out.push(format!("arn:gamja:iam::{ns}:role/{raw}"));
    }
    out.push(format!("arn:gamja:iam::root:role/{raw}"));
    out
}

/// Domain-separated cache digest for `(role_arn, jwt)`.
pub fn session_cache_digest(role_arn: &str, jwt: &str) -> ChunkId {
    ChunkId::from_parts([role_arn.as_bytes(), &[0], jwt.as_bytes()])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_concatenated_digest(role_arn: &str, jwt: &str) -> ChunkId {
        let mut buf = Vec::with_capacity(role_arn.len() + 1 + jwt.len());
        buf.extend_from_slice(role_arn.as_bytes());
        buf.push(0);
        buf.extend_from_slice(jwt.as_bytes());
        ChunkId::from_bytes(&buf)
    }

    #[test]
    fn session_cache_digest_matches_concatenated_bytes() {
        let large_jwt = format!(
            "eyJhbGciOiJSUzI1NiJ9.{}.sig",
            "A".repeat(MAX_JWT_BYTES - 25)
        );
        let cases = [
            ("", ""),
            ("arn:gamja:iam::root:role/reader", ""),
            ("", "hdr.pay.sig"),
            (
                "arn:gamja:iam::tenant-a:role/analytics",
                "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.signature",
            ),
            ("arn:gamja:iam::root:role/감자", "hdr.payload-utf8-감자.sig"),
            ("arn:gamja:iam::root:role/max-jwt", large_jwt.as_str()),
        ];

        for (role_arn, jwt) in cases {
            assert_eq!(
                session_cache_digest(role_arn, jwt),
                legacy_concatenated_digest(role_arn, jwt),
                "digest mismatch for role_arn={role_arn:?} jwt_len={}",
                jwt.len()
            );
        }
    }

    #[test]
    fn session_cache_digest_domain_separator_prevents_boundary_collisions() {
        assert_ne!(
            session_cache_digest("ab", "c"),
            session_cache_digest("a", "bc")
        );
        assert_ne!(
            session_cache_digest("role", "jwt"),
            session_cache_digest("role\0", "jwt")
        );
        assert_ne!(
            session_cache_digest("role", "jwt"),
            session_cache_digest("role", "\0jwt")
        );
    }

    async fn setup_resolver_fixture() -> (crate::test_support::MockOidcIdp, RoleSessionResolver) {
        use crate::{
            Config,
            authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
        };

        let idp = crate::test_support::MockOidcIdp::start().await;
        let mut cfg = Config::new("https://auth.example.test").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.oidc = Some(idp.oidc_config());
        let authority = Authority::new(crate::test_support::mem_tables(), cfg)
            .await
            .unwrap();

        let actor = ActorAuthority::root();
        authority
            .authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "tenant-a".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        authority
            .authz_store()
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: "tenant-a".into(),
                    name: "reader".into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":["alice"]}}}]}"#.into(),
                    attached_policies: vec![],
                    inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["webdav:Read","registry:Pull"],"Resource":"*"}]}"#.into()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();

        let resolver = RoleSessionResolver::new(authority, "gamja_role".into(), "test-gw");
        (idp, resolver)
    }

    fn basic_role_headers(role_alias: &str, jwt: &str) -> HeaderMap {
        use base64::engine::general_purpose::STANDARD;
        let encoded = STANDARD.encode(format!("{role_alias}:{jwt}"));
        let mut headers = HeaderMap::new();
        headers.insert(
            ::http::header::AUTHORIZATION,
            ::http::HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn warm_cache_hits_share_immutable_arc_session_without_deep_cloning() {
        let (idp, resolver) = setup_resolver_fixture().await;
        let role_arn = "arn:gamja:iam::tenant-a:role/reader";
        let jwt = idp.sign_jwt("alice", &["eng", "platform", "readers"]);

        let first = resolver
            .resolve_role_session(role_arn, &jwt)
            .await
            .unwrap()
            .expect("initial resolve should succeed");
        assert_eq!(first.subject.as_deref(), Some("alice"));
        assert_eq!(first.principal.sub(), Some("alice"));

        let second = resolver
            .resolve_role_session(role_arn, &jwt)
            .await
            .unwrap()
            .expect("warm cache hit should succeed");
        assert!(
            Arc::ptr_eq(&first, &second),
            "warm resolve_role_session hit must return the same Arc<CachedRoleSession> allocation"
        );

        let headers = basic_role_headers("tenant-a/reader", &jwt);
        let via_auth = resolver
            .authenticate(&headers, false)
            .await
            .unwrap()
            .expect("warm authenticate hit should succeed");
        assert!(
            Arc::ptr_eq(&first, &via_auth),
            "warm authenticate hit must share the exact cached Arc<CachedRoleSession>"
        );
    }

    #[tokio::test]
    async fn cache_invalidation_enforces_authz_epoch_revocation_epoch_and_expiry_boundaries() {
        use crate::authz::{ActorAuthority, UpsertRoleInput};

        let (idp, resolver) = setup_resolver_fixture().await;
        let role_arn = "arn:gamja:iam::tenant-a:role/reader";
        let jwt = idp.sign_jwt("alice", &["eng"]);

        let initial = resolver
            .resolve_role_session(role_arn, &jwt)
            .await
            .unwrap()
            .expect("initial resolve");

        // 1. Authz epoch bump invalidates warm cache entry.
        resolver
            .authority()
            .authz_store()
            .upsert_role(
                &ActorAuthority::root(),
                UpsertRoleInput {
                    namespace: "tenant-a".into(),
                    name: "reader".into(),
                    description: Some("updated policy".into()),
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":["alice"]}}}]}"#.into(),
                    attached_policies: vec![],
                    inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["webdav:Read"],"Resource":"*"}]}"#.into()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
        let after_authz = resolver
            .resolve_role_session(role_arn, &jwt)
            .await
            .unwrap()
            .expect("re-resolve after authz epoch bump");
        assert!(!Arc::ptr_eq(&initial, &after_authz));
        assert!(after_authz.authz_epoch > initial.authz_epoch);

        // 2. Revocation epoch bump invalidates warm cache entry.
        resolver.authority().bump_revocation_epoch().unwrap();
        let after_revocation = resolver
            .resolve_role_session(role_arn, &jwt)
            .await
            .unwrap()
            .expect("re-resolve after revocation epoch bump");
        assert!(!Arc::ptr_eq(&after_authz, &after_revocation));
        assert!(after_revocation.revocation_epoch > after_authz.revocation_epoch);

        // 3. Exact expiry boundary (expires_at == now) must not be served from cache.
        let cache_key = session_cache_digest(role_arn, &jwt);
        let expired = Arc::new(CachedRoleSession {
            principal: after_revocation.principal.clone(),
            principal_id: after_revocation.principal_id.clone(),
            subject: after_revocation.subject.clone(),
            expires_at: now_secs(),
            authz_epoch: after_revocation.authz_epoch,
            revocation_epoch: after_revocation.revocation_epoch,
        });
        resolver
            .session_cache
            .insert(cache_key, Arc::clone(&expired));

        let refreshed = resolver
            .resolve_role_session(role_arn, &jwt)
            .await
            .unwrap()
            .expect("re-resolve after expiry boundary");
        assert!(
            !Arc::ptr_eq(&expired, &refreshed),
            "expired cached entry must not be returned"
        );
        assert!(refreshed.expires_at > now_secs());
    }

    #[tokio::test]
    async fn quarantine_checks_execute_on_warm_cached_sessions() {
        use contracts::security_shield::{QuarantineTarget, QuarantinedPrincipal};

        let (idp, resolver) = setup_resolver_fixture().await;
        let jwt = idp.sign_jwt("alice", &["eng"]);
        let headers = basic_role_headers("tenant-a/reader", &jwt);

        let warm = resolver
            .authenticate(&headers, true)
            .await
            .unwrap()
            .expect("initial write authenticate should succeed");

        resolver
            .authority()
            .quarantine_principal(QuarantinedPrincipal {
                target: QuarantineTarget {
                    principal_id: "alice".into(),
                    reason: "test quarantine".into(),
                    worm_lock_id: None,
                },
                incident_id: "inc-role-session".into(),
                quarantined_at_ms: 1,
                quarantined_by: "test".into(),
            })
            .unwrap();

        let write_err = resolver
            .authenticate(&headers, true)
            .await
            .err()
            .expect("quarantined principal must be denied writes even on warm cache hit");
        assert!(
            crate::http::quarantine_denial(&write_err).is_some(),
            "expected quarantine denial error, got {write_err:?}"
        );

        // Reads remain allowed until quarantine_block_reads is enabled, still sharing the Arc.
        let read_while_unblocked = resolver
            .authenticate(&headers, false)
            .await
            .unwrap()
            .expect("reads allowed when quarantine_block_reads is false");
        assert!(Arc::ptr_eq(&warm, &read_while_unblocked));

        resolver.authority().set_quarantine_block_reads(true);
        let read_err = resolver
            .authenticate(&headers, false)
            .await
            .err()
            .expect("quarantined principal must be denied reads when read blocking is enabled");
        assert!(
            crate::http::quarantine_denial(&read_err).is_some(),
            "expected quarantine denial error on read, got {read_err:?}"
        );

        resolver.authority().unquarantine_principal("alice");
        let after_unquarantine = resolver
            .authenticate(&headers, true)
            .await
            .unwrap()
            .expect("unquarantined principal should resume warm cache hit");
        assert!(Arc::ptr_eq(&warm, &after_unquarantine));
    }
}
