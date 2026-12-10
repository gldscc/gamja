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
#[derive(Clone)]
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
    session_cache: ShardedTtlClockCache<ChunkId, CachedRoleSession>,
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
    ) -> Result<Option<CachedRoleSession>> {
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
    ) -> Result<Option<CachedRoleSession>> {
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
        let cached = CachedRoleSession {
            subject: principal.sub().map(str::to_owned),
            principal_id: session.credential.principal,
            expires_at: creds.expiration,
            principal,
            authz_epoch,
            revocation_epoch,
        };
        self.session_cache.insert(cache_key, cached.clone());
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
}
