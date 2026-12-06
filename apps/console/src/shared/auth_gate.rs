//! Shared HTTP authentication, Origin/cookie/CSRF checks, and Role-First `Authorizer` gate.

use super::error_mapper::{ApiResult, UserApiError};
use auth::{
    Authority,
    authz::{
        ActorAuthority, AuthzRequest, CapabilityResult, MAX_CAPABILITIES_BATCH,
        UpsertNamespaceInput, UpsertRoleInput,
    },
    sts::SigningCredential,
};
use bytes::Bytes;
use contracts::authz::Principal;
use http::{HeaderMap, Method, Request};
use http_body_util::{BodyExt, Full};
pub(crate) use model::crypto::ct_eq;
#[cfg(test)]
pub(crate) use model::pattern::glob_match;
use model::{Error, Result};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr};

const ROOT_ADMIN_TRUST_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#;
const ROOT_ADMIN_INLINE_POLICY: &str =
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;

/// Verified console HTTP caller extracted from Bearer STS `RoleSession` or signed session cookie.
#[derive(Clone, Debug)]
pub struct ConsoleHttpAuth {
    pub principal: String,
    pub public_origin: String,
    pub cookie: String,
    pub csrf_token: String,
    pub signing_access_key: Option<String>,
    pub signing_credential: Option<SigningCredential>,
    pub authz_principal: Option<Principal>,
}

pub(crate) fn request_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get("cookie")?.to_str().ok()?;
    if raw.len() > 2048 {
        return None;
    }
    let mut found = None;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k == name
        {
            if found.is_some() {
                return None;
            }
            found = Some(v.to_owned());
        }
    }
    found
}

pub(crate) fn is_mutation_method(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD)
}

pub(crate) fn verify_mutation_origin(
    method: &Method,
    headers: &HeaderMap,
    public_origin: &str,
) -> Result<()> {
    if is_mutation_method(method) {
        let origin = headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if origin != public_origin {
            return Err(Error::Unauthorized);
        }
    }
    Ok(())
}

pub(crate) fn verify_mutation_csrf(
    method: &Method,
    headers: &HeaderMap,
    expected_csrf: &str,
) -> Result<()> {
    if is_mutation_method(method) {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct_eq(csrf.as_bytes(), expected_csrf.as_bytes()) {
            return Err(Error::Unauthorized);
        }
    }
    Ok(())
}

/// Idempotently ensure `root` namespace and `Administrator` role exist in `AuthzStore`
/// so local bootstrap admin sessions resolve cleanly through `Authorizer`.
pub async fn ensure_root_admin_role(authority: &Authority) -> Result<()> {
    let store = authority.authz_store().clone();
    tokio::task::spawn_blocking(move || {
        let actor = ActorAuthority::root();
        if store.get_namespace("root")?.is_none() {
            store.upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "root".to_owned(),
                    display_name: Some("Root".to_owned()),
                    description: Some("Built-in root authorization namespace".to_owned()),
                    boundary_policy_json: None,
                },
            )?;
        }
        if store.get_role("root", "Administrator")?.is_none() {
            store.upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: "root".to_owned(),
                    name: "Administrator".to_owned(),
                    description: Some("Built-in cluster administrator role".to_owned()),
                    trust_policy_json: ROOT_ADMIN_TRUST_POLICY.to_owned(),
                    attached_policies: Vec::new(),
                    inline_policy_json: Some(ROOT_ADMIN_INLINE_POLICY.to_owned()),
                    permission_boundary: None,
                    max_session_secs: 3_600,
                    allow_console_admin: true,
                    enabled: true,
                },
            )?;
        }
        Ok(())
    })
    .await
    .map_err(|_| Error::ResourceExhausted("authz seed task failed".into()))?
}

fn bearer_access_key(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get("authorization")?.to_str().ok()?.trim();
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Authenticate a console HTTP request via either STS Bearer `RoleSession` (`Authorization: Bearer`)
/// or signed `gamja_session` cookie + Origin/CSRF validation.
pub async fn authorize_http_caller(
    authority: &Authority,
    method: &Method,
    headers: &HeaderMap,
    public_origin: &str,
) -> Result<ConsoleHttpAuth> {
    if let Some(access_key) = bearer_access_key(headers) {
        let sess = authority
            .signing_session(access_key)
            .await?
            .ok_or(Error::Unauthorized)?;
        if let Some(hdr_token) = headers
            .get("x-amz-security-token")
            .and_then(|v| v.to_str().ok())
            && !sess
                .credential
                .session_token
                .as_deref()
                .is_some_and(|expected| ct_eq(hdr_token.as_bytes(), expected.as_bytes()))
        {
            return Err(Error::Unauthorized);
        }
        if sess.is_quarantined() {
            return Err(contracts::QuarantineSet::denied_error());
        }
        let principal_obj = sess.authz_principal().cloned().ok_or(Error::Unauthorized)?;
        let display_principal = principal_obj
            .sub()
            .or_else(|| principal_obj.role_session_name())
            .unwrap_or_else(|| principal_obj.userid())
            .to_owned();
        return Ok(ConsoleHttpAuth {
            principal: display_principal,
            public_origin: public_origin.to_owned(),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: Some(access_key.to_owned()),
            signing_credential: Some(sess.credential.clone()),
            authz_principal: Some(principal_obj),
        });
    }

    verify_mutation_origin(method, headers, public_origin)?;
    let cookie = request_cookie(headers, "gamja_session").unwrap_or_default();
    let session = authority.user_session(&cookie).await?;
    verify_mutation_csrf(method, headers, &session.csrf_token)?;
    Ok(ConsoleHttpAuth {
        principal: session.principal,
        public_origin: public_origin.to_owned(),
        cookie,
        csrf_token: session.csrf_token,
        signing_access_key: None,
        signing_credential: None,
        authz_principal: None,
    })
}

#[derive(Deserialize)]
struct CapabilitiesEnvelope {
    results: Vec<CapabilityResult>,
}

/// Evaluate one `(action, resource)` check through `auth::authz::Authorizer`.
pub(crate) async fn authorize_action(
    authority: &Authority,
    caller: &ConsoleHttpAuth,
    action: &str,
    resource: &str,
) -> ApiResult<bool> {
    if let Some(principal) = caller.authz_principal.clone() {
        let authorizer = authority.authorizer().clone();
        let action_owned = action.to_owned();
        let resource_owned = resource.to_owned();
        let decision = tokio::task::spawn_blocking(move || {
            authorizer.authorize(
                &principal,
                &AuthzRequest::new(&action_owned, &resource_owned),
            )
        })
        .await
        .map_err(|_| {
            UserApiError::Core(Error::ResourceExhausted(
                "authz evaluation task failed".into(),
            ))
        })??;
        return Ok(decision.is_allow());
    }
    let results = authorize_batch(
        authority,
        caller,
        &[(action.to_owned(), resource.to_owned())],
    )
    .await?;
    Ok(results.into_iter().next().unwrap_or(false))
}

/// Require `(action, resource)` to be allowed by `Authorizer`, returning `403 Forbidden` otherwise.
pub(crate) async fn require_authorized(
    authority: &Authority,
    caller: &ConsoleHttpAuth,
    action: &str,
    resource: &str,
    denied_msg: &'static str,
) -> ApiResult<()> {
    if !authorize_action(authority, caller, action, resource).await? {
        return Err(UserApiError::Forbidden(denied_msg));
    }
    Ok(())
}

/// Evaluate a batch of `(action, resource)` checks through `auth::authz::Authorizer`.
pub(crate) async fn authorize_batch(
    authority: &Authority,
    caller: &ConsoleHttpAuth,
    checks: &[(String, String)],
) -> ApiResult<Vec<bool>> {
    if checks.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(principal) = caller.authz_principal.clone() {
        let authorizer = authority.authorizer().clone();
        let owned = checks.to_vec();
        let results = tokio::task::spawn_blocking(move || {
            let reqs: Vec<AuthzRequest<'_>> =
                owned.iter().map(|(a, r)| AuthzRequest::new(a, r)).collect();
            authorizer.capabilities(&principal, &reqs)
        })
        .await
        .map_err(|_| {
            UserApiError::Core(Error::ResourceExhausted(
                "authz batch evaluation failed".into(),
            ))
        })??;
        return Ok(results.into_iter().map(|r| r.decision.is_allow()).collect());
    }

    ensure_root_admin_role(authority).await?;
    let mut allowed = Vec::with_capacity(checks.len());
    let mut payload = serde_json::Map::new();
    if caller.principal == "admin" {
        payload.insert(
            "role_arn".to_owned(),
            serde_json::Value::String("arn:gamja:iam::root:role/Administrator".to_owned()),
        );
    }
    for chunk in checks.chunks(MAX_CAPABILITIES_BATCH) {
        let json_checks: Vec<serde_json::Value> = chunk
            .iter()
            .map(|(action, resource)| serde_json::json!({ "action": action, "resource": resource }))
            .collect();
        payload.insert("checks".to_owned(), serde_json::Value::Array(json_checks));
        let body = serde_json::to_vec(&serde_json::Value::Object(payload.clone()))
            .map_err(Error::backend)?;
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/auth/v1/authz/capabilities")
            .header("cookie", format!("gamja_session={}", caller.cookie))
            .header("origin", &caller.public_origin)
            .header("x-csrf-token", &caller.csrf_token)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(Error::backend)?;
        req.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_static("127.0.0.1"),
        );
        if caller.public_origin.starts_with("https://") {
            req.headers_mut()
                .insert("x-forwarded-proto", http::HeaderValue::from_static("https"));
        }
        let resp = authority
            .handle_buffered_http_request(req, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await;
        if resp.status() == http::StatusCode::UNAUTHORIZED {
            return Err(UserApiError::Core(Error::Unauthorized));
        }
        if !resp.status().is_success() {
            return Err(UserApiError::Core(Error::backend_message(
                "capabilities evaluation failed",
            )));
        }
        let raw_body = resp
            .into_body()
            .collect()
            .await
            .map_err(Error::backend)?
            .to_bytes();
        let parsed: CapabilitiesEnvelope =
            serde_json::from_slice(&raw_body).map_err(Error::backend)?;
        allowed.extend(parsed.results.into_iter().map(|r| r.decision.is_allow()));
    }
    Ok(allowed)
}
