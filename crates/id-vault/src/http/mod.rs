//! HTTP router for `id-vault` (`IdVaultService`): health probes, sys/unseal/audit,
//! OIDC 1.0 / OAuth 2.1 + Mail verification, AWS STS/SecretsManager/KMS, Vault/ESO & PKI/SSH.

pub mod aws_compat;
pub mod idp;

use crate::IdVaultService;
use auth::sigv4::SigV4Request;
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use model::{Error, ErrorKind, Result};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, atomic::Ordering},
};

const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;

pub async fn handle_hyper_request(
    svc: Arc<IdVaultService>,
    req: Request<Incoming>,
    remote_ip: Option<IpAddr>,
) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    let collected = match collect_limited(body, MAX_HTTP_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => return json_error_response(&e),
    };
    let pq = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or(parts.uri.path());
    svc.handle_raw(&parts.method, pq, &parts.headers, collected, remote_ip)
        .await
}

pub async fn dispatch_raw(
    svc: &IdVaultService,
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: Bytes,
    remote_ip: Option<IpAddr>,
) -> Response<Full<Bytes>> {
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_and_query, ""),
    };

    if method == Method::GET && path == "/livez" {
        return json_resp(StatusCode::OK, &json!({ "status": "live" }));
    }
    if method == Method::GET && path == "/readyz" {
        let ready = svc.ready_flag.load(Ordering::Acquire) && !svc.keys.is_sealed();
        let code = if ready {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        return json_resp(
            code,
            &json!({ "ready": ready, "sealed": svc.keys.is_sealed() }),
        );
    }

    if let Some(resp) = handle_sys_route(svc, method, path, headers, &body).await {
        return resp;
    }

    // Refuse crypto / token / secret operations until booted & unsealed.
    if !svc.ready_flag.load(Ordering::Acquire) || svc.keys.is_sealed() {
        return json_error_response(&Error::ResourceExhausted(
            "id-vault is bootstrapping or sealed".into(),
        ));
    }

    if let Some(resp) =
        idp::handle_idp_route(svc, method, path, query, headers, &body, remote_ip).await
    {
        return resp;
    }

    aws_compat::handle_aws_and_vault_route(svc, method, path, query, headers, &body, remote_ip)
        .await
}

async fn handle_sys_route(
    svc: &IdVaultService,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: &Bytes,
) -> Option<Response<Full<Bytes>>> {
    match (method.clone(), path) {
        (Method::GET, "/v1/sys/seal-status") => match svc.keys.status() {
            Ok(st) => Some(json_resp(StatusCode::OK, &st)),
            Err(e) => Some(json_error_response(&e)),
        },
        (Method::POST, "/v1/sys/init") => Some(match parse_json_or_empty(body) {
            Ok(v) => {
                let threshold = v
                    .get("secret_threshold")
                    .and_then(Value::as_u64)
                    .unwrap_or(1) as u8;
                let shares = v.get("secret_shares").and_then(Value::as_u64).unwrap_or(1) as u8;
                match svc.keys.init_shamir(threshold, shares) {
                    Ok(out) => {
                        let keys_str: Vec<String> = out
                            .iter()
                            .map(|s| format!("{}:{}", s.index, s.value_b64))
                            .collect();
                        json_resp(StatusCode::OK, &json!({ "keys": keys_str, "shares": out }))
                    }
                    Err(e) => json_error_response(&e),
                }
            }
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/v1/sys/unseal") => Some(match parse_json(body) {
            Ok(v) => {
                let share = parse_share_input(&v);
                match share.and_then(|s| svc.keys.submit_unseal_share(s)) {
                    Ok(st) => json_resp(StatusCode::OK, &st),
                    Err(e) => json_error_response(&e),
                }
            }
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/v1/sys/seal") => Some(match svc.keys.seal() {
            Ok(st) => json_resp(StatusCode::OK, &st),
            Err(e) => json_error_response(&e),
        }),
        (Method::GET, "/v1/sys/audit/verify") => Some(match svc.audit.verify_chain() {
            Ok(count) => json_resp(StatusCode::OK, &json!({ "valid": true, "entries": count })),
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/v1/sys/authz/manifest") => {
            if let Err(e) = require_admin_or_sigv4(svc, method, path, "", headers, body, None).await
            {
                return Some(json_error_response(&e));
            }
            Some(
                match serde_json::from_slice::<auth::authz::AuthzManifest>(body) {
                    Ok(manifest) => match svc.iam.apply_manifest(manifest) {
                        Ok(()) => json_resp(StatusCode::OK, &json!({ "applied": true })),
                        Err(e) => json_error_response(&e),
                    },
                    Err(_) => {
                        json_error_response(&Error::InvalidArgument("invalid AuthzManifest".into()))
                    }
                },
            )
        }
        (Method::POST, "/v1/sys/authz/static-key") => {
            if let Err(e) = require_admin_or_sigv4(svc, method, path, "", headers, body, None).await
            {
                return Some(json_error_response(&e));
            }
            Some(match parse_json(body) {
                Ok(v) => match apply_static_key(svc, &v).await {
                    Ok(created) => json_resp(
                        StatusCode::OK,
                        &json!({
                            "created": true,
                            "access_key": created.access_key,
                            "secret_access_key": created.secret_access_key.expose_secret(),
                        }),
                    ),
                    Err(e) => json_error_response(&e),
                },
                Err(e) => json_error_response(&e),
            })
        }
        _ => None,
    }
}

async fn require_admin_or_sigv4(
    svc: &IdVaultService,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    remote_ip: Option<IpAddr>,
) -> Result<()> {
    if let Some(expected) = &svc.admin_token
        && let Some(supplied) = bearer_or_vault_token(headers)
        && model::crypto::ct_eq(supplied.as_bytes(), expected.as_bytes())
    {
        return Ok(());
    }
    let _ = remote_ip;
    let sig_req = SigV4Request {
        method: method.as_str(),
        path,
        query,
        headers,
        body: body.as_ref(),
    };
    let caller = svc
        .iam
        .verify_sigv4(sig_req, &["iam", "sts", "kms", "secretsmanager"])
        .await?;
    if caller.principal.namespace() == "root" {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}

async fn apply_static_key(
    svc: &IdVaultService,
    v: &Value,
) -> Result<auth::static_key::StaticKeyCreated> {
    let ns = v.get("namespace").and_then(Value::as_str).unwrap_or("root");
    let name = v
        .get("name")
        .or_else(|| v.get("userid"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("static-key");
    let role_arn = v
        .get("role_arn")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            v.get("role_name")
                .and_then(Value::as_str)
                .map(|r| format!("arn:gamja:iam::{ns}:role/{r}"))
        });
    let policy_json = v
        .get("policy_json")
        .or_else(|| v.get("inline_policy_json"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    svc.authority
        .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
            name: name.to_owned(),
            description: v
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            namespace: Some(ns.to_owned()),
            role_arn,
            policy_json,
            expires_at: v.get("expires_at").and_then(Value::as_u64),
        })
        .await
}

fn parse_share_input(v: &Value) -> Result<crate::crypto::ShamirShare> {
    if let Some(obj) = v.get("share") {
        return serde_json::from_value(obj.clone())
            .map_err(|_| Error::InvalidArgument("invalid share object".into()));
    }
    let raw = req_str(v, "key")?;
    if let Some((idx_s, b64)) = raw.split_once(':') {
        let index: u8 = idx_s
            .trim()
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid share index".into()))?;
        let trimmed = b64.trim();
        let _ = STANDARD
            .decode(trimmed)
            .map_err(|_| Error::InvalidArgument("invalid share base64".into()))?;
        return Ok(crate::crypto::ShamirShare {
            index,
            value_b64: trimmed.to_owned(),
        });
    }
    serde_json::from_str(raw)
        .map_err(|_| Error::InvalidArgument("expected '<idx>:<b64>' key".into()))
}

pub(crate) fn bearer_or_vault_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(v) = headers.get("x-vault-token").and_then(|h| h.to_str().ok()) {
        return Some(v.trim());
    }
    headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim)
}

pub(crate) fn parse_form_urlencoded(bytes: &[u8]) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(bytes)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

pub(crate) fn parse_json(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice(bytes).map_err(|_| Error::InvalidArgument("invalid JSON body".into()))
}

pub(crate) fn parse_json_or_empty(bytes: &[u8]) -> Result<Value> {
    if bytes.is_empty() {
        Ok(json!({}))
    } else {
        parse_json(bytes)
    }
}

pub(crate) fn req_str<'a>(v: &'a Value, field: &str) -> Result<&'a str> {
    v.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::InvalidArgument(format!("missing field: {field}").into()))
}

pub(crate) fn json_resp<T: serde::Serialize>(
    status: StatusCode,
    payload: &T,
) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

pub(crate) fn amz_json_resp(status: StatusCode, payload: &Value) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/x-amz-json-1.1")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

pub(crate) fn json_error_response(err: &Error) -> Response<Full<Bytes>> {
    let status = status_for_error(err);
    let code = format!("{:?}", err.kind());
    json_resp(
        status,
        &json!({ "__type": code, "message": err.to_string(), "error": err.to_string() }),
    )
}

pub(crate) fn status_for_error(err: &Error) -> StatusCode {
    match err.kind() {
        ErrorKind::InvalidArgument => StatusCode::BAD_REQUEST,
        ErrorKind::Unauthorized => StatusCode::FORBIDDEN,
        ErrorKind::NotFound => StatusCode::NOT_FOUND,
        ErrorKind::Conflict => StatusCode::CONFLICT,
        ErrorKind::ResourceExhausted | ErrorKind::OutcomeUnknown => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn collect_limited(mut body: Incoming, max_bytes: usize) -> Result<Bytes> {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame =
            frame.map_err(|e| Error::InvalidArgument(format!("HTTP body read: {e}").into()))?;
        if let Ok(chunk) = frame.into_data() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(Error::InvalidArgument(
                    "HTTP body exceeds size limit".into(),
                ));
            }
            out.extend_from_slice(&chunk);
        }
    }
    Ok(Bytes::from(out))
}
