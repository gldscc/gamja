#![forbid(unsafe_code)]
//! Stateless HTTP/1.1 proxy to standalone Decision AI (`gamja-autopilot`, `:8082`).
//!
//! `gamja-console` holds zero embedded AI engines, zero LLM API keys (`GAMJA_AI_API_KEY`),
//! and zero external internet/LLM egress. When `GAMJA_AUTOPILOT_URL` is unconfigured (`None`),
//! `GET /console/api/autopilot/status` returns a clean `200` standalone-disabled JSON payload
//! (`tier2_approval_mode: "manual_only"`) and `POST` endpoints return `503 Service Unavailable`.

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use std::time::Duration;
use tokio::net::TcpStream;
use url::Url;
use zeroize::Zeroizing;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_PROXY_RESPONSE_BYTES: usize = 1024 * 1024;
const UNCONFIGURED_REASON: &str =
    "Standalone gamja-autopilot service not configured (set GAMJA_AUTOPILOT_URL)";

/// Validated upstream HTTP response forwarded by [`AutopilotProxy`].
pub struct AutopilotProxyReply {
    pub status: StatusCode,
    pub content_type: HeaderValue,
    pub body: Bytes,
}

#[derive(Clone)]
struct AutopilotTarget {
    authority: String,
    base_path: String,
    api_token: Option<Zeroizing<String>>,
}

/// Stateless proxy to an optional standalone `gamja-autopilot` HTTP service.
#[derive(Clone)]
pub struct AutopilotProxy {
    target: Option<AutopilotTarget>,
}

/// Validate a configured `autopilot_url` (`http://` base URL without credentials, query, or fragment).
pub fn validate_autopilot_url(raw: &str) -> Result<()> {
    let _ = parse_autopilot_target(raw, None)?;
    Ok(())
}

impl AutopilotProxy {
    /// Construct a stateless proxy from optional `autopilot_url` and bearer `api_token`.
    pub fn new(autopilot_url: Option<&str>, api_token: Option<&str>) -> Result<Self> {
        let target = match autopilot_url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(parse_autopilot_target(raw, api_token)?),
            None => None,
        };
        Ok(Self { target })
    }

    pub fn is_configured(&self) -> bool {
        self.target.is_some()
    }

    /// Dispatch a validated `/console/api/autopilot/*` request to standalone `gamja-autopilot`,
    /// or return clean standalone-disabled responses when `autopilot_url` is `None`.
    pub async fn forward_route(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        body_bytes: Bytes,
        principal: &str,
    ) -> Result<AutopilotProxyReply> {
        let (method, upstream_path) = map_autopilot_route(is_get, is_post, path)?;
        let Some(target) = &self.target else {
            return Ok(unconfigured_reply(&method));
        };
        send_upstream(target, method, &upstream_path, body_bytes, principal).await
    }
}

fn parse_autopilot_target(raw: &str, api_token: Option<&str>) -> Result<AutopilotTarget> {
    let parsed = Url::parse(raw.trim())
        .map_err(|_| Error::InvalidArgument("invalid GAMJA_AUTOPILOT_URL"))?;
    if parsed.scheme() != "http"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(Error::InvalidArgument(
            "GAMJA_AUTOPILOT_URL must be an http:// base URL without credentials, query, or fragment",
        ));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or(Error::InvalidArgument("GAMJA_AUTOPILOT_URL missing host"))?;
    let port = parsed
        .port_or_known_default()
        .ok_or(Error::InvalidArgument("GAMJA_AUTOPILOT_URL missing port"))?;
    let authority = format!("{host}:{port}");
    let base_path = parsed.path().trim_end_matches('/').to_owned();
    let token = api_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()));
    Ok(AutopilotTarget {
        authority,
        base_path,
        api_token: token,
    })
}

fn map_autopilot_route(is_get: bool, is_post: bool, path: &str) -> Result<(Method, String)> {
    match (is_get, is_post, path) {
        (true, false, "/console/api/autopilot/status") => {
            Ok((Method::GET, "/v1/autopilot/status".to_owned()))
        }
        (true, false, "/console/api/autopilot/prescriptions") => {
            Ok((Method::GET, "/v1/autopilot/prescriptions".to_owned()))
        }
        (false, true, "/console/api/autopilot/decide") => {
            Ok((Method::POST, "/v1/autopilot/decide".to_owned()))
        }
        (false, true, "/console/api/autopilot/tickets") => {
            Ok((Method::POST, "/v1/autopilot/tickets".to_owned()))
        }
        (false, true, "/console/api/autopilot/ask") => {
            Ok((Method::POST, "/v1/autopilot/ask".to_owned()))
        }
        (false, true, "/console/api/autopilot/mode") => {
            Ok((Method::POST, "/v1/autopilot/mode".to_owned()))
        }
        (false, true, p) if p.starts_with("/console/api/autopilot/approvals/") => {
            let rest = p
                .strip_prefix("/console/api/autopilot/approvals/")
                .unwrap_or("");
            if let Some(id) = rest.strip_suffix("/approve") {
                validate_segment_id(id)?;
                Ok((
                    Method::POST,
                    format!("/v1/autopilot/approvals/{id}/approve"),
                ))
            } else if let Some(id) = rest.strip_suffix("/reject") {
                validate_segment_id(id)?;
                Ok((Method::POST, format!("/v1/autopilot/approvals/{id}/reject")))
            } else {
                Err(Error::NotFound)
            }
        }
        _ => Err(Error::NotFound),
    }
}

fn validate_segment_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument("invalid resource identifier"));
    }
    Ok(())
}

fn unconfigured_reply(method: &Method) -> AutopilotProxyReply {
    if *method == Method::GET {
        json_reply(
            StatusCode::OK,
            serde_json::json!({
                "enabled": false,
                "configured": false,
                "native_decision_enabled": false,
                "llm_enabled": false,
                "standalone": true,
                "mode": "disabled",
                "tier2_approval_mode": "manual_only",
                "circuit_breaker": {
                    "count": 0,
                    "limit": 0,
                    "remaining": 0,
                    "tripped": false,
                },
                "reason": UNCONFIGURED_REASON,
                "incidents": [],
                "cards": [],
                "prescriptions": [],
                "prescriptions_count": 0,
                "total": 0,
                "pending_count": 0,
                "audit_entries": [],
                "audit_head_hash": "",
                "chain_valid": true,
            }),
        )
    } else {
        json_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "error": "service_unavailable",
                "enabled": false,
                "configured": false,
                "native_decision_enabled": false,
                "standalone": true,
                "tier2_approval_mode": "manual_only",
                "reason": UNCONFIGURED_REASON,
            }),
        )
    }
}

async fn send_upstream(
    target: &AutopilotTarget,
    method: Method,
    upstream_path: &str,
    body_bytes: Bytes,
    principal: &str,
) -> Result<AutopilotProxyReply> {
    let uri_path = format!("{}{}", target.base_path, upstream_path);
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(&uri_path)
        .header(http::header::HOST, &target.authority);
    if method == Method::POST {
        builder = builder.header(http::header::CONTENT_TYPE, "application/json");
    }
    if let Some(tok) = &target.api_token {
        let auth_val = format!("Bearer {}", tok.as_str());
        if let Ok(hv) = HeaderValue::from_str(&auth_val) {
            builder = builder.header(http::header::AUTHORIZATION, hv);
        }
    }
    let actor = principal.trim();
    if !actor.is_empty()
        && actor.len() <= 128
        && let Ok(hv) = HeaderValue::from_str(actor)
    {
        builder = builder.header("x-gamja-actor", hv);
    }
    let req = builder
        .body(Full::new(body_bytes))
        .map_err(|_| Error::InvalidArgument("invalid autopilot proxy request"))?;

    let stream =
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&target.authority)).await {
            Ok(Ok(s)) => s,
            _ => return Ok(unreachable_reply()),
        };
    let (mut sender, conn) = match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
    {
        Ok(pair) => pair,
        Err(_) => return Ok(unreachable_reply()),
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = match tokio::time::timeout(REQUEST_TIMEOUT, sender.send_request(req)).await {
        Ok(Ok(r)) => r,
        _ => return Ok(unreachable_reply()),
    };

    let status = resp.status();
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return Ok(json_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "error": "autopilot_auth_failed",
                "enabled": true,
                "standalone": true,
                "reason": "Upstream gamja-autopilot rejected console API token",
            }),
        ));
    }
    let content_type = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("application/json; charset=utf-8"));
    let collected = match tokio::time::timeout(
        REQUEST_TIMEOUT,
        Limited::new(resp.into_body(), MAX_PROXY_RESPONSE_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(body)) => body.to_bytes(),
        _ => return Ok(unreachable_reply()),
    };
    Ok(AutopilotProxyReply {
        status,
        content_type,
        body: collected,
    })
}

fn unreachable_reply() -> AutopilotProxyReply {
    json_reply(
        StatusCode::SERVICE_UNAVAILABLE,
        serde_json::json!({
            "error": "autopilot_unavailable",
            "enabled": true,
            "standalone": true,
            "reason": "Standalone gamja-autopilot service is unreachable",
        }),
    )
}

fn json_reply(status: StatusCode, val: serde_json::Value) -> AutopilotProxyReply {
    let body =
        serde_json::to_vec(&val).unwrap_or_else(|_| br#"{"error":"serialization_error"}"#.to_vec());
    AutopilotProxyReply {
        status,
        content_type: HeaderValue::from_static("application/json; charset=utf-8"),
        body: Bytes::from(body),
    }
}
