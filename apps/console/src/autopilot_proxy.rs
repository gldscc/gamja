#![forbid(unsafe_code)]
//! Stateless HTTP/1.1 proxy to standalone Decision AI (`gamja-autopilot`, `:8082`).
//!
//! `gamja-console` holds zero embedded AI engines, zero LLM API keys (`GAMJA_AI_API_KEY`),
//! and zero external internet/LLM egress. When `GAMJA_AUTOPILOT_URL` is unconfigured (`None`),
//! `GET /console/api/autopilot/status` returns a clean `200` standalone-disabled JSON payload
//! (`tier2_approval_mode: "manual_only"`) and `POST` endpoints return `503 Service Unavailable`.

use crate::shared::validate_segment_id;
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode};
use model::{Error, Result};
use std::time::Duration;
use transport::http_client::{HttpClient, HttpClientConfig, HttpRequest, TlsMode};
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
    origin: String,
    base_path: String,
    operator_token: Option<Zeroizing<String>>,
    ingest_token: Option<Zeroizing<String>>,
}

/// Stateless proxy to an optional standalone `gamja-autopilot` HTTP service.
#[derive(Clone)]
pub struct AutopilotProxy {
    target: Option<AutopilotTarget>,
    http: HttpClient,
}

/// Validate a configured `autopilot_url` (`http://` base URL without credentials, query, or fragment).
pub fn validate_autopilot_url(raw: &str) -> Result<()> {
    let _ = parse_autopilot_target(raw, None, None)?;
    Ok(())
}

impl AutopilotProxy {
    /// Construct a stateless proxy from optional `autopilot_url` and role-scoped bearer tokens.
    pub fn new(
        autopilot_url: Option<&str>,
        operator_token: Option<&str>,
        ingest_token: Option<&str>,
    ) -> Result<Self> {
        let target = match autopilot_url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(parse_autopilot_target(raw, operator_token, ingest_token)?),
            None => None,
        };
        let http = HttpClient::new(HttpClientConfig {
            tls: TlsMode::PlaintextOnly,
            connect_timeout: CONNECT_TIMEOUT,
            request_timeout: REQUEST_TIMEOUT,
            max_response_bytes: MAX_PROXY_RESPONSE_BYTES,
            ..HttpClientConfig::default()
        })?;
        Ok(Self { target, http })
    }

    /// Dispatch a validated `/console/api/autopilot/*` request to standalone `gamja-autopilot`,
    /// or return clean standalone-disabled responses when `autopilot_url` is `None`.
    pub async fn forward_route(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        body_bytes: Bytes,
    ) -> Result<AutopilotProxyReply> {
        let (method, upstream_path, is_ingest) = map_autopilot_route(is_get, is_post, path)?;
        let Some(target) = &self.target else {
            return Ok(unconfigured_reply(&method));
        };
        send_upstream(
            &self.http,
            target,
            method,
            &upstream_path,
            is_ingest,
            body_bytes,
        )
        .await
    }
}

fn parse_autopilot_target(
    raw: &str,
    operator_token: Option<&str>,
    ingest_token: Option<&str>,
) -> Result<AutopilotTarget> {
    let parsed = Url::parse(raw.trim())
        .map_err(|_| Error::InvalidArgument("invalid GAMJA_AUTOPILOT_URL".into()))?;
    if parsed.scheme() != "http"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(Error::InvalidArgument(
            "GAMJA_AUTOPILOT_URL must be an http:// base URL without credentials, query, or fragment".into(),
        ));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or(Error::InvalidArgument(
            "GAMJA_AUTOPILOT_URL missing host".into(),
        ))?;
    let port = parsed
        .port_or_known_default()
        .ok_or(Error::InvalidArgument(
            "GAMJA_AUTOPILOT_URL missing port".into(),
        ))?;
    let origin = format!("http://{host}:{port}");
    let base_path = parsed.path().trim_end_matches('/').to_owned();
    let trim_tok = |tok: Option<&str>| {
        tok.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_owned()))
    };
    Ok(AutopilotTarget {
        origin,
        base_path,
        operator_token: trim_tok(operator_token),
        ingest_token: trim_tok(ingest_token),
    })
}

fn map_autopilot_route(is_get: bool, is_post: bool, path: &str) -> Result<(Method, String, bool)> {
    match (is_get, is_post, path) {
        (true, false, "/console/api/autopilot/status") => {
            Ok((Method::GET, "/v1/autopilot/status".to_owned(), false))
        }
        (true, false, "/console/api/autopilot/prescriptions") => {
            Ok((Method::GET, "/v1/autopilot/prescriptions".to_owned(), false))
        }
        (false, true, "/console/api/autopilot/decide") => {
            Ok((Method::POST, "/v1/autopilot/decide".to_owned(), false))
        }
        (false, true, "/console/api/autopilot/tickets") => {
            Ok((Method::POST, "/v1/autopilot/tickets".to_owned(), true))
        }
        (false, true, "/console/api/autopilot/ask") => {
            Ok((Method::POST, "/v1/autopilot/ask".to_owned(), false))
        }
        (false, true, "/console/api/autopilot/mode") => {
            Ok((Method::POST, "/v1/autopilot/mode".to_owned(), false))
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
                    false,
                ))
            } else if let Some(id) = rest.strip_suffix("/reject") {
                validate_segment_id(id)?;
                Ok((
                    Method::POST,
                    format!("/v1/autopilot/approvals/{id}/reject"),
                    false,
                ))
            } else {
                Err(Error::NotFound)
            }
        }
        _ => Err(Error::NotFound),
    }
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
    http: &HttpClient,
    target: &AutopilotTarget,
    method: Method,
    upstream_path: &str,
    is_ingest: bool,
    body_bytes: Bytes,
) -> Result<AutopilotProxyReply> {
    let url = format!("{}{}{}", target.origin, target.base_path, upstream_path);
    let mut req = HttpRequest::new(method.clone(), url).body(body_bytes);
    if method == Method::POST {
        req = req.header_value(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    let role_token = if is_ingest {
        target.ingest_token.as_ref()
    } else {
        target.operator_token.as_ref()
    };
    if let Some(tok) = role_token {
        let auth_val = format!("Bearer {}", tok.as_str());
        if let Ok(hv) = HeaderValue::from_str(&auth_val) {
            req = req.header_value(http::header::AUTHORIZATION, hv);
        }
    }

    let resp = match http.send(req).await {
        Ok(reply) => reply,
        Err(_) => return Ok(unreachable_reply()),
    };
    if matches!(
        resp.status,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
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
        .headers
        .get(http::header::CONTENT_TYPE)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("application/json; charset=utf-8"));
    Ok(AutopilotProxyReply {
        status: resp.status,
        content_type,
        body: resp.body,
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
