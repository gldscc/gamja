//! Optional embedded console. The authority retains transport, session, and policy ownership.
use crate::Authority;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Method, Response};
use model::{Error, Result};
use std::{future::Future, pin::Pin, time::Duration};

pub struct ConsoleAsset {
    pub content_type: &'static str,
    pub bytes: &'static [u8],
}

/// Embedded operations-console backend mounted behind the authentication authority.
///
/// Serves public static [`ConsoleAsset`] files and authenticated administrator JSON APIs
/// (snapshots, cluster telemetry, audit log, and 2-step confirmed ops). Unimplemented
/// optional endpoints default to [`Error::NotFound`].
pub trait ConsoleUi: Send + Sync {
    fn preview_placement(
        &self,
        _bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    fn command(
        &self,
        _bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    /// Public static assets only; never place live or secret data in an asset.
    fn asset(&self, path: &str) -> Option<ConsoleAsset>;
    /// Called only after the authority has authenticated a console administrator.
    fn snapshot(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>>;
    /// Optional cluster-wide observability snapshot (`GET /console/api/cluster/snapshot`).
    fn cluster_snapshot(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    /// Optional paginated immutable audit log (`GET /console/api/admin/audit`).
    fn audit_log(
        &self,
        _after_seq: u64,
        _limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    /// Optional 2-step confirmation preview (`POST /console/api/admin/ops/preview`).
    fn preview_admin_op(
        &self,
        _actor: String,
        _session_id: String,
        _bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    /// Optional 2-step guarded & audited admin execution (`POST /console/api/admin/ops`).
    fn execute_admin_op(
        &self,
        _actor: String,
        _session_id: String,
        _bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    /// Wait for actual background work before the embedding owner releases its devices.
    fn quiesce(&self, _timeout: Duration) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
}

impl Authority {
    pub(super) async fn console_response(
        &self,
        method: &Method,
        path: &str,
        query: &str,
        cookie: &str,
    ) -> Result<Option<Response<Full<Bytes>>>> {
        let Some(console) = &self.config.console else {
            return Ok(None);
        };
        if method == Method::GET && (path == "/" || path == "/console") {
            let mut response = super::text(303, "");
            response.headers_mut().insert(
                http::header::LOCATION,
                http::HeaderValue::from_static("/console/"),
            );
            return Ok(Some(response));
        }
        if method == Method::GET && path == "/console/api/cluster/snapshot" {
            self.console_session(cookie).await?;
            if self.has_rbac() {
                let access = self.session_access(cookie, None).await?;
                if !access.resource("system", "get", "status") {
                    return Err(Error::Unauthorized);
                }
            }
            let bytes = console.cluster_snapshot().await?;
            if bytes.len() > 256 * 1024 {
                return Err(Error::ResourceExhausted(
                    "cluster snapshot exceeds 256 KiB".into(),
                ));
            }
            let mut response = Response::new(Full::new(Bytes::from(bytes)));
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json; charset=utf-8"),
            );
            response.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            security(&mut response);
            return Ok(Some(response));
        }
        if method == Method::GET && path == "/console/api/admin/audit" {
            self.console_session(cookie).await?;
            if self.has_rbac() {
                let access = self.session_access(cookie, None).await?;
                let (resource, action, object) =
                    crate::rbac::operation("audit_list", "*", None).ok_or(Error::Unauthorized)?;
                if !access.resource(resource, action, &object) {
                    return Err(Error::Unauthorized);
                }
            }
            let params = super::form(query.as_bytes())?;
            let after_seq = params
                .get("after_seq")
                .map(|v| v.parse::<u64>())
                .transpose()
                .map_err(|_| Error::InvalidArgument("invalid audit after_seq"))?
                .unwrap_or(0);
            let limit = params
                .get("limit")
                .map(|v| v.parse::<usize>())
                .transpose()
                .map_err(|_| Error::InvalidArgument("invalid audit limit"))?
                .unwrap_or(64);
            if limit == 0 || limit > 256 {
                return Err(Error::InvalidArgument("audit limit outside 1..=256"));
            }
            let bytes = console.audit_log(after_seq, limit).await?;
            if bytes.len() > 256 * 1024 {
                return Err(Error::ResourceExhausted(
                    "audit log page exceeds 256 KiB".into(),
                ));
            }
            let mut response = Response::new(Full::new(Bytes::from(bytes)));
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json; charset=utf-8"),
            );
            response.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            security(&mut response);
            return Ok(Some(response));
        }
        if method == Method::GET && path == "/console/api/snapshot" {
            self.console_session(cookie).await?;
            let mut bytes = console.snapshot().await?;
            if self.has_rbac() {
                let access = self.session_access(cookie, None).await?;
                if !access.resource("system", "get", "status") {
                    return Err(Error::Unauthorized);
                }
                let mut value: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::Corruption("invalid console snapshot".into()))?;
                let group = value["volume"]["id"].as_str().unwrap_or("").to_owned();
                if let Some(devices) = value["devices"].as_array_mut() {
                    devices.retain(|d| {
                        d["id"].as_u64().is_some_and(|id| {
                            access.resource("devices", "get", &format!("{group}/{id}"))
                        })
                    });
                }
                let ids: Vec<_> = value["devices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|d| d["id"].as_u64())
                    .collect();
                if let Some(capabilities) = value["management"].as_array_mut() {
                    capabilities.retain(|name| {
                        let Some(name) = name.as_str() else {
                            return false;
                        };
                        let device_action = matches!(name, "grow" | "replace" | "remove");
                        if device_action {
                            ids.iter().any(|id| {
                                crate::rbac::operation(name, &group, Some(*id))
                                    .is_some_and(|(r, a, o)| access.resource(r, a, &o))
                            })
                        } else {
                            crate::rbac::operation(name, &group, None)
                                .is_some_and(|(r, a, o)| access.resource(r, a, &o))
                        }
                    });
                }
                if !access.resource("system", "get", "operations") {
                    value["jobs"] = serde_json::json!([]);
                }
                if !value["management"]
                    .as_array()
                    .is_some_and(|names| names.iter().any(|n| n == "join" || n == "replace"))
                {
                    value["candidates"] = serde_json::json!([]);
                    value["candidate_states"] = serde_json::json!([]);
                    if !crate::rbac::operation("join", &group, None).is_some_and(
                        |(resource, action, object)| access.resource(resource, action, &object),
                    ) {
                        value["unapproved_devices"] = serde_json::json!([]);
                    }
                    value["candidate_states"] = serde_json::json!([]);
                }
                bytes = serde_json::to_vec(&value).map_err(|e| Error::Backend(Box::new(e)))?;
            }
            if bytes.len() > 64 * 1024 {
                return Err(Error::ResourceExhausted(
                    "console snapshot exceeds64KiB".into(),
                ));
            }
            let mut response = Response::new(Full::new(Bytes::from(bytes)));
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json; charset=utf-8"),
            );
            response.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            security(&mut response);
            return Ok(Some(response));
        }
        let page_not_found = path.starts_with("/console/")
            && path != "/console/"
            && path != "/console/assets"
            && path != "/console/api"
            && !path.starts_with("/console/assets/")
            && !path.starts_with("/console/api/");
        if path == "/console/" || path.starts_with("/console/assets/") || page_not_found {
            if method != Method::GET && method != Method::HEAD {
                return Err(Error::NotFound);
            }
            let asset = console
                .asset(if page_not_found { "/console/404" } else { path })
                .ok_or(Error::NotFound)?;
            let mut response = Response::new(Full::new(if method == Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from_static(asset.bytes)
            }));
            if page_not_found {
                *response.status_mut() = http::StatusCode::NOT_FOUND;
            }
            response.headers_mut().insert(
                "content-type",
                asset
                    .content_type
                    .parse()
                    .map_err(|_| Error::InvalidArgument("invalid console asset type"))?,
            );
            response.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-cache"),
            );
            security(&mut response);
            return Ok(Some(response));
        }
        Ok(None)
    }
}

pub(super) fn security<B>(response: &mut Response<B>) {
    for (name, value) in [
        (
            http::header::CONTENT_SECURITY_POLICY,
            http::HeaderValue::from_static(
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            ),
        ),
        (
            http::header::X_CONTENT_TYPE_OPTIONS,
            http::HeaderValue::from_static("nosniff"),
        ),
        (
            http::header::REFERRER_POLICY,
            http::HeaderValue::from_static("no-referrer"),
        ),
        (
            http::header::X_FRAME_OPTIONS,
            http::HeaderValue::from_static("DENY"),
        ),
    ] {
        response.headers_mut().insert(name, value);
    }
}
