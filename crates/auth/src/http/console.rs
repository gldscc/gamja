//! Optional embedded console. The authority retains transport, session, and policy ownership.
use super::wire::{checked_security_headers, json_no_store_response};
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
        let Some(console) = &self.config.ports.console else {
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
            return Ok(Some(
                self.console_cluster_snapshot(console.as_ref(), cookie)
                    .await?,
            ));
        }
        if method == Method::GET && path == "/console/api/admin/audit" {
            return Ok(Some(
                self.console_audit_log(console.as_ref(), query, cookie)
                    .await?,
            ));
        }
        if method == Method::GET && path == "/console/api/snapshot" {
            return Ok(Some(self.console_snapshot(console.as_ref(), cookie).await?));
        }
        console_asset_response(console.as_ref(), method, path)
    }

    async fn console_cluster_snapshot(
        &self,
        console: &dyn ConsoleUi,
        cookie: &str,
    ) -> Result<Response<Full<Bytes>>> {
        self.require_console_rbac(cookie, "system", "get", "status")
            .await?;
        let bytes = console.cluster_snapshot().await?;
        json_no_store_response(bytes, 256 * 1024, "cluster snapshot exceeds 256 KiB")
    }

    async fn console_audit_log(
        &self,
        console: &dyn ConsoleUi,
        query: &str,
        cookie: &str,
    ) -> Result<Response<Full<Bytes>>> {
        let (resource, action, object) =
            crate::rbac::operation("audit_list", "*", None).ok_or(Error::Unauthorized)?;
        self.require_console_rbac(cookie, resource, action, &object)
            .await?;
        let params = super::form(query.as_bytes())?;
        let after_seq = params
            .get("after_seq")
            .map(|v| v.parse::<u64>())
            .transpose()
            .map_err(|_| Error::InvalidArgument("invalid audit after_seq".into()))?
            .unwrap_or(0);
        let limit = params
            .get("limit")
            .map(|v| v.parse::<usize>())
            .transpose()
            .map_err(|_| Error::InvalidArgument("invalid audit limit".into()))?
            .unwrap_or(64);
        if limit == 0 || limit > 256 {
            return Err(Error::InvalidArgument("audit limit outside 1..=256".into()));
        }
        let bytes = console.audit_log(after_seq, limit).await?;
        json_no_store_response(bytes, 256 * 1024, "audit log page exceeds 256 KiB")
    }

    async fn console_snapshot(
        &self,
        console: &dyn ConsoleUi,
        cookie: &str,
    ) -> Result<Response<Full<Bytes>>> {
        self.require_console_rbac(cookie, "system", "get", "status")
            .await?;
        let mut bytes = console.snapshot().await?;
        if self.has_rbac() {
            let access = self.session_access(cookie, None).await?;
            bytes = filter_snapshot_rbac(&access, bytes)?;
        }
        json_no_store_response(bytes, 64 * 1024, "console snapshot exceeds64KiB")
    }
}

fn filter_snapshot_rbac(access: &crate::user::Access, bytes: Vec<u8>) -> Result<Vec<u8>> {
    let mut value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| Error::Corruption("invalid console snapshot".into()))?;
    let group = value["volume"]["id"].as_str().unwrap_or("").to_owned();
    if let Some(devices) = value["devices"].as_array_mut() {
        devices.retain(|d| {
            d["id"]
                .as_u64()
                .is_some_and(|id| access.resource("devices", "get", &format!("{group}/{id}")))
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
            if matches!(name, "grow" | "replace" | "remove") {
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
        if !crate::rbac::operation("join", &group, None)
            .is_some_and(|(r, a, o)| access.resource(r, a, &o))
        {
            value["unapproved_devices"] = serde_json::json!([]);
        }
    }
    serde_json::to_vec(&value).map_err(Error::backend)
}

fn console_asset_response(
    console: &dyn ConsoleUi,
    method: &Method,
    path: &str,
) -> Result<Option<Response<Full<Bytes>>>> {
    let page_not_found = path.starts_with("/console/")
        && path != "/console/"
        && path != "/console/assets"
        && path != "/console/api"
        && !path.starts_with("/console/assets/")
        && !path.starts_with("/console/api/");
    if path != "/console/" && !path.starts_with("/console/assets/") && !page_not_found {
        return Ok(None);
    }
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
            .map_err(|_| Error::InvalidArgument("invalid console asset type".into()))?,
    );
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-cache"),
    );
    checked_security_headers(&mut response);
    Ok(Some(response))
}
