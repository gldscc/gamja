//! Bounded HTTP/1 management and STS endpoint. TLS terminates at an explicit trusted proxy.
pub mod console;
mod containers;
#[cfg(test)]
mod proxy_tests;
mod registry;
mod routes;
mod storage;
mod usage;
mod user;
mod webdav;
mod wire;

pub(crate) use wire::{form, iso8601};

/// Boxed streaming HTTP response body returned by [`Authority::handle_http_request`].
pub type HttpReply = storage::transfer::Reply;

use crate::Authority;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use serde::Deserialize;
use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};
use wire::{body, body_json, catalog_json, field, json, request_cookie, sts_error, text};

pub struct RunningServer {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}
impl RunningServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    pub async fn shutdown(self) -> Result<()> {
        let _ = self.stop.send(true);
        self.task
            .await
            .map_err(|_| Error::ResourceExhausted("authority listener failed".into()))?
    }
}
impl Authority {
    pub async fn serve(self: Arc<Self>, address: SocketAddr) -> Result<RunningServer> {
        self.serve_with_shutdown_timeout(address, Duration::from_secs(10))
            .await
    }
    pub async fn serve_with_shutdown_timeout(
        self: Arc<Self>,
        address: SocketAddr,
        shutdown_timeout: Duration,
    ) -> Result<RunningServer> {
        if !address.ip().is_loopback()
            && (self.config.public_origin.scheme() != "https"
                || (self.config.trusted_proxy_ips.is_empty()
                    && self.config.trusted_proxy_cidrs.is_empty()))
        {
            return Err(Error::InvalidArgument(
                "nonloopback authority listener requires HTTPS origin and trusted proxy networks",
            ));
        }
        let listener = TcpListener::bind(address)
            .await
            .map_err(|e| Error::Backend(Box::new(e)))?;
        let address = listener
            .local_addr()
            .map_err(|e| Error::Backend(Box::new(e)))?;
        let (stop, mut stopping) = watch::channel(false);
        let slots = Arc::new(Semaphore::new(32));
        let task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = stopping.changed() => break,
                    (stream, peer) = streaming::net::accept_resilient(&listener), if tasks.len() < 32 => {
                        let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                        let authority = self.clone();
                        let mut connection_stop=stopping.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            let service = service_fn(move |request| {
                                let authority = authority.clone();
                                async move {
                                    Ok::<_, Infallible>(
                                        authority.handle_http_request(request, peer.ip()).await,
                                    )
                                }
                            });
                            let mut builder = hyper::server::conn::http1::Builder::new();
                            builder.keep_alive(false).max_buf_size(16*1024).max_headers(32).timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(10));
                            let connection=builder.serve_connection(TokioIo::new(stream),service);tokio::pin!(connection);
                            tokio::select! {
                                _=tokio::time::sleep(Duration::from_secs(600))=>{},
                                _=connection.as_mut()=>{},
                                _=connection_stop.changed()=>{connection.as_mut().graceful_shutdown();let _=tokio::time::timeout(shutdown_timeout,connection.as_mut()).await;},
                            }
                        });
                    },
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                }
            }
            while tasks.join_next().await.is_some() {}
            Ok(())
        });
        Ok(RunningServer {
            address,
            stop,
            task,
        })
    }
    fn request_timeout(path: &str) -> Duration {
        if path.ends_with("/upload")
            || path.ends_with("/command")
            || path.starts_with("/console/api/user/uploads/")
            || path.starts_with("/dav")
        {
            Duration::from_secs(600)
        } else {
            Duration::from_secs(10)
        }
    }

    /// Dispatch a single HTTP/1.1 request in-process with identical transport, admission,
    /// per-route deadline, CSRF, Origin, RBAC, and security-header semantics as [`Self::serve`].
    pub async fn handle_http_request(&self, request: Request<Incoming>, peer: IpAddr) -> HttpReply {
        let timeout = Self::request_timeout(request.uri().path());
        tokio::time::timeout(timeout, self.handle(request, peer))
            .await
            .unwrap_or_else(|_| storage::transfer::boxed(text(503, "request deadline exceeded")))
    }

    /// Dispatch a buffered in-process HTTP request (e.g. console command delegation) directly
    /// through [`Authority`] without a loopback TCP listener or socket hop.
    pub async fn handle_buffered_http_request(
        &self,
        request: Request<Full<Bytes>>,
        peer: IpAddr,
    ) -> Response<Full<Bytes>> {
        let timeout = Self::request_timeout(request.uri().path());
        tokio::time::timeout(timeout, self.handle_buffered(request, peer))
            .await
            .unwrap_or_else(|_| text(503, "request deadline exceeded"))
    }

    async fn handle(&self, request: Request<Incoming>, peer: IpAddr) -> HttpReply {
        if request.uri().path() == "/dav" || request.uri().path().starts_with("/dav/") {
            return self.dav_response(request, peer).await;
        }
        if matches!(request.method(), &http::Method::GET | &http::Method::HEAD)
            && matches!(
                request.uri().path(),
                "/console/api/user/files/download" | "/console/api/user/objects/download"
            )
        {
            return self.handle_file_download(request, peer).await;
        }
        storage::transfer::boxed(self.handle_buffered(request, peer).await)
    }
    async fn handle_buffered<B>(&self, request: Request<B>, peer: IpAddr) -> Response<Full<Bytes>>
    where
        B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let Ok(_permit) = self.http_slots.clone().try_acquire_owned() else {
            return text(503, "busy");
        };
        if !self.config.accepts_transport(
            peer,
            request
                .headers()
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok()),
        ) {
            return text(403, "untrusted transport");
        }
        let sts =
            request.method() == http::Method::POST && matches!(request.uri().path(), "/" | "/sts");
        match self.route(request, peer).await {
            Ok(response) => response,
            Err(error) => {
                if sts {
                    return sts_error(&error);
                }
                if crate::quarantine::QuarantineSet::is_quarantine_error(&error) {
                    return text(403, contracts::QUARANTINED_PRINCIPAL_MESSAGE);
                }
                let status = error.http_status();
                text(
                    status,
                    if status == 503 {
                        "authority unavailable"
                    } else {
                        "request denied"
                    },
                )
            }
        }
    }
    async fn route<B>(&self, request: Request<B>, peer: IpAddr) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        if path.starts_with("/scim/v2/") {
            let auth_header = request
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let query = request.uri().query().unwrap_or("").to_owned();
            let body_bytes = if matches!(
                method,
                http::Method::POST | http::Method::PUT | http::Method::PATCH
            ) {
                body(request).await?
            } else {
                Bytes::new()
            };
            return self
                .handle_scim(&method, &path, &query, auth_header.as_deref(), &body_bytes)
                .await;
        }
        let cookie = request_cookie(&request, "gamja_session").unwrap_or_default();
        let pending = request_cookie(&request, "gamja_oidc_pending").unwrap_or_default();
        let saml_pending = request_cookie(&request, "gamja_saml_pending").unwrap_or_default();
        let csrf = request
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let query = request.uri().query().unwrap_or("").to_owned();
        let console_navigation = self.config.console.is_some()
            && request
                .headers()
                .get("accept")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|value| value.contains("text/html"));
        if query.len()
            > (if path == "/console/api/user/catalog"
                || path.starts_with("/console/api/user/files/")
                || path.starts_with("/console/api/user/objects/")
            {
                14 * 1024
            } else {
                8192
            })
        {
            return Err(Error::InvalidArgument("query too long"));
        }
        if (method == http::Method::POST
            || (matches!(method, http::Method::PATCH | http::Method::DELETE)
                && (path == "/auth/service-accounts"
                    || path.starts_with("/auth/service-accounts/"))))
            && path != "/auth/saml/acs"
            && !(path == "/auth/dav/credentials" && request.headers().contains_key("authorization"))
            && (path.starts_with("/auth/") || path.starts_with("/console/api/"))
            && request
                .headers()
                .get("origin")
                .and_then(|v| v.to_str().ok())
                != Some(
                    self.config
                        .public_origin
                        .origin()
                        .ascii_serialization()
                        .as_str(),
                )
        {
            return Err(Error::Unauthorized);
        }
        if method == http::Method::POST && path == "/auth/dav/credentials" {
            return self.dav_credentials_response(request, &cookie, &csrf).await;
        }
        if method == http::Method::POST && path == "/console/api/placement/preview" {
            self.require_admin(&cookie, Some(&csrf)).await?;
            if self.has_rbac()
                && !self.session_access(&cookie, Some(&csrf)).await?.resource(
                    "system",
                    "get",
                    "placement",
                )
            {
                return Err(Error::Unauthorized);
            }
            let console = self.config.console.as_ref().ok_or(Error::NotFound)?;
            let value = console
                .preview_placement(body(request).await?.to_vec())
                .await?;
            let mut response = Response::new(Full::new(Bytes::from(value)));
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
            response.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            console::security(&mut response);
            return Ok(response);
        }
        if method == http::Method::POST && path == "/console/api/operations" {
            self.require_admin(&cookie, Some(&csrf)).await?;
            let console = self.config.console.as_ref().ok_or(Error::NotFound)?;
            let bytes = body(request).await?;
            if bytes.len() > 4096 {
                return Err(Error::InvalidArgument("management request exceeds4KiB"));
            }
            if self.has_rbac() {
                let access = self.session_access(&cookie, Some(&csrf)).await?;
                let request: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::InvalidArgument("invalid operation request"))?;
                let group = self
                    .config
                    .console_group
                    .as_deref()
                    .ok_or(Error::InvalidArgument(
                        "console group binding required for RBAC",
                    ))?;
                let command = &request["command"];
                let (resource, action, object) = crate::rbac::operation(
                    command["operation"].as_str().unwrap_or(""),
                    group,
                    command["device"].as_u64(),
                )
                .ok_or(Error::InvalidArgument("unknown operation permission"))?;
                if !access.resource(resource, action, &object) {
                    return Err(Error::Unauthorized);
                }
            }
            let value = console.command(bytes.to_vec()).await?;
            if value.len() > 4096 {
                return Err(Error::ResourceExhausted(
                    "management reply exceeds4KiB".into(),
                ));
            }
            let mut response = Response::new(Full::new(Bytes::from(value)));
            *response.status_mut() = http::StatusCode::ACCEPTED;
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
            response.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            console::security(&mut response);
            return Ok(response);
        }
        if method == http::Method::POST
            && matches!(
                path.as_str(),
                "/console/api/admin/ops/preview" | "/console/api/admin/ops"
            )
        {
            let (session_id, access) = self.admin_context(&cookie, Some(&csrf)).await?;
            let console = self.config.console.as_ref().ok_or(Error::NotFound)?;
            let bytes = body(request).await?;
            if bytes.len() > 16 * 1024 {
                return Err(Error::InvalidArgument("admin op request exceeds 16 KiB"));
            }
            if self.has_rbac() {
                let parsed: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::InvalidArgument("invalid admin op request JSON"))?;
                let op = &parsed["op"];
                let action_name = op["action"].as_str().unwrap_or("");
                let target = op["target_node_id"]
                    .as_str()
                    .or_else(|| op["token_id"].as_str())
                    .or(self.config.console_group.as_deref())
                    .unwrap_or("*");
                let (resource, action, object) = crate::rbac::operation(action_name, target, None)
                    .ok_or(Error::InvalidArgument("unknown admin operation"))?;
                if !access.resource(resource, action, &object) {
                    return Err(Error::Unauthorized);
                }
            }
            let reply = if path == "/console/api/admin/ops/preview" {
                console
                    .preview_admin_op(access.principal, session_id, bytes.to_vec())
                    .await?
            } else {
                console
                    .execute_admin_op(access.principal, session_id, bytes.to_vec())
                    .await?
            };
            if reply.len() > 64 * 1024 {
                return Err(Error::ResourceExhausted(
                    "admin op reply exceeds 64 KiB".into(),
                ));
            }
            let mut response = Response::new(Full::new(Bytes::from(reply)));
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json; charset=utf-8"),
            );
            response.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            console::security(&mut response);
            return Ok(response);
        }
        if path == "/console/api/user/containers" && method == http::Method::POST {
            return self.containers_response(request, &cookie, &csrf).await;
        }
        if path.starts_with("/console/api/user/registry/") {
            if method != http::Method::POST {
                return Err(Error::NotFound);
            }
            return self.registry_response(request, &cookie, &csrf).await;
        }
        if matches!(
            path.as_str(),
            "/console/api/user/uploads/command" | "/console/api/user/uploads/part"
        ) && method == http::Method::POST
        {
            return self.upload_response(request, &cookie, &csrf).await;
        }
        if path.starts_with("/console/api/user/files/")
            || path.starts_with("/console/api/user/objects/")
        {
            return self.file_response(request, &cookie, &csrf, &path).await;
        }
        if method == http::Method::GET && path == "/console/api/user/usage" {
            return self.user_usage(&cookie).await;
        }
        if (method == http::Method::GET || method == http::Method::POST)
            && path == "/console/api/user/catalog"
        {
            return self.user_catalog(request, &cookie, &csrf, &query).await;
        }
        if let Some(response) = self
            .console_response(&method, &path, &query, &cookie)
            .await?
        {
            return Ok(response);
        }
        if path == "/auth/service-accounts" || path.starts_with("/auth/service-accounts/") {
            return self
                .handle_service_account_route(&method, &path, &cookie, &csrf, request)
                .await;
        }
        self.handle_auth_or_sts(
            request,
            routes::AuthRouteContext {
                peer,
                method: &method,
                path: &path,
                query: &query,
                cookie: &cookie,
                pending: &pending,
                saml_pending: &saml_pending,
                csrf: &csrf,
                console_navigation,
            },
        )
        .await
    }
}
