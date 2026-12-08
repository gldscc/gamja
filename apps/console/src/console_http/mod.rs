//! Console-only HTTP handlers relocated out of `crates/auth`:
//! static console UI assets, `/console/api/operations`, and `/console/api/user/*`
//! storage, containers, uploads, registry, usage, and catalog routes.

pub mod assets;
mod catalog;
mod containers;
mod registry;
mod storage;
mod usage;

pub use assets::{ConsoleAsset, ConsoleUi};

use crate::user_storage::{Catalog, registry::Registry, uploads::Uploads};
use auth::{
    Authority,
    http::{
        HttpReply, boxed_reply, front_door, gateway_denial,
        wire::{body_json, catalog_json, field, form, json, request_cookie, text},
    },
    user::storage::Storage,
};
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use model::{Error, Result};
use serde::Deserialize;
use std::{net::IpAddr, sync::Arc, time::Duration};

/// Console-only HTTP handler state owning static UI assets and user storage/catalog/upload/registry ports.
pub struct ConsoleHttpHandler {
    pub authority: Arc<Authority>,
    pub console_ui: Arc<dyn ConsoleUi>,
    pub containers: Option<Arc<dyn contracts::containers::Directory>>,
    pub user_catalog: Option<Arc<dyn Catalog>>,
    pub user_objects: Option<Arc<dyn Storage>>,
    pub user_files: Option<Arc<dyn Storage>>,
    pub user_usage: Option<Arc<dyn contracts::usage::StorageUsageProvider>>,
    pub uploads: Option<Arc<dyn Uploads>>,
    pub user_registry: Option<Arc<dyn Registry>>,
}

impl ConsoleHttpHandler {
    /// Return `true` when `path` belongs to Console static assets or relocated `/console/api/*` handlers.
    pub fn handles_path(path: &str) -> bool {
        path == "/"
            || path == "/console"
            || path == "/console/"
            || path.starts_with("/console/assets/")
            || (path.starts_with("/console/")
                && path != "/console/api"
                && !path.starts_with("/console/api/"))
            || path == "/console/api/operations"
            || path == "/console/api/user/containers"
            || path == "/console/api/user/usage"
            || path == "/console/api/user/catalog"
            || path == "/console/api/user/uploads/command"
            || path == "/console/api/user/uploads/part"
            || path.starts_with("/console/api/user/registry/")
            || path.starts_with("/console/api/user/files/")
            || path.starts_with("/console/api/user/objects/")
    }

    fn request_timeout(path: &str) -> Duration {
        if path.ends_with("/upload")
            || path.ends_with("/command")
            || path.starts_with("/console/api/user/uploads/")
        {
            Duration::from_secs(600)
        } else {
            Duration::from_secs(10)
        }
    }

    /// Dispatch a streaming Console HTTP request with bounded concurrency, deadline, Origin, and IAM checks.
    pub async fn handle_http_request(&self, request: Request<Incoming>, peer: IpAddr) -> HttpReply {
        let timeout = Self::request_timeout(request.uri().path());
        tokio::time::timeout(timeout, self.handle(request, peer))
            .await
            .unwrap_or_else(|_| boxed_reply(text(503, "request deadline exceeded")))
    }

    async fn handle(&self, request: Request<Incoming>, peer: IpAddr) -> HttpReply {
        if matches!(request.method(), &http::Method::GET | &http::Method::HEAD)
            && matches!(
                request.uri().path(),
                "/console/api/user/files/download" | "/console/api/user/objects/download"
            )
        {
            return self.handle_file_download(request, peer).await;
        }
        boxed_reply(self.handle_buffered(request, peer).await)
    }

    async fn handle_buffered<B>(&self, request: Request<B>, peer: IpAddr) -> Response<Full<Bytes>>
    where
        B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let Ok(_permit) = self.authority.try_acquire_http_slot() else {
            return text(503, "busy");
        };
        if !self.authority.accepts_transport(
            peer,
            front_door::single_header(request.headers(), "x-forwarded-proto"),
        ) {
            return text(403, "untrusted transport");
        }
        match self.route(request).await {
            Ok(response) => response,
            Err(error) => {
                let (status, message) = gateway_denial(&error);
                text(status, message)
            }
        }
    }

    async fn route<B>(&self, request: Request<B>) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or("").to_owned();
        validate_console_route_request(&method, &path, &query, &request, &self.authority)?;

        let cookie = request_cookie(&request, "gamja_session").unwrap_or_default();
        let csrf = front_door::single_header(request.headers(), "x-csrf-token")
            .unwrap_or("")
            .to_owned();

        match (method.clone(), path.as_str()) {
            (http::Method::POST, "/console/api/operations") => {
                assets::console_operations_response(
                    &self.authority,
                    self.console_ui.as_ref(),
                    request,
                    &cookie,
                    &csrf,
                )
                .await
            }
            (http::Method::POST, "/console/api/user/containers") => {
                self.containers_response(request, &cookie, &csrf).await
            }
            (_, p) if p.starts_with("/console/api/user/registry/") => {
                if method != http::Method::POST {
                    return Err(Error::NotFound);
                }
                self.registry_response(request, &cookie, &csrf).await
            }
            (
                http::Method::POST,
                "/console/api/user/uploads/command" | "/console/api/user/uploads/part",
            ) => self.upload_response(request, &cookie, &csrf).await,
            (_, p)
                if p.starts_with("/console/api/user/files/")
                    || p.starts_with("/console/api/user/objects/") =>
            {
                self.file_response(request, &cookie, &csrf, &path).await
            }
            (http::Method::GET, "/console/api/user/usage") => self.user_usage(&cookie).await,
            (http::Method::GET | http::Method::POST, "/console/api/user/catalog") => {
                self.user_catalog(request, &cookie, &csrf, &query).await
            }
            (http::Method::GET, "/console/")
                if !cookie.is_empty() && self.console_ui.asset("/console/user/").is_some() =>
            {
                if let Ok(session) = self.authority.user_session(&cookie).await
                    && !session.is_admin
                {
                    let mut response = text(303, "");
                    response.headers_mut().insert(
                        http::header::LOCATION,
                        http::HeaderValue::from_static("/console/user/"),
                    );
                    response.headers_mut().insert(
                        http::header::CACHE_CONTROL,
                        http::HeaderValue::from_static("no-store"),
                    );
                    return Ok(response);
                }
                assets::console_static_response(self.console_ui.as_ref(), &method, &path)?
                    .ok_or(Error::NotFound)
            }
            _ => assets::console_static_response(self.console_ui.as_ref(), &method, &path)?
                .ok_or(Error::NotFound),
        }
    }
}

fn validate_console_route_request<B>(
    method: &http::Method,
    path: &str,
    query: &str,
    request: &Request<B>,
    authority: &Authority,
) -> Result<()> {
    let max_query = if path == "/console/api/user/catalog"
        || path.starts_with("/console/api/user/files/")
        || path.starts_with("/console/api/user/objects/")
    {
        14 * 1024
    } else {
        8192
    };
    if query.len() > max_query {
        return Err(Error::InvalidArgument("query too long".into()));
    }
    if *method == http::Method::POST && path.starts_with("/console/api/") {
        let origin_guard = front_door::CsrfOriginGuard::new(
            &authority.public_origin().origin().ascii_serialization(),
        )?;
        origin_guard.verify_origin(request.headers())?;
    }
    Ok(())
}
