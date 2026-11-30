#![forbid(unsafe_code)]
//! Bounded HTTP/1.1 front-end router for `gamja-console` (`:8080`).
//!
//! Serves `/console/api/autopilot/*`, `/console/api/events/*`, `/console/api/hooks*`,
//! `/console/api/ops/*`, and `/console/api/tables/*` with identical transport, Origin,
//! admin session, and CSRF checks as `auth::Authority`, while forwarding all other routes
//! cleanly to the internal `Authority` loopback listener.

mod autorag_routes;
mod branch_routes;
mod codec;
mod events_hooks;
mod ops_routes;
mod projection_routes;
mod shield_routes;
pub mod user_routes;

use crate::{
    admin::{authorize_admin_http, shield::ConsoleShieldService},
    auth_ops::ConsoleAuthService,
    autopilot_proxy::AutopilotProxy,
    config::ConsoleConfig,
    ops_proxy::OpsProxyService,
    shared::proxy_transport::ProxyTransport,
    user_ops::UserOpsService,
};
use auth::Authority;
use bytes::Bytes;
use http::{Method, Request, Response};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use ipnet::IpNet;
use model::{Error, Result};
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

use codec::{
    RouterBoxBody as BoxBody, boxed_text, json_response, map_error_response, read_json_body,
};

pub struct RouterConfig {
    pub public_origin: String,
    pub trusted_proxy_ips: Vec<IpAddr>,
    pub trusted_proxy_cidrs: Vec<IpNet>,
}

impl RouterConfig {
    pub fn from_console(cfg: &ConsoleConfig) -> Result<Self> {
        let auth_cfg = cfg.build_auth_config()?;
        Ok(Self {
            public_origin: auth_cfg.public_origin.origin().ascii_serialization(),
            trusted_proxy_ips: cfg.trusted_proxy_ips.clone(),
            trusted_proxy_cidrs: auth_cfg.trusted_proxy_cidrs,
        })
    }

    fn accepts_transport(&self, peer: IpAddr, forwarded_proto: Option<&str>) -> bool {
        let trusted = self.trusted_proxy_ips.contains(&peer)
            || self.trusted_proxy_cidrs.iter().any(|n| n.contains(&peer));
        if trusted {
            forwarded_proto == Some("https")
        } else {
            peer.is_loopback()
        }
    }
}

pub struct ConsoleHttpServer {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl ConsoleHttpServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub async fn shutdown(self) -> Result<()> {
        let _ = self.stop.send(true);
        self.task
            .await
            .map_err(|_| Error::ResourceExhausted("console http router failed".into()))?
    }
}

pub struct ConsoleRouterParams {
    pub bind: SocketAddr,
    pub authority_addr: SocketAddr,
    pub authority: Arc<Authority>,
    pub auth_ops: Arc<ConsoleAuthService>,
    pub autopilot: Arc<AutopilotProxy>,
    pub ops: Arc<OpsProxyService>,
    pub shield: Arc<ConsoleShieldService>,
    pub user_ops: Arc<UserOpsService>,
    pub cfg: RouterConfig,
    pub drain_timeout: Duration,
}

pub async fn start_router(params: ConsoleRouterParams) -> Result<ConsoleHttpServer> {
    let ConsoleRouterParams {
        bind,
        authority_addr,
        authority,
        auth_ops,
        autopilot,
        ops,
        shield,
        user_ops,
        cfg,
        drain_timeout,
    } = params;
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let address = listener
        .local_addr()
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let (stop, mut stopping) = watch::channel(false);
    let slots = Arc::new(Semaphore::new(64));
    let ctx = Arc::new(RouterState {
        authority_addr,
        authority,
        auth_ops,
        autopilot,
        ops,
        shield,
        user_ops,
        cfg,
    });

    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stopping.changed() => break,
                (stream, peer) = streaming::net::accept_resilient(&listener), if tasks.len() < 64 => {
                    let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else { continue };
                    let ctx = Arc::clone(&ctx);
                    let mut conn_stop = stopping.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let service = service_fn(move |req| {
                            let ctx = Arc::clone(&ctx);
                            async move {
                                Ok::<_, Infallible>(ctx.handle(req, peer.ip()).await)
                            }
                        });
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder
                            .keep_alive(false)
                            .max_buf_size(16 * 1024)
                            .max_headers(32)
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(10));
                        let conn = builder.serve_connection(TokioIo::new(stream), service);
                        tokio::pin!(conn);
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(600)) => {},
                            _ = conn.as_mut() => {},
                            _ = conn_stop.changed() => {
                                conn.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(drain_timeout, conn.as_mut()).await;
                            }
                        }
                    });
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
        while tasks.join_next().await.is_some() {}
        Ok(())
    });

    Ok(ConsoleHttpServer {
        address,
        stop,
        task,
    })
}

pub(super) struct RouterState {
    pub(super) authority_addr: SocketAddr,
    pub(super) authority: Arc<Authority>,
    pub(super) auth_ops: Arc<ConsoleAuthService>,
    pub(super) autopilot: Arc<AutopilotProxy>,
    pub(super) ops: Arc<OpsProxyService>,
    pub(super) shield: Arc<ConsoleShieldService>,
    pub(super) user_ops: Arc<UserOpsService>,
    pub(super) cfg: RouterConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AdminRouteMethod {
    Get,
    Post,
    Put,
    Other,
}

impl AdminRouteMethod {
    pub(super) fn from_http(method: &Method) -> Self {
        match *method {
            Method::GET => Self::Get,
            Method::POST => Self::Post,
            Method::PUT => Self::Put,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct AdminRouteCtx<'a> {
    pub(super) method: AdminRouteMethod,
    pub(super) path: &'a str,
    pub(super) query: &'a str,
    pub(super) body_bytes: &'a [u8],
    pub(super) principal: &'a str,
}

impl RouterState {
    async fn handle(&self, req: Request<Incoming>, peer: IpAddr) -> Response<BoxBody> {
        let forwarded_proto = req
            .headers()
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok());
        if !self.cfg.accepts_transport(peer, forwarded_proto) {
            return boxed_text(403, "untrusted transport");
        }
        if is_wave2_route(req.uri().path()) {
            match self.handle_wave2(req).await {
                Ok(resp) => resp,
                Err(err) => map_error_response(&err),
            }
        } else if user_routes::is_user_wave25_route(req.uri().path()) {
            match self.handle_user_wave25(req).await {
                Ok(resp) => resp,
                Err(err) => user_routes::map_user_error_response(&err),
            }
        } else {
            if let Some(branch_hdr) = req
                .headers()
                .get("x-gamja-branch")
                .and_then(|v| v.to_str().ok())
                && req.uri().path().starts_with("/console/api/user/")
            {
                match user_routes::authorize_user_http(
                    &self.authority,
                    req.method(),
                    req.headers(),
                    &self.cfg.public_origin,
                )
                .await
                {
                    Ok(auth) => {
                        if let Err(err) = self
                            .user_ops
                            .validate_user_branch_selector(&auth, Some(branch_hdr))
                            .await
                        {
                            return user_routes::map_user_error_response(&err);
                        }
                    }
                    Err(err) => return map_error_response(&err),
                }
            }
            self.proxy_to_authority(req).await
        }
    }

    async fn handle_wave2(&self, req: Request<Incoming>) -> Result<Response<BoxBody>> {
        let session = authorize_admin_http(
            &self.authority,
            req.method(),
            req.headers(),
            &self.cfg.public_origin,
        )
        .await?;

        let method = AdminRouteMethod::from_http(req.method());
        let is_get = method == AdminRouteMethod::Get;
        let is_post = method == AdminRouteMethod::Post;
        let is_put = method == AdminRouteMethod::Put;
        let path = req.uri().path().to_owned();

        if is_get && path == "/console/api/events/stream" {
            return self.handle_sse(req.uri().query().unwrap_or("")).await;
        }
        let query = if is_get
            && (matches!(
                path.as_str(),
                "/console/api/events/outbox" | "/console/api/ops/telemetry"
            ) || path == "/console/api/admin/branches"
                || path.starts_with("/console/api/admin/branches/")
                || path == "/console/api/admin/projections"
                || path.starts_with("/console/api/admin/projections/")
                || path == "/console/api/admin/autorag"
                || path.starts_with("/console/api/admin/autorag/"))
        {
            Some(req.uri().query().unwrap_or("").to_owned())
        } else {
            None
        };
        let body_bytes = if is_post || is_put {
            read_json_body(req).await?
        } else {
            Bytes::new()
        };

        if path == "/console/api/autopilot" || path.starts_with("/console/api/autopilot/") {
            return self
                .handle_autopilot(method, &path, body_bytes, &session.principal)
                .await;
        }

        let admin_ctx = AdminRouteCtx {
            method,
            path: &path,
            query: query.as_deref().unwrap_or(""),
            body_bytes: &body_bytes,
            principal: &session.principal,
        };

        let val = if path == "/console/api/admin/branches"
            || path.starts_with("/console/api/admin/branches/")
        {
            self.handle_admin_branches(
                is_get,
                is_post,
                &path,
                query.as_deref().unwrap_or(""),
                &body_bytes,
                &session.principal,
            )
            .await?
        } else if path == "/console/api/admin/projections"
            || path.starts_with("/console/api/admin/projections/")
        {
            self.handle_admin_projections(
                is_get,
                is_post,
                &path,
                query.as_deref().unwrap_or(""),
                &body_bytes,
                &session.principal,
            )
            .await?
        } else if path == "/console/api/admin/autorag"
            || path.starts_with("/console/api/admin/autorag/")
        {
            self.handle_admin_autorag(
                is_get,
                is_post,
                &path,
                query.as_deref().unwrap_or(""),
                &body_bytes,
                &session.principal,
            )
            .await?
        } else if path.starts_with("/console/api/admin/auth/") {
            self.handle_admin_auth(admin_ctx).await?
        } else if path.starts_with("/console/api/admin/shield/") {
            self.handle_admin_shield(admin_ctx).await?
        } else if path.starts_with("/console/api/events/")
            || path == "/console/api/hooks"
            || path.starts_with("/console/api/hooks/")
        {
            self.handle_events_and_hooks(
                is_get,
                is_post,
                &path,
                query.as_deref().unwrap_or(""),
                &body_bytes,
            )
            .await?
        } else if path.starts_with("/console/api/ops/") {
            self.handle_ops(admin_ctx).await?
        } else if is_post && path.starts_with("/console/api/tables/") {
            self.handle_table_search(&path, &body_bytes).await?
        } else {
            return Err(Error::NotFound);
        };

        json_response(&val)
    }

    async fn proxy_to_authority(&self, req: Request<Incoming>) -> Response<BoxBody> {
        ProxyTransport::forward_incoming(self.authority_addr, req).await
    }
}

fn is_wave2_route(path: &str) -> bool {
    path == "/console/api/autopilot"
        || path.starts_with("/console/api/autopilot/")
        || path == "/console/api/admin/branches"
        || path.starts_with("/console/api/admin/branches/")
        || path == "/console/api/admin/projections"
        || path.starts_with("/console/api/admin/projections/")
        || path == "/console/api/admin/autorag"
        || path.starts_with("/console/api/admin/autorag/")
        || path.starts_with("/console/api/admin/auth/")
        || path.starts_with("/console/api/admin/shield/")
        || path == "/console/api/events/stream"
        || path == "/console/api/events/outbox"
        || path == "/console/api/hooks"
        || path.starts_with("/console/api/hooks/")
        || path.starts_with("/console/api/ops/")
        || path.starts_with("/console/api/tables/")
}
