#![forbid(unsafe_code)]
//! Bounded HTTP/1.1 front-end router for `gamja-console` (`:8080`).
//!
//! Serves `/console/api/autopilot/*`, `/console/api/events/*`, `/console/api/hooks*`,
//! `/console/api/ops/*`, and `/console/api/tables/*` with identical transport, Origin,
//! admin session, and CSRF checks as `auth::Authority`, while delegating all other routes
//! directly in-process to [`auth::Authority::handle_http_request`] without a loopback TCP hop.

mod autorag;
mod branch;
mod codec;
mod console_ui;
mod events_hooks;
mod ops;
mod projection;
mod requirements;
mod requirements_routes;
mod shield;
mod sse_hub;
pub mod user;

use crate::{
    admin::shield::ConsoleShieldService,
    auth_ops::ConsoleAuthService,
    autopilot_proxy::AutopilotProxy,
    config::ConsoleConfig,
    console_http::{ConsoleHttpHandler, ConsoleUi},
    ops_proxy::{OpsProxyService, ports::OpsEventsBackend},
    shared::{
        auth_gate::{ConsoleHttpAuth, authorize_http_caller, require_authorized},
        error_mapper::ApiResult,
    },
    user_ops::UserOpsService,
};
use auth::{Authority, http::HttpReply};
use bytes::Bytes;
use console_ui::is_console_ui_api_route;
use http::{Method, Request, Response};
use http_body_util::BodyExt;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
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
    RouterBoxBody as BoxBody, boxed_text, json_response, map_error_response, parse_as_of_header,
    parse_branch_header, read_json_body, reject_as_of_for_unsupported_endpoint,
};
use requirements::{ResolvedRequirement, resolve_route_requirement};

/// Maximum concurrent Console HTTP/1.1 TCP connections.
///
/// Raised from `64` to `512` so `MAX_SSE_SUBSCRIBERS = 128` (`<= 25%`) can never starve
/// normal Console REST and login traffic.
pub(super) const MAX_CONSOLE_CONNS: usize = 512;

pub struct RouterConfig {
    pub public_origin: String,
    pub trusted_proxy_ips: Vec<IpAddr>,
    pub trusted_proxy_cidrs: Vec<IpNet>,
}

impl RouterConfig {
    pub fn from_console(cfg: &ConsoleConfig) -> Result<Self> {
        let auth_cfg = cfg.build_auth_config()?;
        Ok(Self {
            public_origin: auth_cfg
                .network
                .public_origin
                .origin()
                .ascii_serialization(),
            trusted_proxy_ips: cfg.trusted_proxy_ips.clone(),
            trusted_proxy_cidrs: auth_cfg.network.trusted_proxy_cidrs,
        })
    }

    fn accepts_transport(&self, peer: IpAddr, forwarded_proto: Option<&str>) -> bool {
        auth::http::front_door::TrustedProxy::accepts_transport_for(
            &self.trusted_proxy_ips,
            &self.trusted_proxy_cidrs,
            peer,
            forwarded_proto,
        )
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
    pub authority: Arc<Authority>,
    pub auth_ops: Arc<ConsoleAuthService>,
    pub console_ui: Arc<dyn ConsoleUi>,
    pub console_http: Arc<ConsoleHttpHandler>,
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
        authority,
        auth_ops,
        console_ui,
        console_http,
        autopilot,
        ops,
        shield,
        user_ops,
        cfg,
        drain_timeout,
    } = params;
    let listener = TcpListener::bind(bind).await.map_err(Error::backend)?;
    let address = listener.local_addr().map_err(Error::backend)?;
    let (stop, mut stopping) = watch::channel(false);
    let slots = Arc::new(Semaphore::new(MAX_CONSOLE_CONNS));
    let sse_hub = Arc::new(sse_hub::OutboxSseHub::new(
        Arc::clone(&ops) as Arc<dyn OpsEventsBackend>,
        stopping.clone(),
    ));
    let ctx = Arc::new(RouterState {
        authority,
        auth_ops,
        console_ui,
        console_http,
        autopilot,
        ops,
        sse_hub,
        shield,
        user_ops,
        cfg,
    });

    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stopping.changed() => break,
                (stream, peer) = streaming::net::accept_resilient(&listener), if tasks.len() < MAX_CONSOLE_CONNS => {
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
                        let builder = transport::hardened_http1_api_builder();
                        let conn = builder.serve_connection(TokioIo::new(stream), service);
                        tokio::pin!(conn);
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(600)) => {},
                            _ = conn.as_mut() => {},
                            _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {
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
    pub(super) authority: Arc<Authority>,
    pub(super) auth_ops: Arc<ConsoleAuthService>,
    console_ui: Arc<dyn ConsoleUi>,
    console_http: Arc<ConsoleHttpHandler>,
    pub(super) autopilot: Arc<AutopilotProxy>,
    pub(super) ops: Arc<OpsProxyService>,
    sse_hub: Arc<sse_hub::OutboxSseHub>,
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

fn into_http_reply(resp: Response<BoxBody>) -> HttpReply {
    resp.map(|b| b.map_err(|never| match never {}).boxed_unsync())
}

impl RouterState {
    async fn handle(&self, req: Request<Incoming>, peer: IpAddr) -> HttpReply {
        let forwarded_proto =
            auth::http::front_door::single_header(req.headers(), "x-forwarded-proto");
        if !self.cfg.accepts_transport(peer, forwarded_proto) {
            return into_http_reply(boxed_text(403, "untrusted transport"));
        }
        let path = req.uri().path();
        if is_console_ui_api_route(path) {
            into_http_reply(match self.handle_console_ui_api(req).await {
                Ok(resp) => resp,
                Err(err) => user::map_user_error_response(&err),
            })
        } else if is_admin_console_route(path) {
            into_http_reply(match self.handle_admin_console_route(req).await {
                Ok(resp) => resp,
                Err(err) => user::map_user_error_response(&err),
            })
        } else if user::is_user_space_route(path) {
            into_http_reply(match self.handle_user_space_route(req).await {
                Ok(resp) => resp,
                Err(err) => user::map_user_error_response(&err),
            })
        } else if ConsoleHttpHandler::handles_path(path) {
            self.dispatch_with_gate(req, peer, true).await
        } else {
            self.dispatch_with_gate(req, peer, false).await
        }
    }

    pub(super) async fn enforce_route_requirement(
        &self,
        auth: &ConsoleHttpAuth,
        method: &Method,
        path: &str,
        query: &str,
    ) -> ApiResult<()> {
        let Some(req) = resolve_route_requirement(method, path, query) else {
            if path.starts_with("/console/api/") || path.starts_with("/auth/v1/authz/") {
                return Err(Error::NotFound.into());
            }
            return Ok(());
        };
        if let ResolvedRequirement::Authorize { action, resource } = req {
            require_authorized(
                &self.authority,
                auth,
                action,
                &resource,
                "operation denied by IAM policy",
            )
            .await?;
        }
        Ok(())
    }

    async fn dispatch_with_gate(
        &self,
        req: Request<Incoming>,
        peer: IpAddr,
        to_console_http: bool,
    ) -> HttpReply {
        let branch_hdr = match parse_branch_header(req.headers()) {
            Ok(v) => v,
            Err(err) => return into_http_reply(map_error_response(&err)),
        };
        let as_of_hdr = match parse_as_of_header(req.headers()) {
            Ok(v) => v,
            Err(err) => return into_http_reply(map_error_response(&err)),
        };
        let path = req.uri().path().to_owned();
        let query = req.uri().query().unwrap_or("").to_owned();
        if path.starts_with("/console/api/")
            && let Err(err) = reject_as_of_for_unsupported_endpoint(req.method(), as_of_hdr)
        {
            return into_http_reply(map_error_response(&err));
        }
        if let Some(requirement) = resolve_route_requirement(req.method(), &path, &query)
            && !matches!(requirement, ResolvedRequirement::Public)
        {
            let auth = match authorize_http_caller(
                &self.authority,
                req.method(),
                req.headers(),
                &self.cfg.public_origin,
            )
            .await
            {
                Ok(auth) => auth,
                Err(err) => return into_http_reply(map_error_response(&err)),
            };
            if let ResolvedRequirement::Authorize { action, resource } = requirement
                && let Err(err) = require_authorized(
                    &self.authority,
                    &auth,
                    action,
                    &resource,
                    "operation denied by IAM policy",
                )
                .await
            {
                return into_http_reply(user::map_user_error_response(&err));
            }
            if path.starts_with("/console/api/user/")
                && (branch_hdr.is_some() || as_of_hdr.is_some())
                && let Some(ref b) = branch_hdr
                && let Err(err) = self
                    .user_ops
                    .validate_user_branch_selector(&auth, Some(b))
                    .await
            {
                return into_http_reply(user::map_user_error_response(&err));
            }
        }
        if to_console_http {
            self.console_http.handle_http_request(req, peer).await
        } else {
            self.authority.handle_http_request(req, peer).await
        }
    }

    async fn handle_admin_console_route(
        &self,
        req: Request<Incoming>,
    ) -> ApiResult<Response<BoxBody>> {
        let session = authorize_http_caller(
            &self.authority,
            req.method(),
            req.headers(),
            &self.cfg.public_origin,
        )
        .await?;

        let as_of_hdr = parse_as_of_header(req.headers())?;
        reject_as_of_for_unsupported_endpoint(req.method(), as_of_hdr)?;

        let method = AdminRouteMethod::from_http(req.method());
        let is_get = method == AdminRouteMethod::Get;
        let is_post = method == AdminRouteMethod::Post;
        let is_put = method == AdminRouteMethod::Put;
        let path = req.uri().path().to_owned();
        let raw_query = req.uri().query().unwrap_or("");
        self.enforce_route_requirement(&session, req.method(), &path, raw_query)
            .await?;

        if is_get && path == "/console/api/events/stream" {
            let last_event_id = req
                .headers()
                .get("last-event-id")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok());
            return Ok(self
                .handle_sse(req.uri().query().unwrap_or(""), last_event_id)
                .await?);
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
            return Ok(self.handle_autopilot(method, &path, body_bytes).await?);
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
        } else if path == "/console/api/admin/platform-tables"
            || path.starts_with("/console/api/admin/platform-tables/")
        {
            self.handle_admin_platform_tables(is_get, &path).await?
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
            return Err(Error::NotFound.into());
        };

        Ok(json_response(&val)?)
    }
}

fn is_admin_console_route(path: &str) -> bool {
    path == "/console/api/autopilot"
        || path.starts_with("/console/api/autopilot/")
        || path == "/console/api/admin/branches"
        || path.starts_with("/console/api/admin/branches/")
        || path == "/console/api/admin/projections"
        || path.starts_with("/console/api/admin/projections/")
        || path == "/console/api/admin/autorag"
        || path.starts_with("/console/api/admin/autorag/")
        || path == "/console/api/admin/platform-tables"
        || path.starts_with("/console/api/admin/platform-tables/")
        || path.starts_with("/console/api/admin/auth/")
        || path.starts_with("/console/api/admin/shield/")
        || path == "/console/api/events/stream"
        || path == "/console/api/events/outbox"
        || path == "/console/api/hooks"
        || path.starts_with("/console/api/hooks/")
        || path.starts_with("/console/api/ops/")
        || path.starts_with("/console/api/tables/")
}

#[cfg(test)]
pub(super) mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs,
        path::{Path, PathBuf},
    };

    const CONSOLE_API_PREFIX: &str = "/console/api/";

    fn parse_openapi_paths(yaml: &str) -> Result<BTreeSet<String>, Vec<String>> {
        let mut paths = BTreeSet::new();
        let mut duplicates = Vec::new();
        let mut in_paths = false;

        for line in yaml.lines() {
            let trimmed_end = line.trim_end();
            if !in_paths {
                if trimmed_end == "paths:" {
                    in_paths = true;
                }
                continue;
            }
            if trimmed_end.is_empty() || trimmed_end.trim_start().starts_with('#') {
                continue;
            }
            if !line.starts_with(' ') {
                break;
            }
            if let Some(rest) = trimmed_end.strip_prefix("  /")
                && let Some(key) = rest.strip_suffix(':')
                && !key.is_empty()
                && !key.contains(char::is_whitespace)
            {
                let full_path = format!("/{key}");
                if !paths.insert(full_path.clone()) {
                    duplicates.push(full_path);
                }
            }
        }

        if duplicates.is_empty() {
            Ok(paths)
        } else {
            Err(duplicates)
        }
    }

    pub(super) fn extract_exact_console_api_routes(source: &str) -> BTreeSet<String> {
        let prod = source.split("#[cfg(test)]").next().unwrap_or(source);
        let bytes = prod.as_bytes();
        let mut routes = BTreeSet::new();
        let mut i = 0;

        while i < bytes.len() {
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'"' {
                i += 1;
                let start = i;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        let literal = &prod[start..i];
                        if literal.starts_with(CONSOLE_API_PREFIX) && !literal.ends_with('/') {
                            routes.insert(literal.to_owned());
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            i += 1;
        }

        routes
    }

    pub(super) fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap_or_else(|err| {
                panic!("failed to read router directory {}: {err}", dir.display())
            })
            .map(|entry| entry.expect("dir entry"))
            .collect();
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn openapi_spec_documents_every_exact_console_router_route() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let spec_path = manifest_dir.join("../../docs/openapi/gamja-console.yaml");
        let spec_yaml = model::fs::read_text(&spec_path, 4 * 1024 * 1024)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", spec_path.display()));
        let openapi_paths = parse_openapi_paths(&spec_yaml).unwrap_or_else(|dups| {
            panic!(
                "duplicate path entries in {}: {dups:?}",
                spec_path.display()
            )
        });
        assert!(
            openapi_paths.len() >= 40,
            "expected parsed OpenAPI paths from {}, got only {}",
            spec_path.display(),
            openapi_paths.len()
        );

        let router_dir = manifest_dir.join("src/router");
        let mut source_files = Vec::new();
        collect_rs_files(&router_dir, &mut source_files);
        source_files.push(manifest_dir.join("src/autopilot_proxy.rs"));
        assert!(
            !source_files.is_empty(),
            "expected router source files in {}",
            router_dir.display()
        );

        let mut registered: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for file in source_files {
            let content = model::fs::read_text(&file, 4 * 1024 * 1024)
                .unwrap_or_else(|err| panic!("failed to read {}: {err}", file.display()));
            let rel = file
                .strip_prefix(manifest_dir)
                .unwrap_or(&file)
                .display()
                .to_string();
            for route in extract_exact_console_api_routes(&content) {
                registered.entry(route).or_default().push(rel.clone());
            }
        }
        assert!(
            registered.len() >= 40,
            "expected at least 40 exact /console/api/* routes in router sources, found {}",
            registered.len()
        );

        let missing: Vec<String> = registered
            .iter()
            .filter(|(route, _)| !openapi_paths.contains(*route))
            .map(|(route, files)| format!("{route} (from {})", files.join(", ")))
            .collect();
        assert!(
            missing.is_empty(),
            "Console router exact routes missing from {}:\n  - {}",
            spec_path.display(),
            missing.join("\n  - ")
        );
    }

    #[test]
    fn openapi_parity_helpers_detect_missing_routes_and_ignore_prefixes_and_tests() {
        let sample_yaml = "\
openapi: 3.1.0
paths:
  /console/api/a:
    get:
      summary: A
  /console/api/b:
    post:
      summary: B
components:
  schemas: {}
";
        let paths = parse_openapi_paths(sample_yaml).expect("unique paths");
        assert_eq!(
            paths,
            BTreeSet::from(["/console/api/a".to_owned(), "/console/api/b".to_owned()])
        );

        let dup_yaml = "paths:\n  /console/api/a:\n  /console/api/a:\n";
        assert_eq!(
            parse_openapi_paths(dup_yaml),
            Err(vec!["/console/api/a".to_owned()])
        );

        let sample_rs = r#"
// "/console/api/commented"
fn route(p: &str) -> bool {
    p == "/console/api/a"
        || p == "/console/api/undocumented"
        || p.starts_with("/console/api/prefix/")
}
#[cfg(test)]
mod tests {
    const IGNORED: &str = "/console/api/test_only";
}
"#;
        let routes = extract_exact_console_api_routes(sample_rs);
        assert_eq!(
            routes,
            BTreeSet::from([
                "/console/api/a".to_owned(),
                "/console/api/undocumented".to_owned(),
            ])
        );
        assert!(!paths.contains("/console/api/undocumented"));
    }
}
