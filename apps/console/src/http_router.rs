#![forbid(unsafe_code)]
//! Bounded HTTP/1.1 front-end router for `gamja-console` (`:8080`).
//!
//! Serves `/console/api/autopilot/*`, `/console/api/events/*`, `/console/api/hooks*`,
//! and `/console/api/ops/*` with identical transport, Origin, admin session, and CSRF checks
//! as `auth::Authority`, while forwarding all other routes cleanly to the internal `Authority`
//! loopback listener.

use crate::{
    admin::authorize_admin_http,
    autopilot_service::{AskRequest, AutopilotService, RejectRequest, TicketIngestPayload},
    config::ConsoleConfig,
    ops_proxy::{HookTestRequest, OpsProxyService},
    table_view::{
        ConsoleHybridSearchRequest, ConsoleMultiVecSearchRequest, execute_hybrid_search,
        execute_multivec_search,
    },
};
use auth::Authority;
use bytes::Bytes;
use contracts::{
    events::HookUpsertRequest,
    ops::{IlmPolicy, RollupWindow, SnapshotSchedule, TenantQuota},
};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::{Frame, Incoming},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use ipnet::IpNet;
use model::{Error, Result};
use serde::Serialize;
use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinHandle,
};
use url::Url;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

const MAX_JSON_BODY: usize = 64 * 1024;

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

pub async fn start_router(
    bind: SocketAddr,
    authority_addr: SocketAddr,
    authority: Arc<Authority>,
    autopilot: Arc<AutopilotService>,
    ops: Arc<OpsProxyService>,
    cfg: RouterConfig,
    drain_timeout: Duration,
) -> Result<ConsoleHttpServer> {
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
        autopilot,
        ops,
        cfg,
    });

    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stopping.changed() => break,
                accepted = listener.accept(), if tasks.len() < 64 => {
                    let (stream, peer) = accepted.map_err(|e| Error::Backend(Box::new(e)))?;
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                    let ctx = ctx.clone();
                    let mut conn_stop = stopping.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let service = service_fn(move |req| {
                            let ctx = ctx.clone();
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

struct RouterState {
    authority_addr: SocketAddr,
    authority: Arc<Authority>,
    autopilot: Arc<AutopilotService>,
    ops: Arc<OpsProxyService>,
    cfg: RouterConfig,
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
        let path = req.uri().path().to_owned();
        if is_wave2_route(&path) {
            match self.handle_wave2(req, &path).await {
                Ok(resp) => resp,
                Err(err) => map_error_response(&err),
            }
        } else {
            self.proxy_to_authority(req).await
        }
    }

    async fn handle_wave2(&self, req: Request<Incoming>, path: &str) -> Result<Response<BoxBody>> {
        let method = req.method().clone();
        let query = req.uri().query().unwrap_or("").to_owned();
        let headers = req.headers().clone();
        let session =
            authorize_admin_http(&self.authority, &method, &headers, &self.cfg.public_origin)
                .await?;

        if method == Method::GET && path == "/console/api/events/stream" {
            return self.handle_sse(&query).await;
        }

        let body_bytes = if method == Method::POST {
            read_json_body(req).await?
        } else {
            Bytes::new()
        };

        let val: serde_json::Value = match (method.as_str(), path) {
            ("POST", "/console/api/autopilot/tickets") => {
                let payload: TicketIngestPayload = parse_json(&body_bytes)?;
                self.autopilot.ingest_ticket(payload).await?
            }
            ("POST", "/console/api/autopilot/ask") => {
                let ask: AskRequest = parse_json(&body_bytes)?;
                self.autopilot.ask(ask).await?
            }
            ("GET", "/console/api/autopilot/status") => {
                let st = self.autopilot.status().await?;
                to_val(st)?
            }
            ("POST", p) if p.starts_with("/console/api/autopilot/approvals/") => {
                if let Some(id) = p
                    .strip_prefix("/console/api/autopilot/approvals/")
                    .and_then(|s| s.strip_suffix("/approve"))
                {
                    validate_segment_id(id)?;
                    self.autopilot.approve_card(id, &session.principal).await?
                } else if let Some(id) = p
                    .strip_prefix("/console/api/autopilot/approvals/")
                    .and_then(|s| s.strip_suffix("/reject"))
                {
                    validate_segment_id(id)?;
                    let rej: RejectRequest = if body_bytes.is_empty() {
                        RejectRequest::default()
                    } else {
                        parse_json(&body_bytes)?
                    };
                    let reason = rej
                        .reason
                        .as_deref()
                        .unwrap_or("rejected by console operator");
                    self.autopilot
                        .reject_card(id, &session.principal, reason)
                        .await?
                } else {
                    return Err(Error::NotFound);
                }
            }
            ("GET", "/console/api/events/outbox") => {
                let params = parse_query(&query);
                let since_seq = params
                    .get("since_seq")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let limit = params
                    .get("limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(50);
                let ops = self.ops.clone();
                let list = run_blocking(move || ops.list_outbox(since_seq, limit)).await?;
                serde_json::json!({ "events": list })
            }
            ("GET", "/console/api/hooks") => {
                let ops = self.ops.clone();
                let list = run_blocking(move || ops.list_hooks()).await?;
                serde_json::json!({ "hooks": list })
            }
            ("POST", "/console/api/hooks") => {
                let req: HookUpsertRequest = parse_json(&body_bytes)?;
                let ops = self.ops.clone();
                to_val(run_blocking(move || ops.upsert_hook(req)).await?)?
            }
            ("POST", "/console/api/hooks/test") => {
                let req: HookTestRequest = parse_json(&body_bytes)?;
                self.ops.test_hook(req).await?
            }
            ("POST", p) if p.starts_with("/console/api/hooks/") && p.ends_with("/delete") => {
                let id = p
                    .strip_prefix("/console/api/hooks/")
                    .and_then(|s| s.strip_suffix("/delete"))
                    .unwrap_or("");
                validate_segment_id(id)?;
                let id = id.to_owned();
                let ops = self.ops.clone();
                run_blocking(move || ops.delete_hook(&id)).await?
            }
            ("GET", "/console/api/hooks/dlq") => {
                let ops = self.ops.clone();
                let list = run_blocking(move || ops.list_hook_dlq()).await?;
                serde_json::json!({ "entries": list })
            }
            ("POST", p) if p.starts_with("/console/api/hooks/dlq/") && p.ends_with("/replay") => {
                let id = p
                    .strip_prefix("/console/api/hooks/dlq/")
                    .and_then(|s| s.strip_suffix("/replay"))
                    .unwrap_or("");
                validate_segment_id(id)?;
                to_val(self.ops.replay_hook_dlq(id).await?)?
            }
            ("GET", "/console/api/ops/telemetry") => {
                let params = parse_query(&query);
                let window = match params.get("window").map(String::as_str) {
                    Some("5m") => RollupWindow::FiveMin,
                    Some("1h") => RollupWindow::OneHour,
                    _ => RollupWindow::OneMin,
                };
                let ops = self.ops.clone();
                to_val(run_blocking(move || ops.telemetry(window)).await?)?
            }
            ("GET", "/console/api/ops/doctor") => {
                let ops = self.ops.clone();
                to_val(run_blocking(move || ops.doctor()).await?)?
            }
            ("GET", "/console/api/ops/preflight") => {
                let ops = self.ops.clone();
                to_val(run_blocking(move || ops.preflight()).await?)?
            }
            ("GET", "/console/api/ops/quotas") => {
                let ops = self.ops.clone();
                serde_json::json!({ "quotas": run_blocking(move || ops.list_quotas()).await? })
            }
            ("POST", "/console/api/ops/quotas") => {
                let q: TenantQuota = parse_json(&body_bytes)?;
                let ops = self.ops.clone();
                to_val(run_blocking(move || ops.upsert_quota(q)).await?)?
            }
            ("GET", "/console/api/ops/ilm") => {
                let ops = self.ops.clone();
                serde_json::json!({ "policies": run_blocking(move || ops.list_ilm()).await? })
            }
            ("POST", "/console/api/ops/ilm") => {
                let p: IlmPolicy = parse_json(&body_bytes)?;
                let ops = self.ops.clone();
                to_val(run_blocking(move || ops.upsert_ilm(p)).await?)?
            }
            ("GET", "/console/api/ops/backups/schedules") => {
                let ops = self.ops.clone();
                serde_json::json!({
                    "schedules": run_blocking(move || ops.list_backup_schedules()).await?
                })
            }
            ("POST", "/console/api/ops/backups/schedules") => {
                let s: SnapshotSchedule = parse_json(&body_bytes)?;
                let ops = self.ops.clone();
                to_val(run_blocking(move || ops.upsert_backup_schedule(s)).await?)?
            }
            ("GET", "/console/api/ops/erasure") => {
                let ops = self.ops.clone();
                to_val(run_blocking(move || ops.erasure_summary()).await?)?
            }
            ("POST", p) if p.starts_with("/console/api/tables/") => {
                self.handle_table_search(p, &body_bytes).await?
            }
            _ => return Err(Error::NotFound),
        };

        json_response(&val)
    }

    async fn handle_table_search(
        &self,
        path: &str,
        body_bytes: &[u8],
    ) -> Result<serde_json::Value> {
        let rest = path
            .strip_prefix("/console/api/tables/")
            .ok_or(Error::NotFound)?;
        let provider = self.ops.provider().clone();
        if let Some(table_name) = rest.strip_suffix("/hybrid-search") {
            validate_segment_id(table_name)?;
            let table = table_name.to_owned();
            let req: ConsoleHybridSearchRequest = parse_json(body_bytes)?;
            let resp = run_blocking(move || {
                execute_hybrid_search(
                    provider.agent_pool(),
                    provider.controller_client(),
                    &table,
                    req,
                )
            })
            .await?;
            return to_val(resp);
        }
        if let Some(table_name) = rest.strip_suffix("/multivec-search") {
            validate_segment_id(table_name)?;
            let table = table_name.to_owned();
            let req: ConsoleMultiVecSearchRequest = parse_json(body_bytes)?;
            let resp = run_blocking(move || {
                execute_multivec_search(
                    provider.agent_pool(),
                    provider.controller_client(),
                    &table,
                    req,
                )
            })
            .await?;
            return to_val(resp);
        }
        Err(Error::NotFound)
    }

    async fn handle_sse(&self, query: &str) -> Result<Response<BoxBody>> {
        let params = parse_query(query);
        let initial_seq = params
            .get("since_seq")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let once = params.get("once").is_some_and(|v| v == "1" || v == "true");
        let ops = self.ops.clone();

        let (tx, rx) =
            tokio::sync::mpsc::channel::<std::result::Result<Frame<Bytes>, Infallible>>(16);
        tokio::spawn(async move {
            let mut cursor = initial_seq;
            let ticks = if once { 1 } else { 12 };
            for i in 0..ticks {
                let ops_ref = ops.clone();
                let list = tokio::task::spawn_blocking(move || ops_ref.list_outbox(cursor, 32))
                    .await
                    .ok()
                    .and_then(std::result::Result::ok)
                    .unwrap_or_default();
                if list.is_empty() && i == 0 {
                    let ping = ": connected\n\n";
                    if tx.send(Ok(Frame::data(Bytes::from(ping)))).await.is_err() {
                        break;
                    }
                } else {
                    for rec in list {
                        cursor = cursor.max(rec.seq);
                        if let Ok(json_line) = serde_json::to_string(&rec) {
                            let frame = format!(
                                "id: {}\nevent: cloudevent\ndata: {}\n\n",
                                rec.seq, json_line
                            );
                            if tx.send(Ok(Frame::data(Bytes::from(frame)))).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                if once {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });

        let stream = ReceiverFrameStream { rx };
        let mut resp = Response::new(BoxBody::new(stream));
        resp.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        resp.headers_mut().insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        apply_security_headers(&mut resp);
        Ok(resp)
    }

    async fn proxy_to_authority(&self, req: Request<Incoming>) -> Response<BoxBody> {
        let stream = match TcpStream::connect(self.authority_addr).await {
            Ok(s) => s,
            Err(_) => return boxed_text(503, "authority unavailable"),
        };
        let (mut sender, conn) =
            match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await {
                Ok(pair) => pair,
                Err(_) => return boxed_text(503, "authority handshake failed"),
            };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        match sender.send_request(req).await {
            Ok(resp) => resp.map(|b| {
                BoxBody::new(
                    b.map_err(|_| unreachable_infallible())
                        .map_err(|e: Infallible| e),
                )
            }),
            Err(_) => boxed_text(503, "authority proxy error"),
        }
    }
}

fn unreachable_infallible() -> Infallible {
    unreachable!()
}

struct ReceiverFrameStream {
    rx: tokio::sync::mpsc::Receiver<std::result::Result<Frame<Bytes>, Infallible>>,
}

impl hyper::body::Body for ReceiverFrameStream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

fn is_wave2_route(path: &str) -> bool {
    path.starts_with("/console/api/autopilot/")
        || path == "/console/api/events/stream"
        || path == "/console/api/events/outbox"
        || path == "/console/api/hooks"
        || path.starts_with("/console/api/hooks/")
        || path.starts_with("/console/api/ops/")
        || path.starts_with("/console/api/tables/")
}

async fn run_blocking<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| Error::ResourceExhausted("console worker failed".into()))?
}

async fn read_json_body(req: Request<Incoming>) -> Result<Bytes> {
    Limited::new(req.into_body(), MAX_JSON_BODY)
        .collect()
        .await
        .map(|b| b.to_bytes())
        .map_err(|_| Error::InvalidArgument("body exceeds 64 KiB or incomplete"))
}

fn parse_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| Error::InvalidArgument("invalid JSON request body"))
}

fn to_val<T: Serialize>(v: T) -> Result<serde_json::Value> {
    serde_json::to_value(v).map_err(|e| Error::Backend(Box::new(e)))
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

fn parse_query(query: &str) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        if map.len() >= 16 {
            break;
        }
        map.insert(k.into_owned(), v.into_owned());
    }
    map
}

fn json_response(val: &serde_json::Value) -> Result<Response<BoxBody>> {
    let encoded = serde_json::to_vec(val).map_err(|e| Error::Backend(Box::new(e)))?;
    let mut resp = Response::new(BoxBody::new(Full::new(Bytes::from(encoded))));
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    apply_security_headers(&mut resp);
    Ok(resp)
}

fn boxed_text(status: u16, msg: &str) -> Response<BoxBody> {
    let mut resp = Response::new(BoxBody::new(Full::new(Bytes::copy_from_slice(
        msg.as_bytes(),
    ))));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    apply_security_headers(&mut resp);
    resp
}

fn map_error_response(err: &Error) -> Response<BoxBody> {
    let status = match err {
        Error::Unauthorized => 401,
        Error::NotFound => 404,
        Error::InvalidArgument(_) => 400,
        Error::Conflict(_) => 409,
        Error::ResourceExhausted(_) => 429,
        _ => 503,
    };
    let msg = if status == 503 {
        "service unavailable"
    } else {
        "request denied"
    };
    boxed_text(status, msg)
}

fn apply_security_headers<B>(response: &mut Response<B>) {
    for (name, value) in [
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
    ] {
        response.headers_mut().insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
}

pub(crate) fn _validate_origin_url(origin: &str) -> bool {
    Url::parse(origin).is_ok()
}
