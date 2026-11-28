//! Hyper HTTP/1.1 API (`:8082`) and OpenMetrics/probes (`:9090`) servers.

use crate::service::{
    ApproveRequest, AskRequest, AutopilotMetrics, AutopilotService, DecideRequest, RejectRequest,
    SetModeRequest, TicketIngestPayload,
};
use autopilot::SecretString;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use model::{Error, Result};
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

const MAX_JSON_BODY: usize = 64 * 1024;
const MAX_CONNS: usize = 64;
const MAX_OPS_CONNS: usize = 16;

/// Running HTTP/1.1 server handle for either `:8082` API or `:9090` probes/metrics.
pub struct AutopilotHttpServer {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl AutopilotHttpServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub async fn shutdown(self) -> Result<()> {
        let _ = self.stop.send(true);
        self.task
            .await
            .map_err(|_| Error::ResourceExhausted("autopilot http server failed".into()))?
    }
}

/// Start the `:8082` Autopilot HTTP/1.1 JSON API server.
pub async fn start_api_server(
    bind: SocketAddr,
    service: Arc<AutopilotService>,
    api_token: Option<SecretString>,
    drain_timeout: Duration,
) -> Result<AutopilotHttpServer> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let address = listener
        .local_addr()
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let (stop, mut stopping) = watch::channel(false);
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    let state = Arc::new(ApiState { service, api_token });

    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stopping.changed() => break,
                accepted = listener.accept(), if tasks.len() < MAX_CONNS => {
                    let (stream, _) = accepted.map_err(|e| Error::Backend(Box::new(e)))?;
                    let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else { continue };
                    let state = Arc::clone(&state);
                    let mut conn_stop = stopping.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let svc = service_fn(move |req| {
                            let state = Arc::clone(&state);
                            async move { Ok::<_, Infallible>(state.handle(req).await) }
                        });
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder
                            .keep_alive(false)
                            .max_buf_size(16 * 1024)
                            .max_headers(32)
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(10));
                        let conn = builder.serve_connection(TokioIo::new(stream), svc);
                        tokio::pin!(conn);
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(120)) => {}
                            _ = conn.as_mut() => {}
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

    Ok(AutopilotHttpServer {
        address,
        stop,
        task,
    })
}

/// Start the `:9090` probes (`/livez`, `/readyz`) and OpenMetrics (`/metrics`) server.
pub async fn start_ops_server(
    bind: SocketAddr,
    metrics: Arc<AutopilotMetrics>,
    drain_timeout: Duration,
) -> Result<AutopilotHttpServer> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let address = listener
        .local_addr()
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let (stop, mut stopping) = watch::channel(false);
    let slots = Arc::new(Semaphore::new(MAX_OPS_CONNS));

    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stopping.changed() => break,
                accepted = listener.accept(), if tasks.len() < MAX_OPS_CONNS => {
                    let (stream, _) = accepted.map_err(|e| Error::Backend(Box::new(e)))?;
                    let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else { continue };
                    let metrics = Arc::clone(&metrics);
                    let mut conn_stop = stopping.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let svc = service_fn(move |req| {
                            let metrics = Arc::clone(&metrics);
                            async move { Ok::<_, Infallible>(handle_ops(req, &metrics)) }
                        });
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder
                            .keep_alive(false)
                            .max_buf_size(8 * 1024)
                            .max_headers(32)
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(5));
                        let conn = builder.serve_connection(TokioIo::new(stream), svc);
                        tokio::pin!(conn);
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                            _ = conn.as_mut() => {}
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

    Ok(AutopilotHttpServer {
        address,
        stop,
        task,
    })
}

struct ApiState {
    service: Arc<AutopilotService>,
    api_token: Option<SecretString>,
}

impl ApiState {
    async fn handle(&self, req: Request<Incoming>) -> Response<BoxBody> {
        if let Some(expected) = &self.api_token
            && !authorize_bearer(&req, expected.expose_secret())
        {
            return boxed_text(401, "unauthorized");
        }
        match self.dispatch(req).await {
            Ok(val) => match json_response(&val) {
                Ok(resp) => resp,
                Err(err) => map_error_response(&err),
            },
            Err(err) => map_error_response(&err),
        }
    }

    async fn dispatch(&self, req: Request<Incoming>) -> Result<serde_json::Value> {
        let is_get = *req.method() == Method::GET;
        let is_post = *req.method() == Method::POST;
        let path = req.uri().path().to_owned();
        let actor_hdr = req
            .headers()
            .get("x-gamja-actor")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .map(str::to_owned);

        let body_bytes = if is_post {
            read_json_body(req).await?
        } else {
            Bytes::new()
        };

        match (is_get, is_post, path.as_str()) {
            (false, true, "/v1/autopilot/tickets") => {
                let payload: TicketIngestPayload = parse_json(&body_bytes)?;
                self.service.ingest_ticket(payload).await
            }
            (false, true, "/v1/autopilot/decide") => {
                let req: DecideRequest = parse_optional_json(&body_bytes)?;
                self.service.decide(req).await
            }
            (false, true, "/v1/autopilot/mode") => {
                let req: SetModeRequest = parse_json(&body_bytes)?;
                let reply = self.service.set_mode(req).await?;
                serde_json::to_value(reply).map_err(|e| Error::Backend(Box::new(e)))
            }
            (false, true, "/v1/autopilot/ask") => {
                let ask: AskRequest = parse_json(&body_bytes)?;
                self.service.ask_with_actor(ask, actor_hdr.as_deref()).await
            }
            (true, false, "/v1/autopilot/prescriptions") => {
                let reply = self.service.prescriptions().await?;
                serde_json::to_value(reply).map_err(|e| Error::Backend(Box::new(e)))
            }
            (true, false, "/v1/autopilot/status") => {
                let st = self.service.status().await?;
                serde_json::to_value(st).map_err(|e| Error::Backend(Box::new(e)))
            }
            (false, true, p) if p.starts_with("/v1/autopilot/approvals/") => {
                let rest = p.strip_prefix("/v1/autopilot/approvals/").unwrap_or("");
                if let Some(id) = rest.strip_suffix("/approve") {
                    validate_segment_id(id)?;
                    let req: ApproveRequest = parse_optional_json(&body_bytes)?;
                    let actor = resolve_actor(req.actor, actor_hdr);
                    self.service.approve_card(id, &actor).await
                } else if let Some(id) = rest.strip_suffix("/reject") {
                    validate_segment_id(id)?;
                    let req: RejectRequest = parse_optional_json(&body_bytes)?;
                    let actor = resolve_actor(req.actor, actor_hdr);
                    let reason = req
                        .reason
                        .as_deref()
                        .unwrap_or("rejected by autopilot operator");
                    self.service.reject_card(id, &actor, reason).await
                } else {
                    Err(Error::NotFound)
                }
            }
            _ => Err(Error::NotFound),
        }
    }
}

fn handle_ops(req: Request<Incoming>, metrics: &AutopilotMetrics) -> Response<BoxBody> {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return boxed_plain(
            405,
            "text/plain; charset=utf-8",
            "method not allowed\n",
            false,
        );
    }
    let is_head = *req.method() == Method::HEAD;
    match req.uri().path() {
        "/livez" => boxed_plain(200, "text/plain; charset=utf-8", "alive\n", is_head),
        "/readyz" => {
            if metrics.is_ready() {
                boxed_plain(200, "text/plain; charset=utf-8", "ready\n", is_head)
            } else {
                boxed_plain(503, "text/plain; charset=utf-8", "not ready\n", is_head)
            }
        }
        "/metrics" => {
            let rendered = metrics.render_openmetrics();
            boxed_plain(
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                &rendered,
                is_head,
            )
        }
        _ => boxed_plain(404, "text/plain; charset=utf-8", "not found\n", is_head),
    }
}

fn authorize_bearer(req: &Request<Incoming>, expected: &str) -> bool {
    let Some(raw) = req
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(token) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_str_eq(token.trim(), expected)
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut diff = ab.len() ^ bb.len();
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

fn resolve_actor(body_actor: Option<String>, header_actor: Option<String>) -> String {
    body_actor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .map(str::to_owned)
        .or(header_actor)
        .unwrap_or_else(|| "autopilot-operator".to_owned())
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

fn parse_optional_json<T: Default + serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.is_empty() {
        Ok(T::default())
    } else {
        parse_json(bytes)
    }
}

fn validate_segment_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument("invalid approval card identifier"));
    }
    Ok(())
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
    boxed_plain(status, "text/plain; charset=utf-8", msg, false)
}

fn boxed_plain(
    status: u16,
    content_type: &'static str,
    body: &str,
    head_only: bool,
) -> Response<BoxBody> {
    let bytes = if head_only {
        Bytes::new()
    } else {
        Bytes::copy_from_slice(body.as_bytes())
    };
    let mut resp = Response::new(BoxBody::new(Full::new(bytes)));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    if let Ok(len_val) = HeaderValue::from_str(&body.len().to_string()) {
        resp.headers_mut()
            .insert(http::header::CONTENT_LENGTH, len_val);
    }
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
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
