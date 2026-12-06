//! HTTP/1.1 listener accept loop, per-connection lifecycle, request admission, and middleware wiring.

use std::{future::Future, net::IpAddr, sync::Arc, time::Duration};

use model::{
    Error, Result,
    io::{
        Class,
        trace::{Operation, Stage, Trace},
    },
};
use s3s::{
    Body, S3Result,
    service::{S3Service, S3ServiceBuilder},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::{JoinHandle, JoinSet},
};

use super::{
    Gateway, State, deadline,
    middleware::{self, HttpMiddleware, MiddlewareDecision, RequestMeta},
    request,
};

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ClientTransportMeta {
    pub(crate) source_ip: Option<IpAddr>,
    pub(crate) secure_transport: Option<bool>,
}

struct HttpRuntime {
    service: S3Service,
    requests: Arc<Semaphore>,
    reusable: Arc<Semaphore>,
    ingress: Option<Arc<Semaphore>>,
    credits: Option<Arc<contracts::admission::Credits>>,
    middleware: Option<Arc<dyn HttpMiddleware>>,
    trusted_proxy_ips: Vec<IpAddr>,
    trusted_proxy_cidrs: Vec<contracts::authz::CidrBlock>,
    timeout: Duration,
    window: usize,
}

impl Gateway {
    pub async fn serve(
        &self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()> {
        self.serve_with_middleware(listener, shutdown, None).await
    }

    pub async fn serve_with_middleware(
        &self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send,
        middleware: Option<Arc<dyn HttpMiddleware>>,
    ) -> Result<()> {
        if self.state.internal {
            return Err(Error::InvalidArgument(
                "internal upload engine has no HTTP listener".into(),
            ));
        }
        if self.state.is_closing() {
            return Err(Error::Conflict("S3 gateway is quiescing".into()));
        }
        let connections = Arc::new(Semaphore::new(self.state.config.limits.max_connections));
        let runtime = Arc::new(build_http_runtime(self, middleware));
        let mut tasks = JoinSet::new();
        let (stopping, _) = watch::channel(false);
        tokio::pin!(shutdown);
        let mut cleanup = tokio::time::interval(Duration::from_secs(60));
        let mut maintenance: Option<JoinHandle<S3Result<usize>>> = None;
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = cleanup.tick() => {
                    tick_cleanup(&self.state, &mut maintenance).await;
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {},
                (socket, _) = streaming::net::accept_resilient(&listener),
                    if tasks.len() < self.state.config.limits.max_connections =>
                {
                    let Ok(connection) = connections.clone().try_acquire_owned() else {
                        drop(socket);
                        continue;
                    };
                    spawn_connection(
                        &mut tasks,
                        socket,
                        connection,
                        runtime.clone(),
                        stopping.subscribe(),
                    );
                }
            }
        }
        drop(listener);
        drain_shutdown(
            self.state.config.limits.request_timeout,
            stopping,
            &mut tasks,
            maintenance,
        )
        .await;
        Ok(())
    }
}

fn build_s3_service(gateway: &Gateway) -> S3Service {
    let mut builder = S3ServiceBuilder::new(gateway.clone());
    if let Some(provider) = &gateway.state.config.security.credential_provider {
        builder.set_auth(crate::authentication::provider::Signer(provider.clone()));
    } else {
        let mut auth = s3s::auth::SimpleAuth::new();
        for grant in &gateway.state.config.security.credentials {
            auth.register(
                grant.access_key.clone(),
                grant.secret_key.expose_secret().to_owned().into(),
            );
        }
        builder.set_auth(auth);
    }
    builder.set_access(crate::authentication::Access(gateway.state.clone()));
    let mut config = s3s::config::S3Config::default();
    config.xml_max_body_size = 2 * 1024 * 1024;
    config.put_object_max_size = Some(gateway.state.config.limits.max_object_bytes);
    config.aws_chunked_stream_max_chunk_size = 1024 * 1024;
    config.enable_sig_v2 = false;
    config.sig_v4_allowed_services = vec!["s3".to_owned()];
    config.allow_post_signature = false;
    builder.set_config(Arc::new(s3s::config::StaticConfigProvider::new(Arc::new(
        config,
    ))));
    builder.build()
}

fn build_http_runtime(
    gateway: &Gateway,
    middleware: Option<Arc<dyn HttpMiddleware>>,
) -> HttpRuntime {
    let cfg = &gateway.state.config;
    let service = build_s3_service(gateway);
    let requests = Arc::new(Semaphore::new(cfg.limits.max_active_requests));
    let ingress = cfg
        .admission
        .node_credits
        .as_ref()
        .filter(|_| cfg.admission.staged_credits)
        .map(|credits| {
            Arc::new(Semaphore::new(
                credits
                    .class_launch_capacity(Class::S3)
                    .min(cfg.limits.max_active_requests),
            ))
        });
    // Idle peers may reuse this many sockets; the existing active-request capacity remains
    // available for fresh clients. Never evict an idle socket after its response was sent.
    let reusable = Arc::new(Semaphore::new(
        cfg.limits.max_connections.saturating_sub(
            cfg.limits
                .max_active_requests
                .min(cfg.limits.max_connections),
        ),
    ));
    let trusted_proxy_cidrs = cfg
        .security
        .trusted_proxy_cidrs
        .iter()
        .filter_map(|cidr| contracts::authz::CidrBlock::parse(cidr).ok())
        .collect();
    HttpRuntime {
        service,
        requests,
        reusable,
        ingress,
        credits: cfg.admission.node_credits.clone(),
        middleware,
        trusted_proxy_ips: cfg.security.trusted_proxy_ips.clone(),
        trusted_proxy_cidrs,
        timeout: cfg.limits.request_timeout,
        window: cfg.limits.stream_buffer_bytes * cfg.limits.stream_buffer_count,
    }
}

fn spawn_connection(
    tasks: &mut JoinSet<()>,
    socket: TcpStream,
    connection: OwnedSemaphorePermit,
    runtime: Arc<HttpRuntime>,
    mut stopping: watch::Receiver<bool>,
) {
    let reuse = runtime.reusable.clone().try_acquire_owned().ok();
    let peer_ip = socket.peer_addr().ok().map(|addr| addr.ip());
    tasks.spawn(async move {
        let _connection = connection;
        let rotating = reuse.is_none();
        let _reuse = reuse;
        let deadlines = deadline::Deadlines::new(runtime.timeout);
        if rotating {
            deadlines.retire();
        }
        let _lifetime = deadlines.connection_guard();
        let request_deadlines = deadlines.clone();
        let request_runtime = runtime.clone();
        let handler =
            hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
                handle_http_request(
                    request,
                    peer_ip,
                    request_runtime.clone(),
                    request_deadlines.clone(),
                )
            });
        let io = hyper_util::rt::TokioIo::new(deadline::Io::new(socket, deadlines.clone()));
        let mut http = hyper::server::conn::http1::Builder::new();
        http.max_buf_size(64 * 1024)
            .max_headers(64)
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(runtime.timeout);
        let connection = http.serve_connection(io, handler);
        tokio::pin!(connection);
        tokio::select! {
            result = &mut connection => { let _ = result; },
            _ = deadlines.expired() => {},
            _ = deadlines.retired() => {
                connection.as_mut().graceful_shutdown();
                tokio::select! {
                    result = &mut connection => { let _ = result; },
                    _ = deadlines.expired() => {},
                }
            },
            _ = stopping.changed() => {
                connection.as_mut().graceful_shutdown();
                tokio::select! {
                    result = &mut connection => { let _ = result; },
                    _ = deadlines.expired() => {},
                }
            },
        }
    });
}

async fn handle_http_request(
    mut request: http::Request<hyper::body::Incoming>,
    peer_ip: Option<IpAddr>,
    runtime: Arc<HttpRuntime>,
    request_deadlines: deadline::Deadlines,
) -> std::result::Result<http::Response<deadline::ResponseBody>, s3s::HttpError> {
    let operation = match *request.method() {
        http::Method::PUT => Operation::Put,
        http::Method::GET | http::Method::HEAD => Operation::Get,
        _ => Operation::Other,
    };
    let trace = Trace::begin(Class::S3, operation);
    let token = request_deadlines.begin(trace.clone());
    let decision = if let Some(mw) = &runtime.middleware {
        match mw.on_request(&RequestMeta::new(&request)) {
            Ok(decision) => decision,
            Err(err) => {
                return Ok(deadline::ResponseBody::wrap(
                    err.into_http_response(),
                    token,
                    None,
                    None,
                ));
            }
        }
    } else {
        MiddlewareDecision::passthrough()
    };
    let single_put = request.method() == http::Method::PUT && request.uri().query().is_none();
    let queued = (single_put && crate::object::put_trace()).then(tokio::time::Instant::now);
    let permit =
        match tokio::time::timeout_at(token.at, runtime.requests.clone().acquire_owned()).await {
            Ok(Ok(permit)) if tokio::time::Instant::now() < token.at => permit,
            Ok(Err(_)) => return Ok(deadline::ResponseBody::wrap(overload(), token, None, None)),
            _ => {
                return Ok(deadline::ResponseBody::wrap(
                    timeout_response(),
                    token,
                    None,
                    None,
                ));
            }
        };
    if let Some(trace) = &trace {
        trace.mark(Stage::HttpAdmitted);
    }
    let body = runtime
        .credits
        .as_ref()
        .filter(|_| single_put)
        .and_then(|_| request.headers().get(http::header::CONTENT_LENGTH))
        .and_then(|value| value.to_str().ok())
        .and_then(|size| size.parse::<usize>().ok())
        .filter(|&size| size <= contracts::MAX_BUFFERED_PUT_BYTES);
    let request_io = match request::admit(
        runtime.credits.clone(),
        runtime.ingress.clone(),
        body,
        runtime.window,
        token.at,
        trace,
    )
    .await
    {
        Ok(io) => io,
        Err(_) => return Ok(deadline::ResponseBody::wrap(overload(), token, None, None)),
    };
    if let Some(io) = &request_io {
        token.hold_io(io.clone());
    }
    let timing = queued.map(|queued| {
        let admitted = tokio::time::Instant::now();
        (admitted, admitted - queued)
    });
    let transport_meta = resolve_transport_meta(
        peer_ip,
        request.headers(),
        &runtime.trusted_proxy_ips,
        &runtime.trusted_proxy_cidrs,
    );
    request.extensions_mut().insert(transport_meta);
    let call = runtime.service.call(request.map(Body::from));
    let scope = decision.scope;
    let response_headers = decision.response_headers;
    let work = middleware::with_request_scope_async(scope, async {
        if single_put {
            crate::authentication::provider::PUT_SIGNING
                .scope(std::cell::RefCell::new(None), call)
                .await
        } else {
            call.await
        }
    });
    let response = match Box::pin(tokio::time::timeout_at(token.at, async {
        if let Some(io) = request_io {
            request::IO.scope(io, work).await
        } else {
            work.await
        }
    }))
    .await
    {
        Ok(response) => response,
        Err(_) => Ok(timeout_response()),
    };
    response.map(|mut response| {
        let timing = timing.map(|(admitted, queued)| deadline::SlotTiming {
            admitted,
            queued,
            handler: admitted.elapsed(),
            status: response.status().as_u16(),
        });
        apply_response_headers(
            &mut response,
            response_headers,
            request_deadlines.is_retiring(),
        );
        deadline::ResponseBody::wrap(response, token, Some(permit), timing)
    })
}

fn apply_response_headers(
    response: &mut http::Response<Body>,
    response_headers: Vec<(&'static str, String)>,
    retiring: bool,
) {
    if !response_headers.is_empty()
        && (response.status().is_success() || response.status().is_redirection())
    {
        for (name, value) in response_headers {
            if let (Ok(hn), Ok(hv)) = (
                http::header::HeaderName::from_bytes(name.as_bytes()),
                http::HeaderValue::from_str(&value),
            ) {
                response.headers_mut().insert(hn, hv);
            }
        }
    }
    if retiring {
        response.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
    }
}

async fn tick_cleanup(state: &Arc<State>, maintenance: &mut Option<JoinHandle<S3Result<usize>>>) {
    if maintenance.as_ref().is_some_and(|task| task.is_finished())
        && let Some(task) = maintenance.take()
    {
        report_cleanup(task.await);
    }
    // Background expiry must not stall accept or queue ahead of foreground work.
    if maintenance.is_none()
        && !state.is_closing()
        && state.workers.available_permits() == state.config.limits.storage_workers
        && let Ok(permit) = state.workers.clone().try_acquire_owned()
    {
        let state = state.clone();
        *maintenance = Some(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            model::io::with_class(Class::Background, || {
                crate::multipart::cleanup_state(&state)
            })
        }));
    }
}

async fn drain_shutdown(
    timeout: Duration,
    stopping: watch::Sender<bool>,
    tasks: &mut JoinSet<()>,
    maintenance: Option<JoinHandle<S3Result<usize>>>,
) {
    // Idle keep-alive connections close immediately; accepted requests finish their responses.
    let _ = stopping.send(true);
    if tokio::time::timeout(timeout, async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    if let Some(mut task) = maintenance {
        match tokio::time::timeout(timeout, &mut task).await {
            Ok(result) => report_cleanup(result),
            Err(_) => {
                // A started scan keeps its permit; quiesce waits for actual completion.
                task.abort();
                model::log::warn(
                    "s3",
                    "multipart cleanup exceeded shutdown wait; awaiting worker quiescence",
                    &[],
                );
            }
        }
    }
}

fn report_cleanup(result: std::result::Result<S3Result<usize>, tokio::task::JoinError>) {
    match result {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => model::log::warn(
            "s3",
            "multipart cleanup failed",
            &[model::log::Field::display("error", &error)],
        ),
        Err(_) => model::log::warn("s3", "multipart cleanup worker failed", &[]),
    }
}

fn static_xml_error(status: http::StatusCode, body: &'static str) -> http::Response<Body> {
    let mut response = http::Response::new(Body::from(bytes::Bytes::from_static(body.as_bytes())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/xml"),
    );
    response.headers_mut().insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("close"),
    );
    response
}

fn overload() -> http::Response<Body> {
    static_xml_error(
        http::StatusCode::SERVICE_UNAVAILABLE,
        "<Error><Code>SlowDown</Code><Message>Request capacity exceeded</Message></Error>",
    )
}

fn timeout_response() -> http::Response<Body> {
    static_xml_error(
        http::StatusCode::REQUEST_TIMEOUT,
        "<Error><Code>RequestTimeout</Code></Error>",
    )
}

fn resolve_transport_meta(
    peer_ip: Option<IpAddr>,
    headers: &http::HeaderMap,
    trusted_ips: &[IpAddr],
    trusted_cidrs: &[contracts::authz::CidrBlock],
) -> ClientTransportMeta {
    let trusted = peer_ip.is_some_and(|ip| {
        trusted_ips.contains(&ip) || trusted_cidrs.iter().any(|cidr| cidr.contains(ip))
    });
    let mut source_ip = peer_ip;
    let mut secure_transport = Some(false);
    if trusted {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
            && let Some(first) = xff.split(',').next()
            && let Ok(parsed) = first.trim().parse::<IpAddr>()
        {
            source_ip = Some(parsed);
        }
        if let Some(proto) = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
        {
            let first = proto.split(',').next().unwrap_or("").trim();
            if first.eq_ignore_ascii_case("https") {
                secure_transport = Some(true);
            } else if first.eq_ignore_ascii_case("http") {
                secure_transport = Some(false);
            }
        }
    }
    ClientTransportMeta {
        source_ip,
        secure_transport,
    }
}
