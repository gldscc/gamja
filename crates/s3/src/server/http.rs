//! HTTP/2 (`h2`) + HTTP/1.1 cluster mTLS listener (gateway-kit [`serve_api_http`] with the
//! bounded `Http2Tuning::streaming` preset), per-request/stream admission, and middleware wiring.

use std::{future::Future, net::IpAddr, sync::Arc, time::Duration};

use gateway_kit::http::{ClusterTlsSlot, HttpServerConfig, PeerRole, serve_api_http};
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
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};

use super::{
    Gateway, State, deadline,
    middleware::{self, HttpMiddleware, MiddlewareDecision, RequestMeta},
    request,
};

pub(crate) use auth::http::front_door::FrontDoorTransport as ClientTransportMeta;

struct HttpRuntime {
    service: S3Service,
    requests: Arc<Semaphore>,
    ingress: Option<Arc<Semaphore>>,
    credits: Option<Arc<contracts::admission::Credits>>,
    middleware: Option<Arc<dyn HttpMiddleware>>,
    trusted_proxy: auth::http::front_door::TrustedProxy,
    timeout: Duration,
    window: usize,
}

impl Gateway {
    /// Serve S3 until `shutdown` resolves; see [`Self::serve_with_middleware`].
    pub async fn serve(
        &self,
        listener: TcpListener,
        tls: Option<ClusterTlsSlot>,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()> {
        self.serve_with_middleware(listener, tls, shutdown, None)
            .await
    }

    /// Serve S3 as HTTP/2 (`h2`) + HTTP/1.1 over the hot-reloadable cluster mTLS slot
    /// (`PeerRole::{Edge, GatewayFunction}` allowlist, bounded `Http2Tuning::streaming`
    /// windows) until `shutdown` resolves. HTTP/2 `:authority` is normalized into `Host`
    /// before SigV4. Without cluster PKI (`tls = None`) only loopback binds are served.
    pub async fn serve_with_middleware(
        &self,
        listener: TcpListener,
        tls: Option<ClusterTlsSlot>,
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
        let limits = &self.state.config.limits;
        // HTTP/1.1 idle reuse keeps the active-request capacity free for fresh clients: past
        // the reserve a connection serves one request and closes, so its socket slot rotates
        // under connection pressure. HTTP/2 multiplexes on its connection instead.
        let http1_reuse_reserve = limits
            .max_connections
            .saturating_sub(limits.max_active_requests.min(limits.max_connections));
        let server_cfg = HttpServerConfig::streaming(
            limits.max_connections,
            limits.request_timeout,
            limits.request_timeout,
        )
        .with_allowed_roles([PeerRole::Edge, PeerRole::GatewayFunction])
        .with_http1_reuse_reserve(http1_reuse_reserve);
        let runtime = Arc::new(build_http_runtime(self, middleware));
        let (stop, stopping) = watch::channel(false);
        let mut server = tokio::spawn(serve_api_http(
            listener,
            tls,
            server_cfg,
            stopping,
            move |request, peer| {
                handle_http_request(request, peer.map(|p| p.ip()), Arc::clone(&runtime))
            },
        ));
        tokio::pin!(shutdown);
        let mut cleanup = tokio::time::interval(Duration::from_secs(60));
        let mut maintenance: Option<JoinHandle<S3Result<usize>>> = None;
        let served = loop {
            tokio::select! {
                _ = &mut shutdown => break None,
                res = &mut server => break Some(res),
                _ = cleanup.tick() => {
                    tick_cleanup(&self.state, &mut maintenance).await;
                }
            }
        };
        // Idle connections close immediately; accepted streams finish within the drain window.
        let _ = stop.send(true);
        let served = match served {
            Some(res) => res,
            None => server.await,
        };
        drain_maintenance(limits.request_timeout, maintenance).await;
        served.map_err(|_| Error::ResourceExhausted("S3 listener failed".into()))?
    }
}

fn build_s3_service(gateway: &Gateway) -> S3Service {
    let mut builder = S3ServiceBuilder::new(gateway.clone());
    if let Some(provider) = &gateway.state.config.security.credential_provider {
        builder.set_auth(crate::authentication::provider::Signer(provider.clone()));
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
    let trusted_proxy = auth::http::front_door::TrustedProxy::parse(
        cfg.security.trusted_proxy_ips.clone(),
        &cfg.security.trusted_proxy_cidrs,
        "invalid S3 trusted proxy CIDR",
    )
    .unwrap_or_else(|_| {
        auth::http::front_door::TrustedProxy::new(
            cfg.security.trusted_proxy_ips.clone(),
            Vec::new(),
        )
    });
    HttpRuntime {
        service,
        requests,
        ingress,
        credits: cfg.admission.node_credits.clone(),
        middleware,
        trusted_proxy,
        timeout: cfg.limits.request_timeout,
        window: cfg.limits.stream_buffer_bytes * cfg.limits.stream_buffer_count,
    }
}

async fn handle_http_request(
    mut request: http::Request<hyper::body::Incoming>,
    peer_ip: Option<IpAddr>,
    runtime: Arc<HttpRuntime>,
) -> http::Response<deadline::ResponseBody> {
    let operation = match *request.method() {
        http::Method::PUT => Operation::Put,
        http::Method::GET | http::Method::HEAD => Operation::Get,
        _ => Operation::Other,
    };
    let trace = Trace::begin(Class::S3, operation);
    let token = deadline::Token::begin(runtime.timeout, trace.clone());
    let decision = if let Some(mw) = &runtime.middleware {
        match mw.on_request(&RequestMeta::new(&request)) {
            Ok(decision) => decision,
            Err(err) => {
                return token.respond_generated(err.into_http_response());
            }
        }
    } else {
        MiddlewareDecision::passthrough()
    };
    let single_put = request.method() == http::Method::PUT && request.uri().query().is_none();
    let permit =
        match tokio::time::timeout_at(token.at, runtime.requests.clone().acquire_owned()).await {
            Ok(Ok(permit)) if tokio::time::Instant::now() < token.at => permit,
            Ok(Err(_)) => return token.respond_generated(overload()),
            _ => return token.respond_generated(timeout_response()),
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
        Err(_) => return token.respond_generated(overload()),
    };
    if let Some(io) = &request_io {
        token.hold_io(io.clone());
    }
    let transport_meta = runtime
        .trusted_proxy
        .resolve_transport(peer_ip, request.headers(), false);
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
        // The request deadline has passed: the generated timeout gets its own write budget.
        Err(_) => return token.respond_generated(timeout_response()),
    };
    // An s3s transport-level failure fails only this request/stream, never the shared
    // multiplexed connection.
    let Ok(mut response) = response else {
        return token.respond_generated(internal_error());
    };
    apply_response_headers(&mut response, response_headers);
    token.respond(response, permit)
}

fn apply_response_headers(
    response: &mut http::Response<Body>,
    response_headers: Vec<(&'static str, String)>,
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

async fn drain_maintenance(timeout: Duration, maintenance: Option<JoinHandle<S3Result<usize>>>) {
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
    response
}

fn overload() -> http::Response<Body> {
    static_xml_error(
        http::StatusCode::SERVICE_UNAVAILABLE,
        "<Error><Code>SlowDown</Code><Message>Request capacity exceeded</Message></Error>",
    )
}

fn internal_error() -> http::Response<Body> {
    static_xml_error(
        http::StatusCode::INTERNAL_SERVER_ERROR,
        "<Error><Code>InternalError</Code></Error>",
    )
}

fn timeout_response() -> http::Response<Body> {
    static_xml_error(
        http::StatusCode::REQUEST_TIMEOUT,
        "<Error><Code>RequestTimeout</Code></Error>",
    )
}
