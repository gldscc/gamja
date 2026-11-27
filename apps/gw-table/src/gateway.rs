//! Live stateless `gamja-gw-table` runtime: `:8000` DynamoDB JSON 1.0 + Vector HTTP + `:9090` probes.

#[path = "gateway_backend.rs"]
pub(crate) mod gateway_backend;

pub use gateway_backend::LiveTableBackend;

use crate::{
    admission::TableAdmissionController,
    auth_sigv4::SigV4Verifier,
    config::TableGatewayConfig,
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    error::{DYNAMO_JSON_CONTENT_TYPE, DynamoError, DynamoErrorMapper},
    mapper::{TableControlPlane, dispatch_target, inspect_target_auth},
    vector_http::{
        VectorGatewayBackend, extract_table_name_field, handle_rest_hybrid_search,
        handle_rest_multivec_search, handle_rest_vector_query,
    },
};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use model::{Error, Result};
use serde_json::Value;
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, oneshot, watch},
    task::JoinHandle,
};
use transport::{
    BootstrapHandle, MetricsServerHandle, bootstrap_gateway_async, capture_error, remaining_drain,
    shutdown_bootstrap_and_metrics_async, start_gateway_metrics,
};

/// Shared gateway request context used by the HTTP/1.1 listener and tests.
pub struct GatewayApp {
    control: Arc<dyn TableControlPlane>,
    executor: Arc<dyn PartitionExecutor>,
    vector_backend: Arc<dyn VectorGatewayBackend>,
    coordinator: Arc<TransactCoordinator>,
    admission: Arc<TableAdmissionController>,
    verifier: Arc<SigV4Verifier>,
    max_body_bytes: usize,
    request_timeout: Duration,
    req_seq: AtomicU64,
}

impl GatewayApp {
    pub fn new(
        control: Arc<dyn TableControlPlane>,
        executor: Arc<dyn PartitionExecutor>,
        vector_backend: Arc<dyn VectorGatewayBackend>,
        admission: Arc<TableAdmissionController>,
        verifier: Arc<SigV4Verifier>,
        max_body_bytes: usize,
        request_timeout: Duration,
    ) -> Arc<Self> {
        let coordinator = Arc::new(TransactCoordinator::new(executor.clone()));
        Arc::new(Self {
            control,
            executor,
            vector_backend,
            coordinator,
            admission,
            verifier,
            max_body_bytes,
            request_timeout,
            req_seq: AtomicU64::new(1),
        })
    }

    pub async fn handle_http(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let req_id = format!("gjtbl-{}", self.req_seq.fetch_add(1, Ordering::Relaxed));
        let (parts, body) = req.into_parts();

        let limited = Limited::new(body, self.max_body_bytes);
        let body_bytes = match limited.collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(_) => {
                return DynamoErrorMapper::to_http_response(
                    &DynamoError::validation(
                        "request body exceeds max_body_bytes or stream failed",
                    ),
                    &req_id,
                );
            }
        };

        let _credit = match self.admission.acquire_request_credit(body_bytes.len()) {
            Ok(c) => c,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, &req_id),
        };

        let path = parts.uri.path();
        let query = parts.uri.query().unwrap_or("");
        let method = parts.method.as_str();

        if parts.method != Method::POST {
            return DynamoErrorMapper::to_http_response(
                &DynamoError::validation("only HTTP POST is supported"),
                &req_id,
            );
        }

        if path == "/" {
            return self
                .handle_dynamo_post(method, path, query, &parts.headers, &body_bytes, &req_id)
                .await;
        }

        if let Some(kind) = parse_rest_vector_route(path) {
            return self
                .handle_vector_post(
                    method,
                    path,
                    query,
                    &parts.headers,
                    &body_bytes,
                    kind,
                    &req_id,
                )
                .await;
        }

        DynamoErrorMapper::to_http_response(
            &DynamoError::not_found(format!("unknown endpoint path '{path}'")),
            &req_id,
        )
    }

    async fn handle_dynamo_post(
        self: &Arc<Self>,
        method: &str,
        path: &str,
        query: &str,
        headers: &http::HeaderMap,
        body_bytes: &[u8],
        req_id: &str,
    ) -> Response<Full<Bytes>> {
        let Some(target) = headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        else {
            return DynamoErrorMapper::to_http_response(
                &DynamoError::validation("missing X-Amz-Target header"),
                req_id,
            );
        };
        let json_body: Value = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(_) => {
                return DynamoErrorMapper::to_http_response(
                    &DynamoError::validation("invalid JSON request body"),
                    req_id,
                );
            }
        };
        let auth_meta = match inspect_target_auth(&target, &json_body) {
            Ok(m) => m,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
        };
        if let Err(err) = self
            .authorize_tables(
                method,
                path,
                query,
                headers,
                body_bytes,
                &auth_meta.iam_action,
                &auth_meta.table_names,
                auth_meta.is_write,
            )
            .await
        {
            return DynamoErrorMapper::to_http_response(&err, req_id);
        }

        let app = self.clone();
        let result = tokio::time::timeout(
            self.request_timeout,
            tokio::task::spawn_blocking(move || {
                dispatch_target(
                    &target,
                    &json_body,
                    app.control.as_ref(),
                    app.executor.as_ref(),
                    app.vector_backend.as_ref(),
                    app.coordinator.as_ref(),
                    app.admission.as_ref(),
                )
            }),
        )
        .await;

        map_blocking_result(result, DYNAMO_JSON_CONTENT_TYPE, req_id)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_vector_post(
        self: &Arc<Self>,
        method: &str,
        path: &str,
        query: &str,
        headers: &http::HeaderMap,
        body_bytes: &[u8],
        kind: RestVectorKind,
        req_id: &str,
    ) -> Response<Full<Bytes>> {
        let json_body: Value = match serde_json::from_slice(body_bytes) {
            Ok(v) => v,
            Err(_) => {
                return DynamoErrorMapper::to_http_response(
                    &DynamoError::validation("invalid JSON request body"),
                    req_id,
                );
            }
        };
        let iam_action = match &kind {
            RestVectorKind::DenseQuery(_) => "gamjavector:QueryVectors",
            RestVectorKind::Hybrid(_) => "gamjavector:HybridSearch",
            RestVectorKind::MultiVec(_) => "gamjavector:MultiVectorSearch",
        };
        let table_name = match &kind {
            RestVectorKind::DenseQuery(t) => t.clone(),
            RestVectorKind::Hybrid(Some(t)) | RestVectorKind::MultiVec(Some(t)) => t.clone(),
            RestVectorKind::Hybrid(None) | RestVectorKind::MultiVec(None) => {
                match extract_table_name_field(&json_body) {
                    Ok(t) => t.to_owned(),
                    Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
                }
            }
        };
        if let Err(err) = self
            .verifier
            .verify_and_authorize(
                method,
                path,
                query,
                headers,
                body_bytes,
                iam_action,
                Some(&table_name),
                false,
            )
            .await
        {
            return DynamoErrorMapper::to_http_response(&err, req_id);
        }

        let app = self.clone();
        let result = tokio::time::timeout(
            self.request_timeout,
            tokio::task::spawn_blocking(move || match kind {
                RestVectorKind::DenseQuery(tbl) => handle_rest_vector_query(
                    &tbl,
                    &json_body,
                    app.executor.as_ref(),
                    app.vector_backend.as_ref(),
                    app.admission.as_ref(),
                ),
                RestVectorKind::Hybrid(opt_tbl) => handle_rest_hybrid_search(
                    opt_tbl.as_deref(),
                    &json_body,
                    app.executor.as_ref(),
                    app.vector_backend.as_ref(),
                    app.admission.as_ref(),
                ),
                RestVectorKind::MultiVec(opt_tbl) => handle_rest_multivec_search(
                    opt_tbl.as_deref(),
                    &json_body,
                    app.executor.as_ref(),
                    app.vector_backend.as_ref(),
                    app.admission.as_ref(),
                ),
            }),
        )
        .await;

        map_blocking_result(result, "application/json", req_id)
    }

    #[allow(clippy::too_many_arguments)]
    async fn authorize_tables(
        &self,
        method: &str,
        path: &str,
        query: &str,
        headers: &http::HeaderMap,
        body: &[u8],
        action: &str,
        tables: &[String],
        is_write: bool,
    ) -> std::result::Result<(), DynamoError> {
        if tables.is_empty() {
            let _ = self
                .verifier
                .verify_and_authorize(method, path, query, headers, body, action, None, is_write)
                .await?;
            return Ok(());
        }
        for table in tables {
            let _ = self
                .verifier
                .verify_and_authorize(
                    method,
                    path,
                    query,
                    headers,
                    body,
                    action,
                    Some(table.as_str()),
                    is_write,
                )
                .await?;
        }
        Ok(())
    }
}

fn map_blocking_result(
    result: std::result::Result<
        std::result::Result<std::result::Result<Value, DynamoError>, tokio::task::JoinError>,
        tokio::time::error::Elapsed,
    >,
    content_type: &'static str,
    req_id: &str,
) -> Response<Full<Bytes>> {
    match result {
        Ok(Ok(Ok(val))) => json_ok_response(&val, content_type, req_id),
        Ok(Ok(Err(err))) => DynamoErrorMapper::to_http_response(&err, req_id),
        Ok(Err(_)) => DynamoErrorMapper::to_http_response(
            &DynamoErrorMapper::from_model_error(Error::ResourceExhausted(
                "gateway worker failed".into(),
            )),
            req_id,
        ),
        Err(_) => DynamoErrorMapper::to_http_response(
            &DynamoError::throughput_exceeded("request timed out"),
            req_id,
        ),
    }
}

enum RestVectorKind {
    DenseQuery(String),
    Hybrid(Option<String>),
    MultiVec(Option<String>),
}

fn parse_rest_vector_route(path: &str) -> Option<RestVectorKind> {
    if path == "/v1/vector/hybrid" {
        return Some(RestVectorKind::Hybrid(None));
    }
    if path == "/v1/vector/multivec" {
        return Some(RestVectorKind::MultiVec(None));
    }
    let rest = path.strip_prefix("/v1/tables/")?;
    if let Some(table) = rest.strip_suffix("/vectors/query")
        && !table.is_empty()
        && !table.contains('/')
    {
        return Some(RestVectorKind::DenseQuery(table.to_owned()));
    }
    if let Some(table) = rest.strip_suffix("/vectors/hybrid")
        && !table.is_empty()
        && !table.contains('/')
    {
        return Some(RestVectorKind::Hybrid(Some(table.to_owned())));
    }
    if let Some(table) = rest.strip_suffix("/vectors/multivec")
        && !table.is_empty()
        && !table.contains('/')
    {
        return Some(RestVectorKind::MultiVec(Some(table.to_owned())));
    }
    None
}

fn json_ok_response(
    val: &Value,
    content_type: &'static str,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let payload = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Full::new(Bytes::from(payload)));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    if let Ok(v) = header::HeaderValue::from_str(req_id) {
        resp.headers_mut().insert("x-amzn-requestid", v);
    }
    resp
}

/// Running stateless `gamja-gw-table` server handle.
pub struct TableGatewayNode {
    http_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl TableGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent` and start `:8000` + `:9090`.
    pub async fn start(config: TableGatewayConfig) -> Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(&config.work_directory)?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let bootstrap_handle = bootstrap_gateway_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let controller = bootstrap_handle.controller().cloned();

        let authority = if config.use_identity_authority && config.static_credentials.is_empty() {
            let identity_state = Arc::new(pool.pooled_state("identity")?);
            let auth_cfg = config.auth.build()?;
            Some(auth::Authority::new(identity_state, auth_cfg).await?)
        } else {
            None
        };

        let backend = Arc::new(LiveTableBackend::with_cache_capacity(
            pool.clone(),
            controller,
            config.directory_cache_capacity,
        ));
        let admission = Arc::new(TableAdmissionController::new(
            config.max_active_requests,
            config
                .max_body_bytes
                .saturating_mul(config.max_active_requests),
            config.default_rcu,
            config.default_wcu,
            config.burst_seconds,
        )?);
        let verifier = Arc::new(SigV4Verifier::new(
            config.region.clone(),
            config.require_sigv4,
            config.max_clock_skew_seconds,
            &config.static_credentials,
            &config.iam_policies,
            authority.clone(),
        )?);

        let app = GatewayApp::new(
            backend.clone(),
            backend.clone(),
            backend,
            admission,
            verifier,
            config.max_body_bytes,
            Duration::from_secs(config.request_timeout_seconds),
        );

        let listener = TcpListener::bind(config.bind).await?;
        let http_addr = listener.local_addr()?;

        let (stop, stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let max_conns = config.max_connections;
        let req_timeout = Duration::from_secs(config.request_timeout_seconds);
        let task = tokio::spawn(async move {
            let res = serve_http(listener, app, max_conns, req_timeout, stopping).await;
            let _ = exited_tx.send(());
            res
        });

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.metrics_bind, ready.clone(), pool)?;

        Ok(Self {
            http_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.drain_timeout_seconds),
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            authority,
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        let rx = self.exited.take();
        Box::pin(async move {
            match rx {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => std::future::pending::<()>().await,
            }
            Err(Error::ResourceExhausted(
                "Table HTTP listener stopped unexpectedly".into(),
            ))
        })
    }

    pub async fn wait_exit(&mut self) -> Result<()> {
        self.exit_future().await
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce Authority, stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let deadline = Instant::now() + self.drain_timeout;
        let mut failure = None;

        self.ready.store(false, Ordering::Release);
        if let Some(metrics) = &self.metrics {
            metrics.set_ready(false);
        }
        let _ = self.stop.send(true);

        if let Some(mut task) = self.task.take() {
            match tokio::time::timeout(remaining_drain(deadline), &mut task).await {
                Ok(Ok(res)) => capture_error(&mut failure, res),
                Ok(Err(_)) => capture_error(
                    &mut failure,
                    Err(Error::ResourceExhausted(
                        "Table HTTP listener task panicked".into(),
                    )),
                ),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    capture_error(
                        &mut failure,
                        Err(Error::ResourceExhausted(
                            "Table HTTP listener exceeded drain deadline".into(),
                        )),
                    );
                }
            }
        }
        if let Some(auth) = self.authority.take() {
            capture_error(&mut failure, auth.quiesce(remaining_drain(deadline)).await);
            drop(auth);
        }
        shutdown_bootstrap_and_metrics_async(
            self.bootstrap.take(),
            self.metrics.take(),
            &mut failure,
        )
        .await;
        failure.map_or(Ok(()), Err)
    }
}

pub async fn serve_http(
    listener: TcpListener,
    app: Arc<GatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    mut stopping: watch::Receiver<bool>,
) -> Result<()> {
    let conn_limit = Arc::new(Semaphore::new(max_connections.max(1)));
    let mut conns = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            _ = stopping.changed(), if !*stopping.borrow() => break,
            accept_res = listener.accept() => {
                let (socket, _) = match accept_res {
                    Ok(s) => s,
                    Err(err) => {
                        if *stopping.borrow() {
                            break;
                        }
                        return Err(Error::Io(err));
                    }
                };
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    drop(socket);
                    continue;
                };
                let app_clone = app.clone();
                let mut conn_stop = stopping.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(socket);
                    let mut builder = http1::Builder::new();
                    builder
                        .keep_alive(true)
                        .timer(TokioTimer::new())
                        .header_read_timeout(header_timeout);
                    let svc = service_fn(move |req| {
                        let app = app_clone.clone();
                        async move { Ok::<_, std::convert::Infallible>(app.handle_http(req).await) }
                    });
                    let conn = builder.serve_connection(io, svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = conn_stop.changed(), if !*conn_stop.borrow() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
            }
        }
        while conns.try_join_next().is_some() {}
    }

    while conns.join_next().await.is_some() {}
    Ok(())
}
