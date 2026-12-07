//! HTTP routing, SigV4/IAM authorization, and blocking task dispatch for `gamja-gw-table`.

use super::validate::{
    RestVectorKind, RouteKind, collect_limited_body, extract_amz_target, parse_route,
};
use crate::{
    admission::TableAdmissionController,
    auth_sigv4::{SigV4Request, SigV4Verifier, TableAuthContext},
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    error::{DYNAMO_JSON_CONTENT_TYPE, DynamoError, DynamoErrorMapper},
    mapper::{TableControlPlane, TargetOp, dispatch_target, inspect_target_auth},
    vector::{
        VectorGatewayBackend, handle_rest_hybrid_search, handle_rest_multivec_search,
        handle_rest_vector_query,
    },
};
use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use serde_json::Value;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};

struct VectorPostRequest<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a str,
    headers: &'a http::HeaderMap,
    body_bytes: &'a Bytes,
    kind: RestVectorKind,
    source_ip: Option<std::net::IpAddr>,
    req_id: &'a str,
}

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
        let coordinator = Arc::new(TransactCoordinator::new(Arc::clone(&executor)));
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

        let body_bytes = match collect_limited_body(body, self.max_body_bytes).await {
            Ok(bytes) => bytes,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, &req_id),
        };

        let _credit = match self.admission.acquire_request_credit(body_bytes.len()) {
            Ok(c) => c,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, &req_id),
        };

        let path = parts.uri.path();
        let query = parts.uri.query().unwrap_or("");
        let method = parts.method.as_str();
        let source_ip = parts
            .extensions
            .get::<std::net::SocketAddr>()
            .map(|addr| addr.ip());

        let route = match parse_route(&parts.method, path) {
            Ok(r) => r,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, &req_id),
        };

        match route {
            RouteKind::DynamoPost => {
                let request = SigV4Request {
                    method,
                    path,
                    query,
                    headers: &parts.headers,
                    body: &body_bytes,
                };
                self.handle_dynamo_post(request, source_ip, &req_id).await
            }
            RouteKind::VectorPost(kind) => {
                self.handle_vector_post(VectorPostRequest {
                    method,
                    path,
                    query,
                    headers: &parts.headers,
                    body_bytes: &body_bytes,
                    kind,
                    source_ip,
                    req_id: &req_id,
                })
                .await
            }
        }
    }

    async fn handle_dynamo_post(
        self: &Arc<Self>,
        request: SigV4Request<'_>,
        source_ip: Option<std::net::IpAddr>,
        req_id: &str,
    ) -> Response<Full<Bytes>> {
        let target = match extract_amz_target(request.headers) {
            Ok(t) => t,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
        };
        let json_body: Value = match transport::parse_json_body(request.body) {
            Ok(v) => v,
            Err(err) => {
                return DynamoErrorMapper::to_http_response(
                    &DynamoErrorMapper::from_model_error(err),
                    req_id,
                );
            }
        };
        let auth_meta = match inspect_target_auth(&target, &json_body) {
            Ok(m) => m,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
        };
        let auth_ctx = TableAuthContext {
            op: Some(auth_meta.op),
            body: Some(&json_body),
            executor: Some(&self.executor),
            source_ip,
            secure_transport: Some(false),
        };
        if let Err(err) = self
            .authorize_tables(
                request,
                auth_meta.iam_action,
                &auth_meta.table_names,
                auth_meta.table_scoped,
                auth_meta.access_mode.is_write(),
                &auth_ctx,
            )
            .await
        {
            return DynamoErrorMapper::to_http_response(&err, req_id);
        }

        let is_write = auth_meta.access_mode.is_write();
        let app = Arc::clone(self);
        run_blocking_request(
            self.request_timeout,
            is_write,
            DYNAMO_JSON_CONTENT_TYPE,
            req_id,
            move || {
                dispatch_target(
                    &target,
                    &json_body,
                    app.control.as_ref(),
                    app.executor.as_ref(),
                    app.vector_backend.as_ref(),
                    app.coordinator.as_ref(),
                    app.admission.as_ref(),
                )
            },
        )
        .await
    }

    async fn handle_vector_post(
        self: &Arc<Self>,
        req: VectorPostRequest<'_>,
    ) -> Response<Full<Bytes>> {
        let VectorPostRequest {
            method,
            path,
            query,
            headers,
            body_bytes,
            kind,
            source_ip,
            req_id,
        } = req;
        let json_body: Value = match transport::parse_json_body(body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return DynamoErrorMapper::to_http_response(
                    &DynamoErrorMapper::from_model_error(err),
                    req_id,
                );
            }
        };
        let spec = kind.target_spec();
        let tables: Vec<&str> = match kind.path_table_name() {
            Some(t) => {
                if t.trim().is_empty() {
                    return DynamoErrorMapper::to_http_response(
                        &DynamoError::validation("request requires TableName"),
                        req_id,
                    );
                }
                vec![t]
            }
            None => match spec.tables(&json_body) {
                Ok(t) => t,
                Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
            },
        };
        let request = SigV4Request {
            method,
            path,
            query,
            headers,
            body: body_bytes,
        };
        let auth_ctx = TableAuthContext {
            op: Some(spec.op),
            body: Some(&json_body),
            executor: Some(&self.executor),
            source_ip,
            secure_transport: Some(false),
        };
        if let Err(err) = self
            .authorize_tables(
                request,
                spec.iam_action,
                &tables,
                spec.is_table_scoped(),
                spec.is_write(),
                &auth_ctx,
            )
            .await
        {
            return DynamoErrorMapper::to_http_response(&err, req_id);
        }

        let is_write = spec.is_write();
        let app = Arc::clone(self);
        run_blocking_request(
            self.request_timeout,
            is_write,
            "application/json",
            req_id,
            move || match kind {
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
            },
        )
        .await
    }

    async fn authorize_tables(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        tables: &[&str],
        table_scoped: bool,
        is_write: bool,
        auth_ctx: &TableAuthContext<'_>,
    ) -> std::result::Result<(), DynamoError> {
        let _ = <TargetOp>::PutItem;
        if tables.is_empty() {
            if table_scoped {
                return Err(DynamoError::validation(
                    "table-scoped request requires at least one TableName",
                ));
            }
            let _ = self
                .verifier
                .verify_and_authorize_ctx(request, action, None, is_write, auth_ctx)
                .await?;
            return Ok(());
        }
        for &table in tables {
            let _ = self
                .verifier
                .verify_and_authorize_ctx(request, action, Some(table), is_write, auth_ctx)
                .await?;
            if contracts::table::is_platform_table_name(table) {
                return Err(DynamoError::access_denied(format!(
                    "access to platform-managed table '{table}' is forbidden"
                )));
            }
        }
        Ok(())
    }
}

async fn run_blocking_request<F>(
    timeout: Duration,
    is_write: bool,
    content_type: &'static str,
    req_id: &str,
    op: F,
) -> Response<Full<Bytes>>
where
    F: FnOnce() -> std::result::Result<Value, DynamoError> + Send + 'static,
{
    let fut = async move {
        if is_write {
            gateway_kit::runtime::spawn_blocking_mutation(
                "write worker failed after dispatch; outcome unknown",
                move || Ok(op()),
            )
            .await
        } else {
            gateway_kit::runtime::spawn_blocking_read("gateway worker failed", move || Ok(op()))
                .await
        }
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(Ok(val))) => json_ok_response(&val, content_type, req_id),
        Ok(Ok(Err(err))) => DynamoErrorMapper::to_http_response(&err, req_id),
        Ok(Err(err)) => {
            DynamoErrorMapper::to_http_response(&DynamoErrorMapper::from_model_error(err), req_id)
        }
        Err(_) => {
            let err = if is_write {
                DynamoErrorMapper::from_model_error(Error::outcome_unknown(
                    "write request timed out after dispatch; outcome unknown",
                ))
            } else {
                DynamoError::throughput_exceeded("request timed out")
            };
            DynamoErrorMapper::to_http_response(&err, req_id)
        }
    }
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

const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Serve HTTP/1.1 connections until `stopping` fires, draining active connections cleanly.
pub async fn serve_http(
    listener: TcpListener,
    app: Arc<GatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_http_with_drain_timeout(
        listener,
        app,
        max_connections,
        header_timeout,
        DEFAULT_DRAIN_TIMEOUT,
        stopping,
    )
    .await
}

/// Serve HTTP/1.1 connections until `stopping` fires, bounding shutdown drain by `drain_timeout`.
pub async fn serve_http_with_drain_timeout(
    listener: TcpListener,
    app: Arc<GatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    mut stopping: watch::Receiver<bool>,
) -> Result<()> {
    if *stopping.borrow() {
        return Ok(());
    }
    let max_conns = max_connections.max(1);
    let conn_limit = Arc::new(Semaphore::new(max_conns));
    let mut conns = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            biased;
            res = stopping.changed() => {
                if res.is_err() || *stopping.borrow() {
                    break;
                }
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            (stream, _) = streaming::net::accept_resilient(&listener), if conns.len() < max_conns => {
                if *stopping.borrow() {
                    drop(stream);
                    break;
                }
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let app_clone = Arc::clone(&app);
                let mut conn_stop = stopping.clone();
                let peer_addr = stream.peer_addr().ok();
                conns.spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let mut builder = transport::hardened_http1_builder();
                    builder
                        .keep_alive(true)
                        .header_read_timeout(header_timeout);
                    let svc = service_fn(move |mut req: Request<Incoming>| {
                        if let Some(addr) = peer_addr {
                            req.extensions_mut().insert(addr);
                        }
                        let app = Arc::clone(&app_clone);
                        async move { Ok::<_, std::convert::Infallible>(app.handle_http(req).await) }
                    });
                    let conn = builder.serve_connection(io, svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(drain_timeout, conn.as_mut()).await;
                        }
                    }
                });
            }
        }
        while conns.try_join_next().is_some() {}
    }

    let _ = tokio::time::timeout(drain_timeout, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    conns.abort_all();
    while conns.join_next().await.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        admission::TableAdmissionController,
        test_support::{MapCluster, StubPort, make_verifier},
    };
    use std::time::Instant;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    #[tokio::test]
    async fn serve_http_shutdown_bounds_stalled_keepalive_client() {
        let backend = MapCluster::<StubPort>::empty();
        let adm = Arc::new(TableAdmissionController::new(16, 4 * 1024 * 1024, 0, 0, 5).unwrap());
        let app = GatewayApp::new(
            backend.clone(),
            backend.clone(),
            backend,
            adm,
            make_verifier(false, None),
            4096,
            Duration::from_secs(30),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let drain_timeout = Duration::from_millis(150);
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve_http_with_drain_timeout(
            listener,
            app,
            4,
            Duration::from_secs(30),
            drain_timeout,
            stop_rx,
        ));

        let mut stalled = TcpStream::connect(addr).await.unwrap();
        stalled
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let mut resp_buf = [0u8; 512];
        assert!(stalled.read(&mut resp_buf).await.unwrap() > 0);
        stalled.write_all(b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1024\r\nConnection: keep-alive\r\n\r\n").await.unwrap();

        let started = Instant::now();
        let _ = stop_tx.send(true);
        let res = tokio::time::timeout(drain_timeout + Duration::from_secs(2), server)
            .await
            .expect("server shutdown hung on stalled keep-alive client")
            .unwrap();
        assert!(res.is_ok(), "serve_http_with_drain_timeout failed: {res:?}");
        assert!(started.elapsed() < drain_timeout + Duration::from_secs(2));
        drop(stalled);
    }

    #[tokio::test]
    async fn serve_http_rejects_oversized_headers_with_431() {
        let backend = MapCluster::<StubPort>::empty();
        let adm = Arc::new(TableAdmissionController::new(16, 4 * 1024 * 1024, 0, 0, 5).unwrap());
        let app = GatewayApp::new(
            backend.clone(),
            backend.clone(),
            backend,
            adm,
            make_verifier(false, None),
            4096,
            Duration::from_secs(30),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve_http_with_drain_timeout(
            listener,
            app,
            4,
            Duration::from_secs(5),
            Duration::from_millis(200),
            stop_rx,
        ));

        let mut client = TcpStream::connect(addr).await.unwrap();
        let oversized = "x".repeat(transport::DEFAULT_HTTP1_MAX_BUF_SIZE + 4096);
        let raw = format!("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Huge: {oversized}\r\n\r\n");
        let _ = client.write_all(raw.as_bytes()).await;
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp)).await;
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 431"),
            "expected 431 for oversized headers, got: {text}"
        );

        let _ = stop_tx.send(true);
        let res = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server did not shut down cleanly")
            .unwrap();
        assert!(res.is_ok());
    }
}
