//! HTTP routing, SigV4/IAM authorization, and blocking task dispatch for `gamja-gw-table`.

use super::validate::{
    RestVectorKind, RouteKind, collect_limited_body, extract_amz_target, parse_json_body,
    parse_route,
};
use crate::{
    admission::TableAdmissionController,
    auth_sigv4::SigV4Verifier,
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    error::{DYNAMO_JSON_CONTENT_TYPE, DynamoError, DynamoErrorMapper},
    mapper::{TableControlPlane, dispatch_target, inspect_target_auth},
    vector_http::{
        VectorGatewayBackend, extract_table_name_field, handle_rest_hybrid_search,
        handle_rest_multivec_search, handle_rest_vector_query,
    },
};
use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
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

        let route = match parse_route(&parts.method, path) {
            Ok(r) => r,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, &req_id),
        };

        match route {
            RouteKind::DynamoPost => {
                self.handle_dynamo_post(method, path, query, &parts.headers, &body_bytes, &req_id)
                    .await
            }
            RouteKind::VectorPost(kind) => {
                self.handle_vector_post(
                    method,
                    path,
                    query,
                    &parts.headers,
                    &body_bytes,
                    kind,
                    &req_id,
                )
                .await
            }
        }
    }

    async fn handle_dynamo_post(
        self: &Arc<Self>,
        method: &str,
        path: &str,
        query: &str,
        headers: &http::HeaderMap,
        body_bytes: &Bytes,
        req_id: &str,
    ) -> Response<Full<Bytes>> {
        let target = match extract_amz_target(headers) {
            Ok(t) => t,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
        };
        let json_body = match parse_json_body(body_bytes) {
            Ok(v) => v,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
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
                auth_meta.iam_action,
                &auth_meta.table_names,
                auth_meta.is_write,
            )
            .await
        {
            return DynamoErrorMapper::to_http_response(&err, req_id);
        }

        let app = Arc::clone(self);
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
        body_bytes: &Bytes,
        kind: RestVectorKind,
        req_id: &str,
    ) -> Response<Full<Bytes>> {
        let json_body = match parse_json_body(body_bytes) {
            Ok(v) => v,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
        };
        let iam_action = kind.iam_action();
        let table_name = match kind.path_table_name() {
            Some(t) => t,
            None => match extract_table_name_field(&json_body) {
                Ok(t) => t,
                Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
            },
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
                Some(table_name),
                false,
            )
            .await
        {
            return DynamoErrorMapper::to_http_response(&err, req_id);
        }

        let app = Arc::clone(self);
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
        tables: &[&str],
        is_write: bool,
    ) -> std::result::Result<(), DynamoError> {
        if tables.is_empty() {
            let _ = self
                .verifier
                .verify_and_authorize(method, path, query, headers, body, action, None, is_write)
                .await?;
            return Ok(());
        }
        for &table in tables {
            let _ = self
                .verifier
                .verify_and_authorize(
                    method,
                    path,
                    query,
                    headers,
                    body,
                    action,
                    Some(table),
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

/// Serve HTTP/1.1 connections until `stopping` fires, draining active connections cleanly.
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
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(socket);
                    continue;
                };
                let app_clone = Arc::clone(&app);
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
                        let app = Arc::clone(&app_clone);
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
