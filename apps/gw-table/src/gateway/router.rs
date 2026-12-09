//! HTTP routing, SigV4/IAM authorization, and blocking task dispatch for `gamja-gw-table`.

use super::{
    schema_pin::PinnedSchemaExecutor,
    validate::{RouteKind, collect_budgeted_body, extract_amz_target, parse_route},
};
use crate::{
    admission::TableAdmissionController,
    auth_sigv4::{SigV4Request, SigV4Verifier, TableAuthContext},
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    error::{DYNAMO_JSON_CONTENT_TYPE, DynamoError, DynamoErrorMapper},
    mapper::{TableControlPlane, TargetOp, dispatch_target, inspect_target_auth},
    vector::VectorGatewayBackend,
};
use bytes::{Buf, Bytes};
use contracts::controller::PeerRole;
use gateway_kit::{
    http::{ClusterTlsSlot, HttpServerConfig, serve_api_http},
    security::FrontDoorTransport,
};
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use model::{Error, Result};
use serde_json::Value;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch};

/// Per-request body size and timeout limits for [`GatewayApp`].
#[derive(Clone, Copy, Debug)]
pub struct GatewayLimits {
    pub max_body_bytes: usize,
    pub body_read_timeout: Duration,
    pub request_timeout: Duration,
}

impl GatewayLimits {
    /// Construct limits using `request_timeout` for both body collection and dispatch.
    #[cfg(test)]
    pub const fn new(max_body_bytes: usize, request_timeout: Duration) -> Self {
        Self {
            max_body_bytes,
            body_read_timeout: request_timeout,
            request_timeout,
        }
    }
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
    body_read_timeout: Duration,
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
        limits: GatewayLimits,
    ) -> Arc<Self> {
        let coordinator = Arc::new(TransactCoordinator::new(Arc::clone(&executor)));
        Arc::new(Self {
            control,
            executor,
            vector_backend,
            coordinator,
            admission,
            verifier,
            max_body_bytes: limits.max_body_bytes,
            body_read_timeout: limits.body_read_timeout,
            request_timeout: limits.request_timeout,
            req_seq: AtomicU64::new(1),
        })
    }

    pub async fn handle_http(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        self.handle_http_body(req).await
    }

    pub(crate) async fn handle_http_body<B>(
        self: Arc<Self>,
        req: Request<B>,
    ) -> Response<Full<Bytes>>
    where
        B: Body + Unpin,
        B::Data: Buf,
    {
        let req_id = format!("gjtbl-{}", self.req_seq.fetch_add(1, Ordering::Relaxed));
        let (parts, body) = req.into_parts();

        let _slot = match self.admission.try_acquire_request_slot() {
            Ok(slot) => slot,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, &req_id),
        };

        let body_bytes = match collect_budgeted_body(
            body,
            &parts.headers,
            self.max_body_bytes,
            self.admission.body_budget(),
            self.body_read_timeout,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(err) => return DynamoErrorMapper::body_collect_error_response(err, &req_id),
        };

        let path = parts.uri.path();
        let query = parts.uri.query().unwrap_or("");
        let method = parts.method.as_str();
        let peer_ip = parts
            .extensions
            .get::<std::net::SocketAddr>()
            .map(std::net::SocketAddr::ip);
        let transport = self.verifier.resolve_edge_transport(
            peer_ip,
            gateway_kit::http::verified_peer(&parts.extensions),
            &parts.headers,
        );

        let route = match parse_route(&parts.method, path) {
            Ok(r) => r,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, &req_id),
        };

        let response = match route {
            RouteKind::DynamoPost => {
                let request = SigV4Request {
                    method,
                    path,
                    query,
                    headers: &parts.headers,
                    body: body_bytes.as_bytes(),
                };
                self.handle_dynamo_post(request, transport, &req_id).await
            }
        };
        drop(body_bytes);
        response
    }

    async fn handle_dynamo_post(
        self: &Arc<Self>,
        request: SigV4Request<'_>,
        transport: FrontDoorTransport,
        req_id: &str,
    ) -> Response<Full<Bytes>> {
        let target = match extract_amz_target(request.headers) {
            Ok(t) => t,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
        };
        let json_body: Arc<Value> = Arc::new(match transport::parse_json_body(request.body) {
            Ok(v) => v,
            Err(err) => {
                return DynamoErrorMapper::to_http_response(
                    &DynamoErrorMapper::from_model_error(err),
                    req_id,
                );
            }
        });
        let auth_meta = match inspect_target_auth(&target, json_body.as_ref()) {
            Ok(m) => m,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
        };
        let request_executor: Arc<dyn PartitionExecutor> = Arc::new(PinnedSchemaExecutor::new(
            Arc::clone(&self.executor),
            auth_meta.table_names.len(),
        ));
        let auth_ctx = TableAuthContext {
            op: Some(auth_meta.op),
            body: Some(&json_body),
            executor: Some(&request_executor),
            source_ip: transport.source_ip,
            secure_transport: transport.secure_transport,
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
                    json_body.as_ref(),
                    app.control.as_ref(),
                    request_executor.as_ref(),
                    app.vector_backend.as_ref(),
                    app.coordinator.as_ref(),
                    app.admission.as_ref(),
                )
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

/// Serve HTTP/2 + HTTP/1.1 (cluster mTLS when `tls` is set) until `stopping` fires.
pub async fn serve_http(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    app: Arc<GatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_http_with_drain_timeout(
        listener,
        tls,
        app,
        max_connections,
        header_timeout,
        DEFAULT_DRAIN_TIMEOUT,
        stopping,
    )
    .await
}

/// Serve HTTP/2 + HTTP/1.1 (mTLS allowlist: `Edge`, `GatewayFunction`) until `stopping` fires.
pub async fn serve_http_with_drain_timeout(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    app: Arc<GatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_api_http(
        listener,
        tls,
        HttpServerConfig::api(max_connections, header_timeout, drain_timeout)
            .with_allowed_roles([PeerRole::Edge, PeerRole::GatewayFunction]),
        stopping,
        move |req, _peer| {
            let app = Arc::clone(&app);
            async move { app.handle_http(req).await }
        },
    )
    .await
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
            GatewayLimits::new(4096, Duration::from_secs(30)),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let drain_timeout = Duration::from_millis(150);
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve_http_with_drain_timeout(
            listener,
            None,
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
            GatewayLimits::new(4096, Duration::from_secs(30)),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve_http_with_drain_timeout(
            listener,
            None,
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

    #[tokio::test]
    async fn edge_principal_forwarded_headers_populate_aws_secure_transport_and_source_ip() {
        use crate::auth_sigv4::{SigV4Credentials, sign_v4};
        use contracts::{table::PlatformTableClient, test_support::MemTable};
        use std::net::{IpAddr, Ipv4Addr};

        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let mut auth_cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        auth_cfg.network.allow_insecure_loopback = true;
        auth_cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("GwTable-Proxy-Test-1234!".into()));
        let authority = auth::Authority::new(tables, auth_cfg).await.unwrap();
        let sess = authority
            .local_login(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                "admin",
                zeroize::Zeroizing::new("GwTable-Proxy-Test-1234!".into()),
            )
            .await
            .unwrap();
        let created = authority
            .create_static_key(
                &sess.cookie,
                &sess.csrf_token,
                auth::static_key::CreateStaticKeyRequest {
                    name: "https-ip-key".into(),
                    description: "requires SecureTransport + SourceIp".into(),
                    namespace: None,
                    role_arn: None,
                    policy_json: Some(
                        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:ListTables","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"},"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}]}"#
                            .into(),
                    ),
                    expires_at: None,
                },
            )
            .await
            .unwrap();

        let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
        let principal = |role| pki::PeerPrincipal {
            fingerprint: [7; 16],
            role,
            node_id: "peer-0".into(),
        };
        let edge = principal(pki::PeerRole::Edge);
        let function = principal(pki::PeerRole::GatewayFunction);
        let body = b"{}";
        let amz_date = "20260410T120000Z";
        let now_secs = auth::sigv4::parse_amz_date(amz_date, &amz_date[..8]).unwrap();
        let authz_hdr = sign_v4(
            SigV4Credentials {
                access_key: &created.access_key,
                secret_key: created.secret_access_key.expose_secret(),
                region: "us-east-1",
                service: "dynamodb",
            },
            "POST",
            "/",
            "localhost",
            amz_date,
            Some("DynamoDB_20120810.ListTables"),
            body,
        );
        let payload_hash = crate::auth_sigv4::sha256_hex(body);
        let mut headers = http::HeaderMap::new();
        headers.insert("host", "localhost".parse().unwrap());
        headers.insert(
            contracts::headers::amz::CONTENT_SHA256,
            payload_hash.parse().unwrap(),
        );
        headers.insert(contracts::headers::amz::DATE, amz_date.parse().unwrap());
        headers.insert(
            contracts::headers::amz::TARGET,
            "DynamoDB_20120810.ListTables".parse().unwrap(),
        );
        headers.insert(http::header::AUTHORIZATION, authz_hdr.parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        headers.insert("x-forwarded-for", "203.0.113.44".parse().unwrap());

        let sig_req = SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body,
        };

        // 1. Edge-forwarded client IP is honored: aws:SecureTransport=true, SourceIp=203.0.113.44.
        let ok_transport = verifier.resolve_edge_transport(
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
            Some(&edge),
            &headers,
        );
        assert_eq!(ok_transport.secure_transport, Some(true));
        assert_eq!(
            ok_transport.source_ip,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44)))
        );
        verifier
            .verify_and_authorize_ctx_at(
                sig_req,
                "dynamodb:ListTables",
                None,
                false,
                &TableAuthContext {
                    source_ip: ok_transport.source_ip,
                    secure_transport: ok_transport.secure_transport,
                    ..Default::default()
                },
                now_secs,
            )
            .await
            .expect("edge-forwarded HTTPS + matching source IP must allow");

        // 2. A non-edge mTLS peer spoofing X-Forwarded-For/-Proto is ignored -> DENY on SourceIp.
        let untrusted = verifier.resolve_edge_transport(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
            Some(&function),
            &headers,
        );
        assert_eq!(untrusted.secure_transport, Some(true));
        assert_eq!(
            untrusted.source_ip,
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))
        );
        assert!(
            verifier
                .verify_and_authorize_ctx_at(
                    sig_req,
                    "dynamodb:ListTables",
                    None,
                    false,
                    &TableAuthContext {
                        source_ip: untrusted.source_ip,
                        secure_transport: untrusted.secure_transport,
                        ..Default::default()
                    },
                    now_secs,
                )
                .await
                .is_err()
        );
    }
}
