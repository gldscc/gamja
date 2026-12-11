//! Deterministic integration tests for Phase 4 (`#799`) two-phase soft CP/DP plane isolation,
//! live CP revocation (`VerificationFreshness::LiveControlPlane`), OpenMetrics export on
//! `:9090 /metrics`, and graceful drain in `gamja-gw-table`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{GatewayApp, GatewayLimits};
use crate::{
    admission::TableAdmissionController,
    auth_sigv4::{SigV4Credentials, SigV4Verifier, sha256_hex, sign_v4},
    error::DynamoError,
    mapper::TableControlPlane,
    test_support::{
        MapCluster, StubPort, TestTablePort, format_amz_date, make_auth_verifier, make_schema,
        split_dir,
    },
};
use bytes::Bytes;
use contracts::table::{
    CompactVectorsReq, CompactVectorsResp, GetItemReq, GetItemResp, PartitionId, TableId,
    TablePort, TableScanPort, VectorQueryReq, VectorQueryResp, VectorSearchPort,
};
use gateway_kit::{PlaneBudgetLimits, PlaneIsolation, PlaneIsolationLimits};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, SizeHint};
use hyper_util::rt::TokioIo;
use model::Result as ModelResult;
use parking_lot::{Condvar, Mutex};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{Notify, mpsc},
};
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};

struct ControlledBody {
    rx: mpsc::UnboundedReceiver<Bytes>,
    exact_len: Option<u64>,
}

impl ControlledBody {
    fn channel(exact_len: Option<u64>) -> (mpsc::UnboundedSender<Bytes>, Self) {
        let (tx, rx) = mpsc::unbounded_channel();
        (tx, Self { rx, exact_len })
    }
}

impl Body for ControlledBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self.exact_len {
            Some(len) => SizeHint::with_exact(len),
            None => SizeHint::default(),
        }
    }
}

struct BlockingGate {
    armed: AtomicBool,
    entered: Notify,
    entered_flag: AtomicBool,
    release: (Mutex<bool>, Condvar),
}

impl BlockingGate {
    fn new() -> Self {
        Self {
            armed: AtomicBool::new(false),
            entered: Notify::new(),
            entered_flag: AtomicBool::new(false),
            release: (Mutex::new(false), Condvar::new()),
        }
    }

    fn arm(&self) {
        *self.release.0.lock() = false;
        self.entered_flag.store(false, Ordering::Release);
        self.armed.store(true, Ordering::Release);
    }

    fn maybe_block(&self) {
        if self.armed.swap(false, Ordering::AcqRel) {
            self.entered_flag.store(true, Ordering::Release);
            self.entered.notify_one();
            let mut released = self.release.0.lock();
            while !*released {
                self.release.1.wait(&mut released);
            }
        }
    }

    async fn wait_entered(&self) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while !self.entered_flag.load(Ordering::Acquire) {
                self.entered.notified().await;
            }
        })
        .await
        .expect("timed out waiting for BlockingGate::maybe_block");
    }

    fn release(&self) {
        *self.release.0.lock() = true;
        self.release.1.notify_all();
    }
}

struct GatedTablePort {
    dp_gate: Arc<BlockingGate>,
}

impl TestTablePort for GatedTablePort {
    fn get_item(&self, _req: &GetItemReq) -> ModelResult<GetItemResp> {
        self.dp_gate.maybe_block();
        Ok(GetItemResp { item: None })
    }
}

impl TablePort for GatedTablePort {
    fn put_item(
        &self,
        r: &contracts::table::PutItemReq,
    ) -> ModelResult<contracts::table::PutItemResp> {
        TestTablePort::put_item(self, r)
    }
    fn get_item(&self, r: &GetItemReq) -> ModelResult<GetItemResp> {
        TestTablePort::get_item(self, r)
    }
    fn update_item(
        &self,
        r: &contracts::table::UpdateItemReq,
    ) -> ModelResult<contracts::table::UpdateItemResp> {
        TestTablePort::update_item(self, r)
    }
    fn delete_item(
        &self,
        r: &contracts::table::DeleteItemReq,
    ) -> ModelResult<contracts::table::DeleteItemResp> {
        TestTablePort::delete_item(self, r)
    }
    fn batch_get(
        &self,
        r: &contracts::table::BatchGetReq,
    ) -> ModelResult<contracts::table::BatchGetResp> {
        TestTablePort::batch_get(self, r)
    }
    fn batch_write(
        &self,
        r: &contracts::table::BatchWriteReq,
    ) -> ModelResult<contracts::table::BatchWriteResp> {
        TestTablePort::batch_write(self, r)
    }
    fn query(&self, r: &contracts::table::QueryReq) -> ModelResult<contracts::table::QueryResp> {
        TestTablePort::query(self, r)
    }
    fn transact_write(
        &self,
        r: &contracts::table::TransactWriteReq,
    ) -> ModelResult<contracts::table::TransactWriteResp> {
        TestTablePort::transact_write(self, r)
    }
    fn prepare_transact_item(
        &self,
        r: &contracts::table::PrepareTransactReq,
    ) -> ModelResult<contracts::table::PrepareTransactResp> {
        TestTablePort::prepare_transact_item(self, r)
    }
    fn commit_transact(&self, r: &contracts::table::CommitTransactReq) -> ModelResult<()> {
        TestTablePort::commit_transact(self, r)
    }
    fn abort_transact(&self, r: &contracts::table::AbortTransactReq) -> ModelResult<()> {
        TestTablePort::abort_transact(self, r)
    }
    fn table_metrics(&self, id: TableId) -> ModelResult<contracts::table::TableMetricsSnapshot> {
        TestTablePort::table_metrics(self, id)
    }
    fn with_schema_fences(&self, _fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        Some(Arc::new(Self {
            dp_gate: Arc::clone(&self.dp_gate),
        }))
    }
}

impl TableScanPort for GatedTablePort {
    fn scan(&self, r: &contracts::table::ScanReq) -> ModelResult<contracts::table::ScanResp> {
        TestTablePort::scan(self, r)
    }
}

impl VectorSearchPort for GatedTablePort {
    fn vector_query(&self, _: &VectorQueryReq) -> ModelResult<VectorQueryResp> {
        Err(model::Error::InvalidArgument("unused".into()))
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> ModelResult<CompactVectorsResp> {
        Err(model::Error::InvalidArgument("unused".into()))
    }
}

struct GatedControlPlane {
    cluster: Arc<MapCluster<GatedTablePort>>,
    cp_gate: Arc<BlockingGate>,
}

impl TableControlPlane for GatedControlPlane {
    fn create_table(&self, req: &CreateTableRequest) -> Result<CreateTableReply, DynamoError> {
        self.cluster.create_table(req)
    }
    fn delete_table(&self, name: &str) -> Result<DeleteTableReply, DynamoError> {
        self.cluster.delete_table(name)
    }
    fn describe_table(&self, name: &str) -> Result<DescribeTableReply, DynamoError> {
        self.cluster.describe_table(name)
    }
    fn list_tables(&self, req: &ListTablesRequest) -> Result<ListTablesReply, DynamoError> {
        self.cp_gate.maybe_block();
        self.cluster.list_tables(req)
    }
}

fn signed_dynamo_req(target: &str, body: &[u8], ak: &str, sk: &str) -> Request<Full<Bytes>> {
    let dt = format_amz_date(model::time::now_secs());
    let az = sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "dynamodb",
        },
        "POST",
        "/",
        "127.0.0.1",
        &dt,
        Some(target),
        body,
    );
    Request::builder()
        .method(Method::POST)
        .uri("/")
        .header(header::HOST, "127.0.0.1")
        .header(header::CONTENT_TYPE, "application/x-amz-json-1.0")
        .header("x-amz-target", target)
        .header("x-amz-date", dt)
        .header("x-amz-content-sha256", sha256_hex(body))
        .header(header::AUTHORIZATION, az)
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap()
}

struct TestPlaneMetricsSource {
    plane: Arc<PlaneIsolation>,
}

impl transport::MetricsSource for TestPlaneMetricsSource {
    fn snapshot(&self) -> transport::MetricsSnapshot {
        transport::MetricsSnapshot {
            ready: !self.plane.is_draining(),
            fenced: false,
            node_state: contracts::agent::NodeState::Active,
            telemetry: None,
            rpc: None,
            table: None,
        }
    }

    fn extra_openmetrics(&self) -> Option<String> {
        Some(self.plane.render_openmetrics())
    }
}

async fn fetch_metrics(addr: SocketAddr) -> String {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .header(header::HOST, addr.to_string())
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

#[tokio::test]
async fn cp_dp_preauth_isolation_metrics_and_drain() {
    let dp_gate = Arc::new(BlockingGate::new());
    let cp_gate = Arc::new(BlockingGate::new());
    let port = Arc::new(GatedTablePort {
        dp_gate: Arc::clone(&dp_gate),
    });
    let schema = make_schema(1, "orders", false, 100, 100);
    let dir = split_dir(TableId(1), 1, &[]);
    let cluster = MapCluster::with_ports(
        Some(schema),
        Some(dir),
        BTreeMap::from([(PartitionId(1), port)]),
    );
    let control = Arc::new(GatedControlPlane {
        cluster: Arc::clone(&cluster),
        cp_gate: Arc::clone(&cp_gate),
    });

    let (verifier, ak, sk) = make_auth_verifier(None).await;
    let plane = PlaneIsolation::new(PlaneIsolationLimits {
        preauth: PlaneBudgetLimits {
            max_concurrent: 1,
            rate_limit_rps: 0,
            burst: 0,
        },
        control: PlaneBudgetLimits {
            max_concurrent: 1,
            rate_limit_rps: 0,
            burst: 0,
        },
        data: PlaneBudgetLimits {
            max_concurrent: 1,
            rate_limit_rps: 0,
            burst: 0,
        },
        concurrency_retry_after_secs: 2,
    })
    .unwrap();
    let app = GatewayApp::new(
        control,
        cluster.clone(),
        cluster,
        Arc::new(TableAdmissionController::new(4 << 20, 0, 0, 5).unwrap()),
        Arc::clone(&plane),
        verifier,
        GatewayLimits::new(4 << 20, Duration::from_secs(5)),
    );

    let metrics_handle = transport::start_metrics_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(TestPlaneMetricsSource {
            plane: Arc::clone(&plane),
        }),
    )
    .unwrap();
    let metrics_addr = metrics_handle.address();

    // 1. Saturate DP concurrency (data.max_concurrent = 1) with an in-flight GetItem.
    dp_gate.arm();
    let get_body = br#"{"TableName":"orders","Key":{"pk":{"S":"k1"}}}"#;
    let app_dp = Arc::clone(&app);
    let dp_req = signed_dynamo_req("DynamoDB_20120810.GetItem", get_body, &ak, &sk);
    let dp_task = tokio::spawn(async move { app_dp.handle_http_body(dp_req).await });
    if tokio::time::timeout(Duration::from_secs(2), async {
        while !dp_gate.entered_flag.load(Ordering::Acquire) {
            dp_gate.entered.notified().await;
        }
    })
    .await
    .is_err()
    {
        let resp = dp_task.await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        panic!(
            "dp_task exited without entering dp_gate: status={status} body={}",
            String::from_utf8_lossy(&bytes)
        );
    }

    // Second DP request is rejected with 429 + Retry-After.
    let dp_overflow = Arc::clone(&app)
        .handle_http_body(signed_dynamo_req(
            "DynamoDB_20120810.GetItem",
            get_body,
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(dp_overflow.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(dp_overflow.headers().get(header::RETRY_AFTER).unwrap(), "2");

    // CP request (ListTables) succeeds immediately while DP is saturated!
    let cp_during_dp = Arc::clone(&app)
        .handle_http_body(signed_dynamo_req(
            "DynamoDB_20120810.ListTables",
            b"{}",
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(cp_during_dp.status(), StatusCode::OK);

    dp_gate.release();
    assert_eq!(dp_task.await.unwrap().status(), StatusCode::OK);

    // 2. Saturate CP concurrency (control.max_concurrent = 1) with an in-flight ListTables.
    cp_gate.arm();
    let app_cp = Arc::clone(&app);
    let cp_req = signed_dynamo_req("DynamoDB_20120810.ListTables", b"{}", &ak, &sk);
    let cp_task = tokio::spawn(async move { app_cp.handle_http_body(cp_req).await });
    cp_gate.wait_entered().await;

    // Second CP request is rejected with 429 + Retry-After.
    let cp_overflow = Arc::clone(&app)
        .handle_http_body(signed_dynamo_req(
            "DynamoDB_20120810.ListTables",
            b"{}",
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(cp_overflow.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cp_overflow.headers().get(header::RETRY_AFTER).unwrap(), "2");

    // DP request (GetItem) succeeds immediately while CP is saturated!
    let dp_during_cp = Arc::clone(&app)
        .handle_http_body(signed_dynamo_req(
            "DynamoDB_20120810.GetItem",
            get_body,
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(dp_during_cp.status(), StatusCode::OK);

    cp_gate.release();
    assert_eq!(cp_task.await.unwrap().status(), StatusCode::OK);

    // 3. Unauthenticated pre-auth flood rejected by PreAuthGate while CP slots remain 100% free.
    let (tx, body) = ControlledBody::channel(Some(16));
    let unauth_req = Request::builder()
        .method(Method::POST)
        .uri("/")
        .header(header::CONTENT_LENGTH, "16")
        .header("x-amz-target", "DynamoDB_20120810.ListTables")
        .body(body)
        .unwrap();
    let app_flood = Arc::clone(&app);
    let flood_task = tokio::spawn(async move { app_flood.handle_http_body(unauth_req).await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while app.plane().snapshot().preauth.inflight == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("unauthenticated request should occupy preauth slot");

    let snap_during_flood = app.plane().snapshot();
    assert_eq!(snap_during_flood.preauth.inflight, 1);
    assert_eq!(
        snap_during_flood.control.inflight, 0,
        "CP slots must remain 100% available during pre-auth flood"
    );
    let flood_reject = Arc::clone(&app)
        .handle_http_body(
            Request::builder()
                .method(Method::POST)
                .uri("/")
                .header("x-amz-target", "DynamoDB_20120810.ListTables")
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap(),
        )
        .await;
    assert_eq!(flood_reject.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        flood_reject.headers().get(header::RETRY_AFTER).unwrap(),
        "2"
    );

    flood_task.abort();
    let _ = flood_task.await;
    drop(tx);

    // 4. Verify :9090 /metrics exports exact gamja_gateway_plane_* counters.
    let body = fetch_metrics(metrics_addr).await;
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"control\"} 2"),
        "missing/wrong CP admitted counter:\n{body}"
    );
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"data\"} 2"),
        "missing/wrong DP admitted counter:\n{body}"
    );
    assert!(
        body.contains(
            "gamja_gateway_plane_rejected_total{plane=\"preauth\",reason=\"concurrency\"} 1"
        ),
        "missing/wrong preauth rejected counter:\n{body}"
    );
    assert!(
        body.contains(
            "gamja_gateway_plane_rejected_total{plane=\"control\",reason=\"concurrency\"} 1"
        ),
        "missing/wrong CP rejected counter:\n{body}"
    );
    assert!(
        body.contains(
            "gamja_gateway_plane_rejected_total{plane=\"data\",reason=\"concurrency\"} 1"
        ),
        "missing/wrong DP rejected counter:\n{body}"
    );

    // 5. Graceful drain seals all planes at zero inflight.
    plane.drain().await;
    assert!(plane.is_draining());
    let final_snap = plane.snapshot();
    assert_eq!(final_snap.preauth.inflight, 0);
    assert_eq!(final_snap.control.inflight, 0);
    assert_eq!(final_snap.data.inflight, 0);
    drop(metrics_handle);
}

#[tokio::test]
async fn live_cp_revocation_rejects_delete_table_immediately_at_t0() {
    let mem = Arc::new(contracts::test_support::MemTable::new());
    let make_authority = || async {
        let tables = contracts::table::PlatformTableClient::from_unified(Arc::clone(&mem));
        let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("GwTable-Revoke-Admin-1234!".into()));
        auth::Authority::new(tables, cfg).await.unwrap()
    };
    let admin_auth = make_authority().await;
    let gw_auth = make_authority().await;

    let sess = admin_auth
        .local_login(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "admin",
            zeroize::Zeroizing::new("GwTable-Revoke-Admin-1234!".into()),
        )
        .await
        .unwrap();
    let created = admin_auth
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "gw-table-live-revoke".into(),
                description: "live cp revocation test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*"],"Resource":"*"}]}"#
                        .into(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let ak = created.access_key;
    let sk = created.secret_access_key.expose_secret().to_owned();

    let schema = make_schema(1, "doomed", false, 100, 100);
    let dir = split_dir(TableId(1), 1, &[]);
    let cluster = MapCluster::with_ports(
        Some(schema),
        Some(dir),
        BTreeMap::from([(PartitionId(1), Arc::new(StubPort))]),
    );
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap();
    let app = GatewayApp::new(
        cluster.clone(),
        cluster.clone(),
        cluster,
        Arc::new(TableAdmissionController::new(4 << 20, 0, 0, 5).unwrap()),
        plane,
        Arc::new(SigV4Verifier::new("us-east-1", 300, Some(gw_auth)).unwrap()),
        GatewayLimits::new(4 << 20, Duration::from_secs(5)),
    );

    // Warm gw_auth's cached session via a read-only CP call (ListTables).
    let warm = Arc::clone(&app)
        .handle_http_body(signed_dynamo_req(
            "DynamoDB_20120810.ListTables",
            b"{}",
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(warm.status(), StatusCode::OK);

    // Revoke the key on admin_auth WITHOUT notifying gw_auth.
    admin_auth
        .revoke_static_key(&sess.cookie, &sess.csrf_token, &ak)
        .await
        .unwrap();

    // At t = 0ms (no sync), DeleteTable MUST fail immediately via LiveControlPlane!
    let del = Arc::clone(&app)
        .handle_http_body(signed_dynamo_req(
            "DynamoDB_20120810.DeleteTable",
            br#"{"TableName":"doomed"}"#,
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(
        del.status(),
        StatusCode::BAD_REQUEST,
        "revoked key must fail DeleteTable at t=0ms with DynamoDB UnrecognizedClientException (400)"
    );
}
