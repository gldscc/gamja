//! Deterministic integration tests for Phase 4 (`#799`) two-phase soft CP/DP plane isolation,
//! live CP revocation (`VerificationFreshness::LiveControlPlane`), OpenMetrics export on
//! `:9090 /metrics`, and graceful drain in `gamja-gw-sqs`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::{
    auth_sigv4::{SigV4Credentials, SigV4Verifier, sign_v4},
    error::SQS_JSON_CONTENT_TYPE,
    gateway::router::{SqsGatewayApp, SqsGatewayLimits},
    tests::StubSqsBackend,
};
use bytes::Bytes;
use contracts::sqs::{
    AddPermissionReq, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
    ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp, ChangeMessageVisibilityReq,
    CreateQueueReq, CreateQueueResp, DeleteMessageBatchReq, DeleteMessageBatchResp,
    DeleteMessageReq, DeleteQueueReq, GetQueueAttributesReq, GetQueueAttributesResp,
    GetQueueUrlReq, GetQueueUrlResp, ListDeadLetterSourceQueuesReq, ListDeadLetterSourceQueuesResp,
    ListMessageMoveTasksReq, ListMessageMoveTasksResp, ListQueueTagsReq, ListQueueTagsResp,
    ListQueuesReq, ListQueuesResp, PurgeQueueReq, QueueAuthzInfo, ReceiveMessageReq,
    ReceiveMessageResp, RemovePermissionReq, SendMessageBatchReq, SendMessageBatchResp,
    SendMessageReq, SendMessageResp, SetQueueAttributesReq, SqsFuture, SqsPort,
    StartMessageMoveTaskReq, StartMessageMoveTaskResp, TagQueueReq, UntagQueueReq,
};
use gateway_kit::{PlaneBudgetLimits, PlaneIsolation, PlaneIsolationLimits};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, SizeHint};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use std::{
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
    sync::{Notify, mpsc, oneshot},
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

struct AsyncGate {
    entered: Notify,
    entered_flag: AtomicBool,
    release_rx: Mutex<Option<oneshot::Receiver<()>>>,
}

impl AsyncGate {
    fn new() -> Self {
        Self {
            entered: Notify::new(),
            entered_flag: AtomicBool::new(false),
            release_rx: Mutex::new(None),
        }
    }

    fn arm(&self) -> oneshot::Sender<()> {
        let (tx, rx) = oneshot::channel();
        self.entered_flag.store(false, Ordering::Release);
        *self.release_rx.lock() = Some(rx);
        tx
    }

    async fn maybe_wait(&self) {
        let rx = self.release_rx.lock().take();
        if let Some(rx) = rx {
            self.entered_flag.store(true, Ordering::Release);
            self.entered.notify_one();
            let _ = rx.await;
        }
    }

    async fn wait_entered(&self) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while !self.entered_flag.load(Ordering::Acquire) {
                self.entered.notified().await;
            }
        })
        .await
        .expect("timed out waiting for AsyncGate::maybe_wait");
    }
}

struct GatedSqsBackend {
    inner: StubSqsBackend,
    dp_gate: Arc<AsyncGate>,
    cp_gate: Arc<AsyncGate>,
}

impl SqsPort for GatedSqsBackend {
    fn create_queue<'a>(&'a self, req: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp> {
        self.inner.create_queue(req)
    }
    fn delete_queue<'a>(&'a self, req: &'a DeleteQueueReq) -> SqsFuture<'a, ()> {
        self.inner.delete_queue(req)
    }
    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp> {
        self.inner.get_queue_url(req)
    }
    fn list_queues<'a>(&'a self, req: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp> {
        Box::pin(async move {
            self.cp_gate.maybe_wait().await;
            self.inner.list_queues(req).await
        })
    }
    fn get_queue_attributes<'a>(
        &'a self,
        req: &'a GetQueueAttributesReq,
    ) -> SqsFuture<'a, GetQueueAttributesResp> {
        self.inner.get_queue_attributes(req)
    }
    fn set_queue_attributes<'a>(&'a self, req: &'a SetQueueAttributesReq) -> SqsFuture<'a, ()> {
        self.inner.set_queue_attributes(req)
    }
    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        Box::pin(async move {
            self.dp_gate.maybe_wait().await;
            self.inner.send_message(req).await
        })
    }
    fn send_message_batch<'a>(
        &'a self,
        req: &'a SendMessageBatchReq,
    ) -> SqsFuture<'a, SendMessageBatchResp> {
        self.inner.send_message_batch(req)
    }
    fn receive_message<'a>(
        &'a self,
        req: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        self.inner.receive_message(req)
    }
    fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
        self.inner.delete_message(req)
    }
    fn delete_message_batch<'a>(
        &'a self,
        req: &'a DeleteMessageBatchReq,
    ) -> SqsFuture<'a, DeleteMessageBatchResp> {
        self.inner.delete_message_batch(req)
    }
    fn change_message_visibility<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()> {
        self.inner.change_message_visibility(req)
    }
    fn change_message_visibility_batch<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, ChangeMessageVisibilityBatchResp> {
        self.inner.change_message_visibility_batch(req)
    }
    fn purge_queue<'a>(&'a self, req: &'a PurgeQueueReq) -> SqsFuture<'a, ()> {
        self.inner.purge_queue(req)
    }
    fn tag_queue<'a>(&'a self, req: &'a TagQueueReq) -> SqsFuture<'a, ()> {
        self.inner.tag_queue(req)
    }
    fn untag_queue<'a>(&'a self, req: &'a UntagQueueReq) -> SqsFuture<'a, ()> {
        self.inner.untag_queue(req)
    }
    fn list_queue_tags<'a>(
        &'a self,
        req: &'a ListQueueTagsReq,
    ) -> SqsFuture<'a, ListQueueTagsResp> {
        self.inner.list_queue_tags(req)
    }
    fn add_permission<'a>(&'a self, req: &'a AddPermissionReq) -> SqsFuture<'a, ()> {
        self.inner.add_permission(req)
    }
    fn remove_permission<'a>(&'a self, req: &'a RemovePermissionReq) -> SqsFuture<'a, ()> {
        self.inner.remove_permission(req)
    }
    fn list_dead_letter_source_queues<'a>(
        &'a self,
        req: &'a ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, ListDeadLetterSourceQueuesResp> {
        self.inner.list_dead_letter_source_queues(req)
    }
    fn start_message_move_task<'a>(
        &'a self,
        req: &'a StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, StartMessageMoveTaskResp> {
        self.inner.start_message_move_task(req)
    }
    fn cancel_message_move_task<'a>(
        &'a self,
        req: &'a CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, CancelMessageMoveTaskResp> {
        self.inner.cancel_message_move_task(req)
    }
    fn list_message_move_tasks<'a>(
        &'a self,
        req: &'a ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, ListMessageMoveTasksResp> {
        self.inner.list_message_move_tasks(req)
    }
    fn get_queue_authz_info<'a>(&'a self, queue_url: &'a str) -> SqsFuture<'a, QueueAuthzInfo> {
        self.inner.get_queue_authz_info(queue_url)
    }
}

fn signed_sqs_json_req(action: &str, body: &[u8], ak: &str, sk: &str) -> Request<Full<Bytes>> {
    let target = format!("AmazonSQS.{action}");
    let dt = model::time::format_amz_date(model::time::now_secs());
    let az = sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "sqs",
        },
        "POST",
        "/",
        "127.0.0.1",
        &dt,
        Some(&target),
        body,
    );
    Request::builder()
        .method(Method::POST)
        .uri("/")
        .header(header::HOST, "127.0.0.1")
        .header(header::CONTENT_TYPE, SQS_JSON_CONTENT_TYPE)
        .header("x-amz-target", target)
        .header("x-amz-date", dt)
        .header("x-amz-content-sha256", auth::sigv4::sha256_hex(body))
        .header(header::AUTHORIZATION, az)
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap()
}

async fn make_shared_authorities() -> (
    Arc<auth::Authority>,
    Arc<auth::Authority>,
    String,
    String,
    String,
    String,
) {
    let mem = Arc::new(contracts::test_support::MemTable::new());
    let build = || async {
        let tables = contracts::table::PlatformTableClient::from_unified(Arc::clone(&mem));
        let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.bootstrap_admin_password = Some("GwSqs-Plane-Admin-1234!".to_owned().into());
        auth::Authority::new(tables, cfg).await.unwrap()
    };
    let admin = build().await;
    let gw = build().await;
    let sess = admin
        .local_login(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "admin",
            "GwSqs-Plane-Admin-1234!".to_owned().into(),
        )
        .await
        .unwrap();
    let created = admin
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "gw-sqs-plane-key".into(),
                description: "plane isolation test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sqs:*"],"Resource":"*"}]}"#
                        .into(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let ak = created.access_key;
    let sk = created.secret_access_key.expose_secret().to_owned();
    (admin, gw, sess.cookie, sess.csrf_token, ak, sk)
}

#[path = "tests_plane_rate.rs"]
mod rate_tests;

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
    let dp_gate = Arc::new(AsyncGate::new());
    let cp_gate = Arc::new(AsyncGate::new());
    let backend: Arc<dyn SqsPort> = Arc::new(GatedSqsBackend {
        inner: StubSqsBackend::default(),
        dp_gate: Arc::clone(&dp_gate),
        cp_gate: Arc::clone(&cp_gate),
    });
    let created_q = backend
        .create_queue(&CreateQueueReq {
            namespace: "root".into(),
            queue_name: "orders".into(),
            attributes: Default::default(),
            tags: Default::default(),
        })
        .await
        .unwrap();

    let (_admin, gw_auth, _cookie, _csrf, ak, sk) = make_shared_authorities().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(gw_auth)).unwrap());
    let plane = PlaneIsolation::new(PlaneIsolationLimits {
        preauth: PlaneBudgetLimits {
            max_concurrent: 1,
            rate_limit_rps: 1_000,
            burst: 1_000,
        },
        control: PlaneBudgetLimits {
            max_concurrent: 1,
            rate_limit_rps: 1_000,
            burst: 1_000,
        },
        data: PlaneBudgetLimits {
            max_concurrent: 1,
            rate_limit_rps: 1_000,
            burst: 1_000,
        },
        concurrency_retry_after_secs: 2,
    })
    .unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        Arc::clone(&plane),
        SqsGatewayLimits {
            max_body_bytes: 1 << 20,
            max_inflight_body_bytes: 4 << 20,
            max_inflight_response_bytes: 4 << 20,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );

    let send_body = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": created_q.queue_url,
        "MessageBody": "hello",
    }))
    .unwrap();

    // 1. Saturate DP (SendMessage) -> second DP gets 429 + Retry-After, CP (ListQueues) gets 200.
    let dp_release = dp_gate.arm();
    let app_dp = Arc::clone(&app);
    let dp_req = signed_sqs_json_req("SendMessage", &send_body, &ak, &sk);
    let dp_task = tokio::spawn(async move { app_dp.handle_http_body(dp_req).await });
    dp_gate.wait_entered().await;

    let dp_overflow = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("SendMessage", &send_body, &ak, &sk))
        .await;
    assert_eq!(dp_overflow.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(dp_overflow.headers().get(header::RETRY_AFTER).unwrap(), "2");

    let cp_during_dp = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("ListQueues", b"{}", &ak, &sk))
        .await;
    assert_eq!(cp_during_dp.status(), StatusCode::OK);

    let _ = dp_release.send(());
    assert_eq!(dp_task.await.unwrap().status(), StatusCode::OK);

    // 2. Saturate CP (ListQueues) -> second CP gets 429 + Retry-After, DP (SendMessage) gets 200.
    let cp_release = cp_gate.arm();
    let app_cp = Arc::clone(&app);
    let cp_req = signed_sqs_json_req("ListQueues", b"{}", &ak, &sk);
    let cp_task = tokio::spawn(async move { app_cp.handle_http_body(cp_req).await });
    cp_gate.wait_entered().await;

    let cp_overflow = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("ListQueues", b"{}", &ak, &sk))
        .await;
    assert_eq!(cp_overflow.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cp_overflow.headers().get(header::RETRY_AFTER).unwrap(), "2");

    let dp_during_cp = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("SendMessage", &send_body, &ak, &sk))
        .await;
    assert_eq!(dp_during_cp.status(), StatusCode::OK);

    let _ = cp_release.send(());
    assert_eq!(cp_task.await.unwrap().status(), StatusCode::OK);

    // 3. Unauthenticated pre-auth flood rejected by PreAuthGate while CP slots stay 100% free.
    let (tx, body) = ControlledBody::channel(Some(16));
    let unauth_req = Request::builder()
        .method(Method::POST)
        .uri("/")
        .header(header::CONTENT_LENGTH, "16")
        .header(header::CONTENT_TYPE, SQS_JSON_CONTENT_TYPE)
        .header("x-amz-target", "AmazonSQS.ListQueues")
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

    let snap = app.plane().snapshot();
    assert_eq!(snap.preauth.inflight, 1);
    assert_eq!(snap.control.inflight, 0);

    let flood_reject = Arc::clone(&app)
        .handle_http_body(
            Request::builder()
                .method(Method::POST)
                .uri("/")
                .header(header::CONTENT_TYPE, SQS_JSON_CONTENT_TYPE)
                .header("x-amz-target", "AmazonSQS.ListQueues")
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

    // 4. Verify exact plane counters on the controller snapshot.
    let snap = plane.snapshot();
    assert_eq!(snap.control.admitted_total, 2);
    assert_eq!(snap.data.admitted_total, 2);
    assert_eq!(snap.preauth.rejected_concurrency_total, 1);
    assert_eq!(snap.control.rejected_concurrency_total, 1);
    assert_eq!(snap.data.rejected_concurrency_total, 1);

    // 5. Graceful drain seals all planes at zero inflight.
    plane.drain().await;
    assert!(plane.is_draining());
    let final_snap = plane.snapshot();
    assert_eq!(final_snap.preauth.inflight, 0);
    assert_eq!(final_snap.control.inflight, 0);
    assert_eq!(final_snap.data.inflight, 0);
}

#[tokio::test]
async fn startup_metrics_listener_exports_plane_counters() {
    use contracts::sqs::{SqsRpcResponse, encode_rpc_response};
    use contracts::table::{
        PartitionDirectoryPort, PlatformTableClient, PlatformTableEnsurePort, TablePort,
    };
    use contracts::test_support::MemTable;
    use gateway_kit::http::PeerRole;
    use gateway_kit::http::test_support::{ClusterTestPki, SignedCall, h2_send, signed_h2_request};
    use transport::{
        CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy,
        ExtensionRoute, MultiplexRouter, QosTier, RpcServiceExtension,
    };

    struct StaticSqsHandler(Bytes);

    impl CustomRouteHandler for StaticSqsHandler {
        fn handle(&self, _ctx: ExtensionContext) -> CustomRouteFuture {
            let bytes = self.0.clone();
            Box::pin(async move { Ok(bytes) })
        }
    }

    struct StartupSqsExtension;

    impl RpcServiceExtension for StartupSqsExtension {
        fn name(&self) -> &str {
            "startup-sqs-metrics-test"
        }

        fn register(&self, router: &mut MultiplexRouter) -> model::Result<()> {
            let list_bytes = encode_rpc_response(&SqsRpcResponse::ListQueues(ListQueuesResp {
                queue_urls: vec![],
                next_token: None,
            }))?;
            let authz_bytes =
                encode_rpc_response(&SqsRpcResponse::GetQueueAuthzInfo(QueueAuthzInfo {
                    queue_arn: "arn:aws:sqs:us-east-1:root:orders".into(),
                    namespace: "root".into(),
                    policy_json: None,
                }))?;
            let send_bytes = encode_rpc_response(&SqsRpcResponse::SendMessage(SendMessageResp {
                message_id: "msg-1".into(),
                md5_of_message_body: "5d41402abc4b2a76b9719d911017c592".into(),
                md5_of_message_attributes: None,
                md5_of_message_system_attributes: None,
                sequence_number: None,
            }))?;
            for (path, bytes) in [
                ("/v1/sqs/list_queues", list_bytes),
                ("/v1/sqs/authz_info", authz_bytes),
                ("/v1/sqs/send_message", send_bytes),
            ] {
                router.register(
                    ExtensionRoute::new(
                        path,
                        ExtensionRbacPolicy::AnyAuthenticatedPeer,
                        Arc::new(StaticSqsHandler(Bytes::from(bytes))),
                    )
                    .with_qos(QosTier::P0),
                )?;
            }
            Ok(())
        }
    }

    let mem = Arc::new(MemTable::new());
    let mut auth_cfg = auth::Config::new("http://127.0.0.1:8085").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password =
        Some("GwSqs-Metrics-Admin-1234!".to_owned().into());
    let admin = auth::Authority::new(
        PlatformTableClient::from_unified(Arc::clone(&mem)),
        auth_cfg,
    )
    .await
    .unwrap();
    let sess = admin
        .local_login(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "admin",
            "GwSqs-Metrics-Admin-1234!".to_owned().into(),
        )
        .await
        .unwrap();
    let created = admin
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "gw-sqs-metrics-key".into(),
                description: "startup metrics test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sqs:*"],"Resource":"*"}]}"#
                        .into(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let ak = created.access_key;
    let sk = created.secret_access_key.expose_secret().to_owned();

    let pki = ClusterTestPki::new();
    let (agent_cert, agent_key) = pki.leaf(PeerRole::Agent, "agent-sqs-metrics");
    let (gw_cert, gw_key) = pki.leaf(PeerRole::GatewaySqs, "gw-sqs-metrics");
    let edge = pki.slot(PeerRole::Edge, "edge-sqs-metrics");
    let tls_dir = tempfile::tempdir().unwrap();
    let client_tls_dir = tls_dir.path().join("client-tls");
    transport::bootstrap::write_pki_files_atomic(
        &client_tls_dir,
        pki.ca_pem().as_bytes(),
        gw_cert.as_bytes(),
        gw_key.as_bytes(),
    )
    .unwrap();

    let mut table_svc = transport::TableServices::new(Arc::clone(&mem) as Arc<dyn TablePort>);
    table_svc.directory = Some(Arc::clone(&mem) as Arc<dyn PartitionDirectoryPort>);
    table_svc.platform_ensure = Some(Arc::clone(&mem) as Arc<dyn PlatformTableEnsurePort>);
    let svcs = transport::MultiplexServices::default()
        .with_table(table_svc)
        .with_extension(&StartupSqsExtension)
        .unwrap();
    let agent = transport::start_multiplex_tls(
        transport::ServerConfig::mtls("127.0.0.1:0".parse().unwrap()),
        svcs,
        agent_cert.as_bytes(),
        agent_key.as_bytes(),
        pki.ca_pem().as_bytes(),
    )
    .unwrap();

    let mut cfg = crate::config::SqsGatewayConfig::default();
    cfg.base.bind = "127.0.0.1:0".parse().unwrap();
    cfg.base.metrics_bind = Some("127.0.0.1:0".parse().unwrap());
    cfg.base.bootstrap = Some(transport::BootstrapSettings {
        controller_seeds: vec![],
        join_token: None,
        pki_dir: None,
        node_id: None,
        agent_addr: Some(agent.address().to_string()),
        tls_dir: Some(client_tls_dir),
        cert_dns: Vec::new(),
        cert_ips: Vec::new(),
    });
    cfg.auth.public_origin = "http://127.0.0.1:8085".into();
    cfg.auth.allow_insecure_loopback = true;

    let gw = crate::SqsGatewayNode::start(cfg).await.unwrap();
    let metrics_addr = gw
        .metrics_addr()
        .expect("SqsGatewayNode::start must bind configured metrics listener");

    let cp_req = signed_h2_request(
        gw.http_addr().port(),
        &ak,
        &sk,
        &SignedCall {
            method: Method::POST,
            path: "/",
            service: "sqs",
            region: "us-east-1",
            headers: &[
                ("x-amz-target", "AmazonSQS.ListQueues"),
                ("content-type", SQS_JSON_CONTENT_TYPE),
            ],
            body: b"{}",
        },
    );
    let cp_resp = h2_send(&edge, gw.http_addr(), cp_req).await;
    assert_eq!(cp_resp.status(), StatusCode::OK);

    let send_body = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": "http://127.0.0.1:8085/root/orders",
        "MessageBody": "hello",
    }))
    .unwrap();
    let dp_req = signed_h2_request(
        gw.http_addr().port(),
        &ak,
        &sk,
        &SignedCall {
            method: Method::POST,
            path: "/",
            service: "sqs",
            region: "us-east-1",
            headers: &[
                ("x-amz-target", "AmazonSQS.SendMessage"),
                ("content-type", SQS_JSON_CONTENT_TYPE),
            ],
            body: &send_body,
        },
    );
    let dp_resp = h2_send(&edge, gw.http_addr(), dp_req).await;
    assert_eq!(dp_resp.status(), StatusCode::OK);

    let body = fetch_metrics(metrics_addr).await;
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"preauth\"} 2"),
        "missing/wrong preauth admitted counter:\n{body}"
    );
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"control\"} 1"),
        "missing/wrong CP admitted counter:\n{body}"
    );
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"data\"} 1"),
        "missing/wrong DP admitted counter:\n{body}"
    );

    gw.shutdown().await.unwrap();
}

#[tokio::test]
async fn live_cp_revocation_rejects_delete_queue_immediately_at_t0() {
    let backend: Arc<dyn SqsPort> = Arc::new(StubSqsBackend::default());
    let created_q = backend
        .create_queue(&CreateQueueReq {
            namespace: "root".into(),
            queue_name: "doomed-q".into(),
            attributes: Default::default(),
            tags: Default::default(),
        })
        .await
        .unwrap();

    let (admin, gw_auth, cookie, csrf, ak, sk) = make_shared_authorities().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(gw_auth)).unwrap());
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 1 << 20,
            max_inflight_body_bytes: 4 << 20,
            max_inflight_response_bytes: 4 << 20,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );

    // Warm gw_auth cache via ListQueues (CachedDataPlane).
    let warm = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("ListQueues", b"{}", &ak, &sk))
        .await;
    assert_eq!(warm.status(), StatusCode::OK);

    // Revoke key on admin WITHOUT syncing gw_auth.
    admin.revoke_static_key(&cookie, &csrf, &ak).await.unwrap();

    // At t = 0ms, DeleteQueue MUST fail immediately via LiveControlPlane!
    let del_body = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": created_q.queue_url,
    }))
    .unwrap();
    let del = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("DeleteQueue", &del_body, &ak, &sk))
        .await;
    assert_eq!(
        del.status(),
        StatusCode::FORBIDDEN,
        "revoked key must fail DeleteQueue at t=0ms"
    );
}
