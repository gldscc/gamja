//! Deterministic regression tests for pre-admission aggregate body-byte budgeting and RAII
//! reservation lifetimes in `gamja-gw-table`.

use super::{GatewayApp, GatewayLimits, serve_http};
use crate::{
    admission::TableAdmissionController,
    auth_sigv4::{SigV4Credentials, sha256_hex, sign_v4},
    error::DynamoError,
    mapper::TableControlPlane,
    test_support::{MapCluster, StubPort, format_amz_date, make_auth_verifier, make_verifier},
};
use bytes::Bytes;
use http::{Request, StatusCode, header};
use hyper::body::{Body, Frame, SizeHint};
use parking_lot::{Condvar, Mutex};
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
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

struct BlockingControlPlane {
    inner: Arc<MapCluster<StubPort>>,
    entered: Arc<tokio::sync::Notify>,
    entered_flag: AtomicBool,
    release: Arc<(Mutex<bool>, Condvar)>,
    block_next: AtomicBool,
}

impl BlockingControlPlane {
    fn new(inner: Arc<MapCluster<StubPort>>) -> Self {
        Self {
            inner,
            entered: Arc::new(tokio::sync::Notify::new()),
            entered_flag: AtomicBool::new(false),
            release: Arc::new((Mutex::new(false), Condvar::new())),
            block_next: AtomicBool::new(true),
        }
    }

    fn reset_gate(&self, block: bool) {
        self.block_next.store(block, Ordering::Release);
        self.entered_flag.store(false, Ordering::Release);
        if block {
            *self.release.0.lock() = false;
        }
    }

    async fn wait_until_entered(&self) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !self.entered_flag.load(Ordering::Acquire) {
                self.entered.notified().await;
            }
        })
        .await
        .expect("timed out waiting for BlockingControlPlane::list_tables to enter dispatch");
    }

    fn release_dispatch(&self) {
        let (lock, cv) = &*self.release;
        *lock.lock() = true;
        cv.notify_all();
    }
}

impl TableControlPlane for BlockingControlPlane {
    fn region(&self) -> &str {
        "us-east-1"
    }
    fn update_table_schema(
        &self,
        _: &str,
        _: &contracts::table::TableSchemaUpdate,
    ) -> Result<DescribeTableReply, DynamoError> {
        Err(DynamoError::validation("unexpected test schema update"))
    }

    fn create_table(&self, req: &CreateTableRequest) -> Result<CreateTableReply, DynamoError> {
        self.inner.create_table(req)
    }

    fn describe_table(&self, table_name: &str) -> Result<DescribeTableReply, DynamoError> {
        self.inner.describe_table(table_name)
    }

    fn list_tables(&self, req: &ListTablesRequest) -> Result<ListTablesReply, DynamoError> {
        if self.block_next.load(Ordering::Acquire) {
            self.entered_flag.store(true, Ordering::Release);
            self.entered.notify_waiters();
            let (lock, cv) = &*self.release;
            let mut released = lock.lock();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !*released {
                if cv.wait_until(&mut released, deadline).timed_out() {
                    break;
                }
            }
        }
        self.inner.list_tables(req)
    }

    fn delete_table(&self, table_name: &str) -> Result<DeleteTableReply, DynamoError> {
        self.inner.delete_table(table_name)
    }
}

async fn wait_for_budget(adm: &TableAdmissionController, predicate: impl Fn(usize) -> bool) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !predicate(adm.inflight_body_bytes()) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("timed out waiting for expected inflight body bytes");
}

fn signed_list_tables_request(
    ak: &str,
    sk: &str,
    body_bytes: Vec<u8>,
) -> Request<http_body_util::Full<Bytes>> {
    let amz_date = format_amz_date(model::time::now_secs());
    let target = "DynamoDB_20120810.ListTables";
    let authz = sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "dynamodb",
        },
        "POST",
        "/",
        "127.0.0.1",
        &amz_date,
        Some(target),
        &body_bytes,
    );
    let payload_hash = sha256_hex(&body_bytes);
    Request::builder()
        .method("POST")
        .uri("/")
        .header(header::HOST, "127.0.0.1")
        .header(header::CONTENT_LENGTH, body_bytes.len().to_string())
        .header(contracts::headers::amz::DATE, amz_date)
        .header(contracts::headers::amz::CONTENT_SHA256, payload_hash)
        .header(contracts::headers::amz::TARGET, target)
        .header(header::AUTHORIZATION, authz)
        .body(http_body_util::Full::new(Bytes::from(body_bytes)))
        .unwrap()
}

fn padded_json_body(target_len: usize) -> Vec<u8> {
    let prefix = b"{";
    let suffix = b"\"Limit\":10}";
    let pad = target_len.saturating_sub(prefix.len() + suffix.len());
    let mut out = Vec::with_capacity(prefix.len() + pad + suffix.len());
    out.extend_from_slice(prefix);
    out.extend(std::iter::repeat_n(b' ', pad));
    out.extend_from_slice(suffix);
    out
}

#[tokio::test]
async fn concurrent_known_length_requests_exhaust_budget_before_buffering() {
    let backend = MapCluster::<StubPort>::empty();
    let adm = Arc::new(TableAdmissionController::new(2048, 0, 0, 5).unwrap());
    let mut plane_limits = gateway_kit::PlaneIsolationLimits::default_for_max_active(4);
    plane_limits.control.max_concurrent = 1;
    let plane = gateway_kit::PlaneIsolation::new(plane_limits).unwrap();
    let app = GatewayApp::new(
        backend.clone(),
        backend.clone(),
        backend,
        Arc::clone(&adm),
        Arc::clone(&plane),
        make_verifier(false, None),
        GatewayLimits::new(1536, Duration::from_secs(5)),
    );

    // Request 1 declares Content-Length: 1500 and stalls before sending any payload frames.
    // The aggregate budget must reserve all 1500 bytes upfront before buffering.
    let (tx1, body1) = ControlledBody::channel(Some(1500));
    let req1 = Request::builder()
        .method("POST")
        .uri("/")
        .header(header::CONTENT_LENGTH, "1500")
        .body(body1)
        .unwrap();
    let app1 = Arc::clone(&app);
    let h1 = tokio::spawn(async move { app1.handle_http_body(req1).await });

    wait_for_budget(&adm, |used| used == 1500).await;
    assert_eq!(plane.snapshot().preauth.inflight, 1);

    // Request 2 declares Content-Length: 1500 (1500 + 1500 > 2048). It must fail immediately
    // with 429 before buffering any bytes, leaving the aggregate reservation at 1500.
    let (_tx2, body2) = ControlledBody::channel(Some(1500));
    let req2 = Request::builder()
        .method("POST")
        .uri("/")
        .header(header::CONTENT_LENGTH, "1500")
        .body(body2)
        .unwrap();
    let resp2 = Arc::clone(&app).handle_http_body(req2).await;
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(adm.inflight_body_bytes(), 1500);
    assert_eq!(plane.snapshot().preauth.inflight, 1);

    // Complete request 1 and confirm deterministic release.
    tx1.send(Bytes::from(padded_json_body(1500))).unwrap();
    drop(tx1);
    let _resp1 = h1.await.unwrap();
    assert_eq!(adm.inflight_body_bytes(), 0);
    assert_eq!(plane.snapshot().preauth.inflight, 0);

    // Follow-up request with 1500-byte body now passes budget reservation.
    let (tx3, body3) = ControlledBody::channel(Some(1500));
    tx3.send(Bytes::from(padded_json_body(1500))).unwrap();
    drop(tx3);
    let req3 = Request::builder()
        .method("POST")
        .uri("/")
        .header(header::CONTENT_LENGTH, "1500")
        .body(body3)
        .unwrap();
    let resp3 = Arc::clone(&app).handle_http_body(req3).await;
    assert_ne!(resp3.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(adm.inflight_body_bytes(), 0);
}

#[tokio::test]
async fn concurrent_chunked_streaming_requests_exhaust_budget_mid_stream() {
    let backend = MapCluster::<StubPort>::empty();
    let adm = Arc::new(TableAdmissionController::new(1024, 0, 0, 5).unwrap());
    let mut plane_limits = gateway_kit::PlaneIsolationLimits::default_for_max_active(4);
    plane_limits.control.max_concurrent = 1;
    let plane = gateway_kit::PlaneIsolation::new(plane_limits).unwrap();
    let app = GatewayApp::new(
        backend.clone(),
        backend.clone(),
        backend,
        Arc::clone(&adm),
        Arc::clone(&plane),
        make_verifier(false, None),
        GatewayLimits::new(1024, Duration::from_secs(5)),
    );

    // Stream 1 (unknown length) sends 600 bytes and pauses.
    let (tx1, body1) = ControlledBody::channel(None);
    let req1 = Request::builder()
        .method("POST")
        .uri("/")
        .body(body1)
        .unwrap();
    let app1 = Arc::clone(&app);
    let h1 = tokio::spawn(async move { app1.handle_http_body(req1).await });

    tx1.send(Bytes::from(vec![b' '; 600])).unwrap();
    wait_for_budget(&adm, |used| used >= 600).await;
    let after_req1 = adm.inflight_body_bytes();
    assert!(
        (600..=1024).contains(&after_req1),
        "unexpected reservation: {after_req1}"
    );

    // Stream 2 (unknown length) sends 300 bytes (fits), then 300 more bytes (exceeds 1024).
    let (tx2, body2) = ControlledBody::channel(None);
    let req2 = Request::builder()
        .method("POST")
        .uri("/")
        .body(body2)
        .unwrap();
    let app2 = Arc::clone(&app);
    let h2 = tokio::spawn(async move { app2.handle_http_body(req2).await });

    tx2.send(Bytes::from(vec![b' '; 300])).unwrap();
    wait_for_budget(&adm, |used| used >= after_req1 + 300).await;
    assert!(adm.inflight_body_bytes() <= 1024);

    // Second chunk pushes aggregate above 1024 -> must fail mid-stream with 429 and release
    // stream 2's partial reservation immediately.
    tx2.send(Bytes::from(vec![b' '; 300])).unwrap();
    let resp2 = tokio::time::timeout(Duration::from_secs(2), h2)
        .await
        .expect("chunked request did not fail fast on budget exhaustion")
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(adm.inflight_body_bytes(), after_req1);

    // Finish stream 1 -> all bytes released.
    drop(tx1);
    let _ = h1.await.unwrap();
    assert_eq!(adm.inflight_body_bytes(), 0);
    assert_eq!(plane.snapshot().preauth.inflight, 0);
}

#[tokio::test]
async fn chunked_http1_tcp_requests_respect_aggregate_budget() {
    let backend = MapCluster::<StubPort>::empty();
    let adm = Arc::new(TableAdmissionController::new(1024, 0, 0, 5).unwrap());
    let mut plane_limits = gateway_kit::PlaneIsolationLimits::default_for_max_active(4);
    plane_limits.control.max_concurrent = 1;
    let plane = gateway_kit::PlaneIsolation::new(plane_limits).unwrap();
    let app = GatewayApp::new(
        backend.clone(),
        backend.clone(),
        backend,
        Arc::clone(&adm),
        Arc::clone(&plane),
        make_verifier(false, None),
        GatewayLimits::new(1024, Duration::from_secs(5)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(serve_http(
        listener,
        None,
        app,
        8,
        Duration::from_secs(5),
        stop_rx,
    ));

    // Client 1 opens a chunked POST and sends a 700-byte chunk without terminating.
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let chunk1 = "a".repeat(700);
    c1.write_all(
        format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{chunk1}\r\n",
            chunk1.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    wait_for_budget(&adm, |used| used >= 700).await;

    // Client 2 opens a chunked POST and sends a 512-byte chunk (700 + 512 > 1024) -> 429.
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    let chunk2 = "b".repeat(512);
    c2.write_all(
        format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{chunk2}\r\n0\r\n\r\n",
            chunk2.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp2 = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), c2.read_to_end(&mut resp2)).await;
    let text2 = String::from_utf8_lossy(&resp2);
    assert!(
        text2.starts_with("HTTP/1.1 429"),
        "expected HTTP 429 on chunked budget exhaustion, got: {text2}"
    );
    assert!(adm.inflight_body_bytes() <= 1024);

    // Drop client 1 mid-stream -> reservation must release back to 0.
    drop(c1);
    wait_for_budget(&adm, |used| used == 0).await;
    assert_eq!(plane.snapshot().preauth.inflight, 0);

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn reservation_held_across_parse_authz_and_dispatch_released_on_success_error_and_cancel() {
    let inner = MapCluster::<StubPort>::empty();
    let control = Arc::new(BlockingControlPlane::new(Arc::clone(&inner)));
    let (verifier, ak, sk) = make_auth_verifier(None).await;
    let adm = Arc::new(TableAdmissionController::new(1024, 0, 0, 5).unwrap());
    let mut plane_limits = gateway_kit::PlaneIsolationLimits::default_for_max_active(4);
    plane_limits.control.max_concurrent = 1;
    let plane = gateway_kit::PlaneIsolation::new(plane_limits).unwrap();
    let app = GatewayApp::new(
        Arc::clone(&control) as _,
        Arc::clone(&inner) as _,
        inner,
        Arc::clone(&adm),
        Arc::clone(&plane),
        verifier,
        GatewayLimits::new(1024, Duration::from_secs(5)),
    );

    // 1. Success path: reservation must stay held while inside blocking dispatch (after parse & authz).
    let body = padded_json_body(640);
    let req = signed_list_tables_request(&ak, &sk, body);
    let app1 = Arc::clone(&app);
    let h1 = tokio::spawn(async move { app1.handle_http_body(req).await });

    control.wait_until_entered().await;
    assert_eq!(adm.inflight_body_bytes(), 640);
    assert_eq!(plane.snapshot().preauth.inflight, 0);
    assert_eq!(plane.snapshot().control.inflight, 1);

    // While request 1 is in dispatch, a concurrent 512-byte request exceeds 1024 -> 429.
    let overflow = signed_list_tables_request(&ak, &sk, padded_json_body(512));
    let overflow_resp = Arc::clone(&app).handle_http_body(overflow).await;
    assert_eq!(overflow_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(adm.inflight_body_bytes(), 640);

    control.release_dispatch();
    let ok_resp = h1.await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(adm.inflight_body_bytes(), 0);
    assert_eq!(plane.snapshot().control.inflight, 0);

    // 2. Error path (invalid JSON after body collection): reservation must release cleanly.
    let bad_req = Request::builder()
        .method("POST")
        .uri("/")
        .header(header::CONTENT_LENGTH, "512")
        .header(
            contracts::headers::amz::TARGET,
            "DynamoDB_20120810.ListTables",
        )
        .body(http_body_util::Full::new(Bytes::from(vec![b'x'; 512])))
        .unwrap();
    let err_resp = Arc::clone(&app).handle_http_body(bad_req).await;
    assert_eq!(err_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(adm.inflight_body_bytes(), 0);
    assert_eq!(plane.snapshot().preauth.inflight, 0);

    // 3a. Cancellation mid-stream: aborting the handler releases reserved bytes immediately.
    let (_tx_cancel, body_cancel) = ControlledBody::channel(Some(800));
    let cancel_req = Request::builder()
        .method("POST")
        .uri("/")
        .header(header::CONTENT_LENGTH, "800")
        .body(body_cancel)
        .unwrap();
    let app_cancel = Arc::clone(&app);
    let h_cancel = tokio::spawn(async move { app_cancel.handle_http_body(cancel_req).await });
    wait_for_budget(&adm, |used| used == 800).await;
    h_cancel.abort();
    let _ = h_cancel.await;
    assert_eq!(adm.inflight_body_bytes(), 0);
    assert_eq!(plane.snapshot().preauth.inflight, 0);

    // 3b. Cancellation mid-dispatch: dropping the handler future while blocked in dispatch
    // releases the byte budget, but keeps the post-auth plane permit held until the blocking
    // worker exits so a subsequent same-plane request cannot exceed concurrency limits.
    control.reset_gate(true);
    let req_mid = signed_list_tables_request(&ak, &sk, padded_json_body(700));
    let app_mid = Arc::clone(&app);
    let h_mid = tokio::spawn(async move { app_mid.handle_http_body(req_mid).await });
    control.wait_until_entered().await;
    assert_eq!(adm.inflight_body_bytes(), 700);
    h_mid.abort();
    let _ = h_mid.await;
    assert_eq!(adm.inflight_body_bytes(), 0);
    assert_eq!(plane.snapshot().control.inflight, 1);

    let blocked_same_plane = signed_list_tables_request(&ak, &sk, padded_json_body(128));
    let blocked_resp = Arc::clone(&app).handle_http_body(blocked_same_plane).await;
    assert_eq!(blocked_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(plane.snapshot().control.inflight, 1);

    control.release_dispatch();
    tokio::time::timeout(Duration::from_secs(2), async {
        while plane.snapshot().control.inflight != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Subsequent full-budget request succeeds cleanly once the blocking worker exits.
    control.reset_gate(false);
    let final_req = signed_list_tables_request(&ak, &sk, padded_json_body(900));
    let final_resp = Arc::clone(&app).handle_http_body(final_req).await;
    assert_eq!(final_resp.status(), StatusCode::OK);
    assert_eq!(adm.inflight_body_bytes(), 0);
    assert_eq!(plane.snapshot().control.inflight, 0);

    // 3c. Drain waits for an already-started blocking worker after handler cancellation.
    control.reset_gate(true);
    let req_drain = signed_list_tables_request(&ak, &sk, padded_json_body(256));
    let app_drain = Arc::clone(&app);
    let h_drain = tokio::spawn(async move { app_drain.handle_http_body(req_drain).await });
    control.wait_until_entered().await;
    h_drain.abort();
    let _ = h_drain.await;
    assert_eq!(plane.snapshot().control.inflight, 1);

    let drain_plane = Arc::clone(&plane);
    let mut drain_task = tokio::spawn(async move { drain_plane.drain().await });
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut drain_task)
            .await
            .is_err(),
        "plane drain must wait while cancelled blocking worker is still running"
    );
    control.release_dispatch();
    tokio::time::timeout(Duration::from_secs(2), drain_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(plane.snapshot().control.inflight, 0);
}

#[tokio::test]
async fn active_request_slot_rejects_excess_concurrency_before_body_reservation() {
    let backend = MapCluster::<StubPort>::empty();
    let adm = Arc::new(TableAdmissionController::new(4096, 0, 0, 5).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(1),
    )
    .unwrap();
    let app = GatewayApp::new(
        backend.clone(),
        backend.clone(),
        backend,
        Arc::clone(&adm),
        Arc::clone(&plane),
        make_verifier(false, None),
        GatewayLimits::new(2048, Duration::from_secs(5)),
    );

    let (_tx1, body1) = ControlledBody::channel(Some(512));
    let req1 = Request::builder()
        .method("POST")
        .uri("/")
        .header(header::CONTENT_LENGTH, "512")
        .body(body1)
        .unwrap();
    let app1 = Arc::clone(&app);
    let h1 = tokio::spawn(async move { app1.handle_http_body(req1).await });
    wait_for_budget(&adm, |used| used == 512).await;
    assert_eq!(plane.snapshot().preauth.inflight, 1);

    // Second request is rejected by the pre-auth gate (429 + Retry-After) before reserving body bytes.
    let (_tx2, body2) = ControlledBody::channel(Some(512));
    let req2 = Request::builder()
        .method("POST")
        .uri("/")
        .header(header::CONTENT_LENGTH, "512")
        .body(body2)
        .unwrap();
    let resp2 = Arc::clone(&app).handle_http_body(req2).await;
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp2.headers().contains_key(header::RETRY_AFTER));
    assert_eq!(adm.inflight_body_bytes(), 512);

    h1.abort();
    let _ = h1.await;
    assert_eq!(adm.inflight_body_bytes(), 0);
    assert_eq!(plane.snapshot().preauth.inflight, 0);
}
