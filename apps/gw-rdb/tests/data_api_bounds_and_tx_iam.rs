//! Regression tests for `gamja-gw-rdb` `:8086` Data API pre-auth HTTP body budgets/deadlines
//! (`413`/`429`/`408` + zero permit/budget leak on timeout/cancel) and cross-caller IAM binding
//! on stateless transaction tokens (`403 AccessDeniedException`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use bytes::Bytes;
use common::{LiveRdbStack, mint_akia_key, send_rds_data_request};
use contracts::rdb::{
    RdbBatchExecuteResp, RdbBeginTxResp, RdbCopyOutResp, RdbError, RdbFuture, RdbIsolationLevel,
    RdbPort, RdbQueryResult, RdbRoleAuthInfo, RdbSessionContext, RdbTxId, RdbValue,
};
use gamja_gw_rdb::{
    auth::RdsDataVerifier,
    data_api::{DataApiOptions, RdsDataApiApp},
};
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use hyper::body::{Body, Frame, SizeHint};
use serde_json::json;
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

struct NoopRdbPort;

impl RdbPort for NoopRdbPort {
    fn execute_statement<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _params: &'a [RdbValue],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn batch_execute<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn begin_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn copy_in<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        _cluster: &'a str,
        _role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }
}

struct ChannelBody {
    rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, std::io::Error>>,
    hint: SizeHint,
}

impl ChannelBody {
    fn new(
        rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, std::io::Error>>,
        exact: Option<u64>,
    ) -> Self {
        let mut hint = SizeHint::new();
        if let Some(n) = exact {
            hint.set_exact(n);
        }
        Self { rx, hint }
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }

    fn size_hint(&self) -> SizeHint {
        self.hint
    }
}

fn test_data_api_app(
    max_body_bytes: usize,
    max_inflight_body_bytes: usize,
    body_read_timeout: Duration,
) -> Arc<RdsDataApiApp> {
    RdsDataApiApp::new(
        Arc::new(NoopRdbPort),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, None)),
        None,
        DataApiOptions {
            default_cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x33u8; 32]),
            max_active_requests: 16,
            max_body_bytes,
            max_inflight_body_bytes,
            body_read_timeout,
            request_timeout: Duration::from_secs(5),
        },
    )
}

#[tokio::test]
async fn data_api_rejects_oversize_content_length_with_413_and_zero_budget_use() {
    let app = test_data_api_app(64, 128, Duration::from_secs(2));
    let (_tx, rx) = mpsc::channel(1);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "1024")
        .body(ChannelBody::new(rx, Some(1024)))
        .unwrap();

    let resp = Arc::clone(&app).handle_http_body(req).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(app.body_budget().in_use(), 0);
}

#[tokio::test]
async fn data_api_enforces_shared_byte_budget_429_and_releases_on_drop() {
    let app = test_data_api_app(128, 128, Duration::from_secs(2));
    let lease = app.body_budget().try_reserve(100).expect("reserve 100");
    assert_eq!(app.body_budget().in_use(), 100);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "64")
        .body(Full::new(Bytes::from(vec![b'a'; 64])))
        .unwrap();
    let resp = Arc::clone(&app).handle_http_body(req).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(app.body_budget().in_use(), 100);

    drop(lease);
    assert_eq!(app.body_budget().in_use(), 0);
}

#[tokio::test]
async fn data_api_times_out_stalled_body_with_408_and_zero_budget_leak() {
    let app = test_data_api_app(256, 256, Duration::from_millis(60));
    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(Frame::data(Bytes::from_static(b"partial"))))
        .await
        .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "128")
        .body(ChannelBody::new(rx, Some(128)))
        .unwrap();

    let resp = Arc::clone(&app).handle_http_body(req).await;
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(app.body_budget().in_use(), 0);
    drop(tx);
}

#[tokio::test]
async fn data_api_releases_budget_immediately_on_request_cancellation() {
    let app = test_data_api_app(256, 256, Duration::from_secs(5));
    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(Frame::data(Bytes::from(vec![b'x'; 64]))))
        .await
        .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "128")
        .body(ChannelBody::new(rx, Some(128)))
        .unwrap();

    let app_task = Arc::clone(&app);
    let task = tokio::spawn(async move { app_task.handle_http_body(req).await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while app.body_budget().in_use() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("in-flight body should reserve budget");
    assert!(app.body_budget().in_use() > 0);

    task.abort();
    let _ = task.await;
    assert_eq!(app.body_budget().in_use(), 0);
    drop(tx);
}

#[tokio::test]
async fn data_api_rejects_cross_caller_tx_token_with_403_access_denied() {
    let stack = LiveRdbStack::start().await;
    let data_addr = stack.gw.data_api_addr();
    let resource_arn = "arn:aws:rds:us-east-1:000000000000:cluster:default";
    let secret_arn = "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/postgres";

    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
    let (alice_ak, alice_sk) = mint_akia_key(&stack.authority(), "rdb-tx-alice", policy).await;
    let (bob_ak, bob_sk) = mint_akia_key(&stack.authority(), "rdb-tx-bob", policy).await;

    // Caller A (alice) opens a transaction.
    let (st, _, begin_json) = send_rds_data_request(
        data_addr,
        "/BeginTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres"
        }),
        &alice_ak,
        &alice_sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "alice BeginTransaction failed: {begin_json}");
    let tx_id = begin_json["transactionId"].as_str().unwrap().to_owned();
    assert!(tx_id.starts_with("tx-"));

    // Caller B (bob) must be rejected with 403 AccessDeniedException on all tx operations.
    let (st, err_type, _) = send_rds_data_request(
        data_addr,
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": tx_id,
            "sql": "SELECT 1"
        }),
        &bob_ak,
        &bob_sk,
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

    let (st, err_type, _) = send_rds_data_request(
        data_addr,
        "/BatchExecute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": tx_id,
            "sql": "SELECT 1",
            "parameterSets": [[]]
        }),
        &bob_ak,
        &bob_sk,
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

    let (st, err_type, _) = send_rds_data_request(
        data_addr,
        "/CommitTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_id
        }),
        &bob_ak,
        &bob_sk,
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

    let (st, err_type, _) = send_rds_data_request(
        data_addr,
        "/RollbackTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_id
        }),
        &bob_ak,
        &bob_sk,
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

    // Caller A (alice) can still execute and commit her own transaction cleanly.
    let (st, _, exec_json) = send_rds_data_request(
        data_addr,
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": tx_id,
            "sql": "SELECT 1"
        }),
        &alice_ak,
        &alice_sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "alice Execute failed: {exec_json}");

    let (st, _, commit_json) = send_rds_data_request(
        data_addr,
        "/CommitTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_id
        }),
        &alice_ak,
        &alice_sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "alice CommitTransaction failed: {commit_json}");

    stack.shutdown().await;
}
