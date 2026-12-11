//! Regression tests for `gamja-gw-rdb` `:8086` Data API pre-auth HTTP body budgets/deadlines
//! (`413`/`429`/`408` + zero permit/budget leak on timeout/cancel) and cross-caller IAM binding
//! on stateless transaction tokens (`403 AccessDeniedException`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "data_api_bounds_and_tx_iam/cluster.rs"]
mod cluster;
mod common;

use auth::{
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    sigv4::{SigV4Credentials, sha256_hex},
    sts::assume::AssumeRoleRequest,
};
use bytes::Bytes;
use common::{LiveRdbStack, mint_akia_key, send_rds_data_request};
use contracts::rdb::{
    RdbBatchExecuteResp, RdbBeginTxResp, RdbCopyOutResp, RdbError, RdbFuture, RdbIsolationLevel,
    RdbPort, RdbQueryResult, RdbRoleAuthInfo, RdbSessionContext, RdbTxId, RdbValue,
};
use gamja_gw_rdb::{
    auth::RdsDataVerifier,
    data_api::{
        DataApiOptions, RdsDataApiApp, StatelessTxToken,
        error::DataApiError,
        secret::{ResolvedDbSecret, SecretLookupCreds, SecretResolver},
        tx_token::encode_tx_token,
    },
};
use gateway_kit::{PlaneBudgetLimits, PlaneIsolation, PlaneIsolationLimits};
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use hyper::body::{Body, Frame, SizeHint};
use model::time::{format_amz_date, now_secs};
use serde_json::json;
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

struct NoopRdbPort;

impl RdbPort for NoopRdbPort {
    fn execute_statement_capped<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _params: &'a [RdbValue],
        _result_cap: Option<contracts::rdb::RdbResultCap>,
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
    test_data_api_app_with_max_active(
        16,
        max_body_bytes,
        max_inflight_body_bytes,
        body_read_timeout,
    )
}

fn test_data_api_app_with_max_active(
    max_active_requests: usize,
    max_body_bytes: usize,
    max_inflight_body_bytes: usize,
    body_read_timeout: Duration,
) -> Arc<RdsDataApiApp> {
    let plane = PlaneIsolation::new(PlaneIsolationLimits {
        preauth: PlaneBudgetLimits {
            max_concurrent: max_active_requests,
            rate_limit_rps: 0,
            burst: 0,
        },
        control: PlaneBudgetLimits {
            max_concurrent: max_active_requests,
            rate_limit_rps: 0,
            burst: 0,
        },
        data: PlaneBudgetLimits {
            max_concurrent: max_active_requests,
            rate_limit_rps: 0,
            burst: 0,
        },
        concurrency_retry_after_secs: 1,
    })
    .expect("valid plane limits");
    RdsDataApiApp::new(
        Arc::new(NoopRdbPort),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, None)),
        None,
        DataApiOptions {
            default_cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x33u8; 32]),
            plane,
            max_body_bytes,
            max_inflight_body_bytes,
            body_read_timeout,
            request_timeout: Duration::from_secs(5),
        },
    )
}

fn probe_admit_request() -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::POST)
        .uri("/UnknownRoute")
        .header(header::CONTENT_LENGTH, "2")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap()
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
    let app = test_data_api_app_with_max_active(1, 256, 256, Duration::from_millis(60));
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

    // The sole active-request permit (max_active_requests = 1) must be released immediately.
    let probe = Arc::clone(&app)
        .handle_http_body(probe_admit_request())
        .await;
    assert_eq!(
        probe.status(),
        StatusCode::NOT_FOUND,
        "subsequent request should be admitted past active_limit after timeout"
    );
}

#[tokio::test]
async fn data_api_releases_budget_immediately_on_request_cancellation() {
    let app = test_data_api_app_with_max_active(1, 256, 256, Duration::from_secs(5));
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

    // While the in-flight request holds the sole pre-auth permit, a concurrent request must be
    // rejected with 429 Too Many Requests and Retry-After.
    let rejected = Arc::clone(&app)
        .handle_http_body(probe_admit_request())
        .await;
    assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(rejected.headers().contains_key(header::RETRY_AFTER));

    task.abort();
    let _ = task.await;
    assert_eq!(app.body_budget().in_use(), 0);
    drop(tx);

    // Immediately after cancellation, the sole active-request permit must be released.
    let probe = Arc::clone(&app)
        .handle_http_body(probe_admit_request())
        .await;
    assert_eq!(
        probe.status(),
        StatusCode::NOT_FOUND,
        "subsequent request should be admitted past active_limit after cancellation"
    );
}

#[tokio::test]
async fn data_api_rejects_cross_caller_tx_token_with_403_access_denied() {
    let stack = LiveRdbStack::start().await;
    let resource_arn = "arn:aws:rds:us-east-1:000000000000:cluster:default";
    let secret_arn = "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/postgres";

    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
    let (alice_ak, alice_sk) = mint_akia_key(&stack.authority(), "rdb-tx-alice", policy).await;
    let (bob_ak, bob_sk) = mint_akia_key(&stack.authority(), "rdb-tx-bob", policy).await;

    // Caller A (alice) opens a transaction.
    let (st, _, begin_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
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
        &stack,
        stack.gw.data_api_addr(),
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
        &stack,
        stack.gw.data_api_addr(),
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
        &stack,
        stack.gw.data_api_addr(),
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
        &stack,
        stack.gw.data_api_addr(),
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
        &stack,
        stack.gw.data_api_addr(),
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
        &stack,
        stack.gw.data_api_addr(),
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

#[tokio::test]
async fn data_api_rejects_cross_sts_session_tx_token_sharing_credential_principal() {
    let stack = LiveRdbStack::start().await;
    let authority = stack.authority();
    let resource_arn = "arn:aws:rds:us-east-1:000000000000:cluster:default";
    let secret_arn = "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/postgres";

    let role_name = "rdb-tx-shared-sts-role";
    let role_arn = format!("arn:gamja:iam::root:role/{role_name}");
    let policy_name = "rdb-tx-shared-sts-pol";
    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
    let _ = authority.authz_store().upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    );
    authority
        .authz_store()
        .upsert_policy(
            &ActorAuthority::root(),
            UpsertPolicyInput {
                namespace: "root".into(),
                name: policy_name.into(),
                description: None,
                policy_json: policy.into(),
            },
        )
        .unwrap();
    let trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}"#;
    authority
        .authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: "root".into(),
                name: role_name.into(),
                description: None,
                trust_policy_json: trust.into(),
                attached_policies: vec![policy_name.into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    authority.authorizer().invalidate_cache();
    stack.sync_gw_authz();

    let caller_policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"{role_arn}"}}]}}"#
    );
    let (caller_ak, _) = mint_akia_key(&authority, "rdb-sts-caller", &caller_policy).await;
    let caller_session = authority
        .signing_session(&caller_ak)
        .await
        .unwrap()
        .unwrap();

    let assume_req = AssumeRoleRequest {
        role_arn: &role_arn,
        role_session_name: "shared-session",
        duration_seconds: Some(900),
        policy_json: None,
        external_id: None,
        tags: &[],
        transitive_tag_keys: &[],
        source_identity: None,
    };
    let sts_a = authority
        .assume_role_with_session(&caller_ak, &caller_session, assume_req)
        .await
        .unwrap();
    let sts_b = authority
        .assume_role_with_session(&caller_ak, &caller_session, assume_req)
        .await
        .unwrap();

    // Verify both STS sessions share the exact same credential.principal and namespace,
    // while carrying distinct authz principal userids.
    let sess_a = authority
        .signing_session(&sts_a.credentials.access_key_id)
        .await
        .unwrap()
        .unwrap();
    let sess_b = authority
        .signing_session(&sts_b.credentials.access_key_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sess_a.credential.principal, sess_b.credential.principal);
    assert_eq!(
        sess_a.authz_principal().unwrap().namespace(),
        sess_b.authz_principal().unwrap().namespace()
    );
    assert_ne!(
        sess_a.authz_principal().unwrap().userid(),
        sess_b.authz_principal().unwrap().userid()
    );

    let a_ak = sts_a.credentials.access_key_id;
    let a_sk = sts_a
        .credentials
        .secret_access_key
        .expose_secret()
        .to_owned();
    let a_tok = sts_a.credentials.session_token;
    let b_ak = sts_b.credentials.access_key_id;
    let b_sk = sts_b
        .credentials
        .secret_access_key
        .expose_secret()
        .to_owned();
    let b_tok = sts_b.credentials.session_token;

    // Session A opens a transaction.
    let (st, _, begin_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/BeginTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres"
        }),
        &a_ak,
        &a_sk,
        Some(&a_tok),
    )
    .await;
    assert_eq!(st, 200, "sts_a BeginTransaction failed: {begin_json}");
    let tx_id = begin_json["transactionId"].as_str().unwrap().to_owned();

    // Session B (same credential.principal + namespace, distinct STS session userid) must be denied.
    for (path, body) in [
        (
            "/Execute",
            json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "database": "postgres",
                "transactionId": tx_id,
                "sql": "SELECT 1"
            }),
        ),
        (
            "/BatchExecute",
            json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "database": "postgres",
                "transactionId": tx_id,
                "sql": "SELECT 1",
                "parameterSets": [[]]
            }),
        ),
        (
            "/CommitTransaction",
            json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "transactionId": tx_id
            }),
        ),
        (
            "/RollbackTransaction",
            json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "transactionId": tx_id
            }),
        ),
    ] {
        let (st, err_type, resp) = send_rds_data_request(
            &stack,
            stack.gw.data_api_addr(),
            path,
            &body,
            &b_ak,
            &b_sk,
            Some(&b_tok),
        )
        .await;
        assert_eq!(st, 403, "{path} should reject cross-STS session: {resp}");
        assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));
    }

    // Session A can still execute and commit its own transaction.
    let (st, _, exec_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": tx_id,
            "sql": "SELECT 1"
        }),
        &a_ak,
        &a_sk,
        Some(&a_tok),
    )
    .await;
    assert_eq!(st, 200, "sts_a Execute failed: {exec_json}");

    let (st, _, commit_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/CommitTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_id
        }),
        &a_ak,
        &a_sk,
        Some(&a_tok),
    )
    .await;
    assert_eq!(st, 200, "sts_a CommitTransaction failed: {commit_json}");

    stack.shutdown().await;
}

struct FailingSecretResolver {
    calls: AtomicUsize,
}

impl SecretResolver for FailingSecretResolver {
    fn resolve_db_secret<'a>(
        &'a self,
        secret_arn: &'a str,
        _creds: &'a SecretLookupCreds,
    ) -> Pin<
        Box<dyn Future<Output = std::result::Result<ResolvedDbSecret, DataApiError>> + Send + 'a>,
    > {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let err = if secret_arn.ends_with(":secret:missing") {
            DataApiError::not_found("secret does not exist")
        } else {
            DataApiError::bad_request("malformed secret payload")
        };
        Box::pin(async move { Err(err) })
    }
}

fn signed_data_api_request(
    path: &str,
    body_json: &serde_json::Value,
    access_key: &str,
    secret_key: &str,
) -> Request<Full<Bytes>> {
    let body = serde_json::to_vec(body_json).unwrap();
    let payload_hash = sha256_hex(&body);
    let host = "127.0.0.1:8086";
    let amz_date = format_amz_date(now_secs());
    let headers = [
        ("host", host),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date.as_str()),
    ];
    let auth_header = auth::sigv4::sign_v4(
        SigV4Credentials {
            access_key,
            secret_key,
            region: "us-east-1",
            service: "rds-data",
        },
        "POST",
        path,
        "",
        &headers,
        &amz_date,
        &payload_hash,
    );
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, body.len().to_string())
        .header("x-amz-date", amz_date)
        .header("x-amz-content-sha256", payload_hash)
        .header(header::AUTHORIZATION, auth_header)
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

#[tokio::test]
async fn data_api_checks_tx_token_ownership_before_secret_resolution() {
    let stack = LiveRdbStack::start().await;
    let authority = stack.authority();
    let resource_arn = "arn:aws:rds:us-east-1:000000000000:cluster:default";
    let missing_secret = "arn:aws:secretsmanager:us-east-1:000000000000:secret:missing";
    let malformed_secret = "arn:aws:secretsmanager:us-east-1:000000000000:secret:malformed";

    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
    let (alice_ak, alice_sk) = mint_akia_key(&authority, "rdb-order-alice", policy).await;
    let (bob_ak, bob_sk) = mint_akia_key(&authority, "rdb-order-bob", policy).await;
    authority.authorizer().record_security_sync();

    let alice_session = authority.signing_session(&alice_ak).await.unwrap().unwrap();
    let alice_uid = alice_session.authz_principal().unwrap().userid().to_owned();
    let alice_ns = alice_session
        .authz_principal()
        .unwrap()
        .namespace()
        .to_owned();

    let tx_key = [0x55u8; 32];
    let alice_tx = encode_tx_token(
        &tx_key,
        &StatelessTxToken {
            tx_id: RdbTxId(42),
            cluster: "default".into(),
            database: "postgres".into(),
            schema: "public".into(),
            user: "postgres".into(),
            node_hint: String::new(),
            caller_principal: alice_uid,
            caller_namespace: alice_ns,
        },
    )
    .unwrap();

    let resolver = Arc::new(FailingSecretResolver {
        calls: AtomicUsize::new(0),
    });
    let app = RdsDataApiApp::new(
        Arc::new(NoopRdbPort),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(authority))),
        Some(resolver.clone()),
        DataApiOptions {
            default_cluster: "default".into(),
            tx_token_key: Zeroizing::new(tx_key),
            plane: PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap(),
            max_body_bytes: 64 * 1024,
            max_inflight_body_bytes: 128 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );

    // Wrong caller (bob) presenting alice's token with missing (404) or malformed (400) secrets
    // must receive 403 AccessDeniedException on both /Execute and /BatchExecute, without
    // invoking the secret resolver.
    for (path, secret_arn, body) in [
        (
            "/Execute",
            missing_secret,
            json!({
                "resourceArn": resource_arn,
                "secretArn": missing_secret,
                "database": "postgres",
                "transactionId": alice_tx,
                "sql": "SELECT 1"
            }),
        ),
        (
            "/Execute",
            malformed_secret,
            json!({
                "resourceArn": resource_arn,
                "secretArn": malformed_secret,
                "database": "postgres",
                "transactionId": alice_tx,
                "sql": "SELECT 1"
            }),
        ),
        (
            "/BatchExecute",
            missing_secret,
            json!({
                "resourceArn": resource_arn,
                "secretArn": missing_secret,
                "database": "postgres",
                "transactionId": alice_tx,
                "sql": "SELECT 1",
                "parameterSets": [[]]
            }),
        ),
        (
            "/BatchExecute",
            malformed_secret,
            json!({
                "resourceArn": resource_arn,
                "secretArn": malformed_secret,
                "database": "postgres",
                "transactionId": alice_tx,
                "sql": "SELECT 1",
                "parameterSets": [[]]
            }),
        ),
    ] {
        let req = signed_data_api_request(path, &body, &bob_ak, &bob_sk);
        let resp = Arc::clone(&app).handle_http_body(req).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{path} with {secret_arn} must return 403 before secret resolution"
        );
        assert_eq!(
            resp.headers()
                .get("x-amzn-errortype")
                .and_then(|v| v.to_str().ok()),
            Some("AccessDeniedException")
        );
    }
    assert_eq!(
        resolver.calls.load(Ordering::SeqCst),
        0,
        "secret resolver must not be called when tx token ownership check fails"
    );

    // Control: token owner (alice) passes ownership check and reaches the secret resolver (404).
    let owner_req = signed_data_api_request(
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": missing_secret,
            "database": "postgres",
            "transactionId": alice_tx,
            "sql": "SELECT 1"
        }),
        &alice_ak,
        &alice_sk,
    );
    let owner_resp = Arc::clone(&app).handle_http_body(owner_req).await;
    assert_eq!(owner_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);

    stack.shutdown().await;
}
