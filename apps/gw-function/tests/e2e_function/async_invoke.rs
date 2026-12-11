use crate::support::{
    ALLOWED_DEST_ARN, DENIED_DEST_ARN, EVENT_INVOKE_FUNCTIONS, FUNCTIONS, Fixture, PassRole, ROLE,
    assert_status, json_body,
};
use function::record::AsyncInvocationEnvelope;
use http::{Method, StatusCode};
use serde_json::{Value, json};
use std::time::Duration;

async fn wait_for<F>(timeout: Duration, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for async condition after {timeout:?}");
}

#[tokio::test]
async fn async_event_invocation_runs_v8_and_delivers_on_success_sqs_destination() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "async-ok",
                ROLE,
                5,
                &[(
                    "index.js",
                    "exports.handler = async (e) => ({ doubled: e.n * 2 });",
                )],
            )
            .await,
        StatusCode::CREATED,
    );

    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-ok/event-invoke-config");
    let put = fixture
        .request(
            Method::PUT,
            &cfg_path,
            Some(json!({
                "MaximumRetryAttempts": 1,
                "MaximumEventAgeInSeconds": 300,
                "DestinationConfig": {
                    "OnSuccess": { "Destination": ALLOWED_DEST_ARN }
                }
            })),
            &[],
        )
        .await;
    assert_status(&put, StatusCode::OK);
    assert_eq!(json_body(&put)["MaximumRetryAttempts"], 1);

    let invoke_path = format!("{FUNCTIONS}/async-ok/invocations");
    let resp = fixture
        .request(
            Method::POST,
            &invoke_path,
            Some(json!({"n": 21})),
            &[
                ("x-amz-invocation-type", "Event"),
                ("x-amz-log-type", "Tail"),
            ],
        )
        .await;
    assert_status(&resp, StatusCode::ACCEPTED);
    assert!(resp.body.is_empty());
    assert!(resp.headers.get("x-amzn-requestid").is_some());
    assert!(resp.headers.get("x-amz-log-result").is_none());

    wait_for(Duration::from_secs(10), || {
        !fixture.sqs_deliveries.lock().is_empty()
    })
    .await;
    let deliveries = fixture.sqs_deliveries.lock().clone();
    assert_eq!(deliveries.len(), 1);
    let (arn, record) = &deliveries[0];
    assert_eq!(
        arn.as_str(),
        contracts::sqs::canonical_queue_arn(ALLOWED_DEST_ARN).unwrap()
    );
    assert_eq!(record["version"], "1.0");
    assert_eq!(record["requestContext"]["condition"], "Success");
    assert_eq!(record["requestContext"]["approximateInvokeCount"], 1);
    assert_eq!(record["requestPayload"], json!({"n": 21}));
    assert_eq!(record["responseContext"]["statusCode"], 200);
    assert_eq!(record["responseContext"]["executedVersion"], "$LATEST");
    assert!(record["responseContext"].get("functionError").is_none());
    assert_eq!(record["responsePayload"], json!({"doubled": 42}));
}

#[tokio::test]
async fn async_retry_exhaustion_delivers_on_failure_sqs_destination() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "async-fail",
                ROLE,
                5,
                &[(
                    "index.js",
                    "exports.handler = () => { throw new Error('boom'); };",
                )],
            )
            .await,
        StatusCode::CREATED,
    );

    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-fail/event-invoke-config");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &cfg_path,
                Some(json!({
                    "MaximumRetryAttempts": 1,
                    "DestinationConfig": {
                        "OnFailure": { "Destination": ALLOWED_DEST_ARN }
                    }
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    let invoke_path = format!("{FUNCTIONS}/async-fail/invocations");
    assert_status(
        &fixture
            .request(
                Method::POST,
                &invoke_path,
                Some(json!({"job": "x"})),
                &[("x-amz-invocation-type", "Event")],
            )
            .await,
        StatusCode::ACCEPTED,
    );

    wait_for(Duration::from_secs(10), || {
        !fixture.sqs_deliveries.lock().is_empty()
    })
    .await;
    let (arn, record) = fixture.sqs_deliveries.lock()[0].clone();
    assert_eq!(
        arn.as_str(),
        contracts::sqs::canonical_queue_arn(ALLOWED_DEST_ARN).unwrap()
    );
    assert_eq!(record["requestContext"]["condition"], "RetriesExhausted");
    assert_eq!(record["requestContext"]["approximateInvokeCount"], 2);
    assert_eq!(record["responseContext"]["functionError"], "Unhandled");
    assert_eq!(record["responsePayload"]["errorMessage"], "boom");
}

#[tokio::test]
async fn async_event_age_exceeded_skips_invocation_and_dispatches_on_failure() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "async-expired",
                ROLE,
                5,
                &[("index.js", "exports.handler = () => ({ ran: true });")],
            )
            .await,
        StatusCode::CREATED,
    );

    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-expired/event-invoke-config");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &cfg_path,
                Some(json!({
                    "MaximumRetryAttempts": 2,
                    "MaximumEventAgeInSeconds": 60,
                    "DestinationConfig": {
                        "OnFailure": { "Destination": ALLOWED_DEST_ARN }
                    }
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    fixture
        .async_queue
        .enqueue(AsyncInvocationEnvelope {
            request_id: "expired-req-1".into(),
            namespace: "root".into(),
            function_name: "async-expired".into(),
            qualifier: None,
            payload: r#"{"stale":true}"#.into(),
            enqueued_at_ms: model::time::now_ms().saturating_sub(120_000),
            attempt: 0,
        })
        .await
        .unwrap();

    wait_for(Duration::from_secs(10), || {
        !fixture.sqs_deliveries.lock().is_empty()
    })
    .await;
    let (arn, record) = fixture.sqs_deliveries.lock()[0].clone();
    assert_eq!(
        arn.as_str(),
        contracts::sqs::canonical_queue_arn(ALLOWED_DEST_ARN).unwrap()
    );
    assert_eq!(record["requestContext"]["requestId"], "expired-req-1");
    assert_eq!(record["requestContext"]["condition"], "EventAgeExceeded");
    assert_eq!(record["requestContext"]["approximateInvokeCount"], 0);
    assert_eq!(record["responsePayload"], Value::Null);
}

#[tokio::test]
async fn async_destination_dispatch_enforces_execution_role_sqs_iam() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "async-denied-dest",
                ROLE,
                5,
                &[("index.js", "exports.handler = () => ({ ok: true });")],
            )
            .await,
        StatusCode::CREATED,
    );

    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-denied-dest/event-invoke-config");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &cfg_path,
                Some(json!({
                    "DestinationConfig": {
                        "OnSuccess": { "Destination": DENIED_DEST_ARN }
                    }
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    let invoke_path = format!("{FUNCTIONS}/async-denied-dest/invocations");
    assert_status(
        &fixture
            .request(
                Method::POST,
                &invoke_path,
                Some(json!({})),
                &[("x-amz-invocation-type", "Event")],
            )
            .await,
        StatusCode::ACCEPTED,
    );

    wait_for(Duration::from_secs(10), || {
        !fixture.sqs_denied.lock().is_empty()
    })
    .await;
    assert_eq!(
        fixture.sqs_denied.lock().as_slice(),
        &[contracts::sqs::canonical_queue_arn(DENIED_DEST_ARN).unwrap()]
    );
    assert!(fixture.sqs_deliveries.lock().is_empty());
}

#[tokio::test]
async fn async_worker_pool_drains_in_flight_invocation_on_shutdown() {
    let mut fixture = Fixture::start(PassRole::Lambda).await;
    let started = std::sync::Arc::new(tokio::sync::Notify::new());
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    *fixture.s3_gate.lock() = Some((started.clone(), release.clone()));

    assert_status(
        &fixture
            .create(
                "async-drain",
                ROLE,
                5,
                &[(
                    "index.js",
                    r#"exports.handler = async () => {
                        const r = await gamja.fetchInternal("s3", "/allowed-bucket/drain-gate");
                        return { drained: true, status: r.status };
                    };"#,
                )],
            )
            .await,
        StatusCode::CREATED,
    );

    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-drain/event-invoke-config");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &cfg_path,
                Some(json!({
                    "DestinationConfig": {
                        "OnSuccess": { "Destination": ALLOWED_DEST_ARN }
                    }
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    let invoke_path = format!("{FUNCTIONS}/async-drain/invocations");
    assert_status(
        &fixture
            .request(
                Method::POST,
                &invoke_path,
                Some(json!({})),
                &[("x-amz-invocation-type", "Event")],
            )
            .await,
        StatusCode::ACCEPTED,
    );

    // Deterministically wait until the V8 invocation is actively executing in-flight.
    tokio::time::timeout(Duration::from_secs(10), started.notified())
        .await
        .expect("timed out waiting for in-flight async invocation to start");

    let workers = fixture.take_workers().expect("workers running");
    let shutdown_task = tokio::spawn(workers.shutdown(Duration::from_secs(5)));
    tokio::task::yield_now().await;
    assert!(
        !shutdown_task.is_finished(),
        "shutdown returned before in-flight async invocation completed"
    );

    release.notify_one();
    shutdown_task.await.unwrap();

    let deliveries = fixture.sqs_deliveries.lock().clone();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(
        deliveries[0].1["responsePayload"],
        json!({"drained": true, "status": 200})
    );
}
