//! gw-function over cluster HTTP/2 mTLS: the shared listener contract, and the async-invocation
//! SQS destination hop dialed through `ClusterHttpClient` as `PeerRole::GatewayFunction` against
//! the gw-sqs allowlist.

use crate::support::{
    ALLOWED_DEST_ARN, EVENT_INVOKE_FUNCTIONS, FUNCTIONS, Fixture, ROLE, assert_status,
};
use gateway_kit::http::PeerRole;
use gateway_kit::http::test_support::{SignedCall, assert_cluster_api_contract, signed_h2_request};
use http::{Method, StatusCode};
use serde_json::json;
use std::time::Duration;

#[tokio::test]
async fn cluster_h2_listener_contract() {
    let fixture = Fixture::start_clustered().await;
    let pki = fixture.cluster.clone().unwrap();
    let (ak, sk) = fixture.credentials();
    let addr = fixture.addr();
    let call = SignedCall {
        method: Method::GET,
        path: FUNCTIONS,
        service: "lambda",
        region: "us-east-1",
        headers: &[],
        body: b"",
    };
    assert_cluster_api_contract(
        &pki,
        addr,
        PeerRole::Edge,
        PeerRole::GatewayTable,
        || signed_h2_request(addr.port(), &ak, &sk, &call),
        |resp| resp.status() == StatusCode::OK,
    )
    .await;
}

#[tokio::test]
async fn async_destination_reaches_gw_sqs_over_cluster_mtls_as_gateway_function() {
    let fixture = Fixture::start_clustered().await;
    assert_status(
        &fixture
            .create(
                "async-mtls",
                ROLE,
                5,
                &[("index.js", "exports.handler = async (e) => ({ ok: e.n });")],
            )
            .await,
        StatusCode::CREATED,
    );
    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-mtls/event-invoke-config");
    let put = fixture
        .request(
            Method::PUT,
            &cfg_path,
            Some(json!({
                "MaximumRetryAttempts": 0,
                "DestinationConfig": { "OnSuccess": { "Destination": ALLOWED_DEST_ARN } }
            })),
            &[],
        )
        .await;
    assert_status(&put, StatusCode::OK);
    let invoke = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/async-mtls/invocations"),
            Some(json!({"n": 7})),
            &[("x-amz-invocation-type", "Event")],
        )
        .await;
    assert_status(&invoke, StatusCode::ACCEPTED);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while fixture.sqs_deliveries.lock().is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "no SQS delivery");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        fixture.sqs_deliveries.lock()[0].0,
        contracts::sqs::canonical_queue_arn(ALLOWED_DEST_ARN).unwrap()
    );
    let roles = fixture.sqs_peer_roles.lock().clone();
    assert!(!roles.is_empty());
    assert!(
        roles.iter().all(|r| *r == PeerRole::GatewayFunction),
        "{roles:?}"
    );
}
