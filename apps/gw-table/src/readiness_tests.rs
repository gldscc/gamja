use gateway_kit::http::{
    PeerRole,
    test_support::{SignedCall, readiness::assert_delayed_master_startup},
};
use http::{Method, StatusCode};
use model::Result;
use transport::MultiplexServices;

#[tokio::test]
async fn delayed_master_startup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    assert_delayed_master_startup(
        PeerRole::GatewayTable,
        dir.path(),
        MultiplexServices::default(),
        |binds| {
            let mut cfg = crate::TableGatewayConfig::default();
            binds.apply(&mut cfg.base);
            cfg.auth.public_origin = "http://127.0.0.1".into();
            cfg.auth.allow_insecure_loopback = true;
            crate::gateway::TableGatewayNode::start(cfg)
        },
        |gw, client| async move {
            let cp_resp = client
                .signed_request(&SignedCall {
                    method: Method::POST,
                    path: "/",
                    service: "dynamodb",
                    region: "us-east-1",
                    headers: &[
                        ("x-amz-target", "DynamoDB_20120810.ListTables"),
                        ("content-type", "application/x-amz-json-1.0"),
                    ],
                    body: b"{}",
                })
                .await;
            assert_ne!(cp_resp.status(), StatusCode::FORBIDDEN);
            assert_ne!(cp_resp.status(), StatusCode::TOO_MANY_REQUESTS);

            let dp_resp = client
                .signed_request(&SignedCall {
                    method: Method::POST,
                    path: "/",
                    service: "dynamodb",
                    region: "us-east-1",
                    headers: &[
                        ("x-amz-target", "DynamoDB_20120810.GetItem"),
                        ("content-type", "application/x-amz-json-1.0"),
                    ],
                    body: br#"{"TableName":"orders","Key":{"pk":{"S":"k1"}}}"#,
                })
                .await;
            assert_eq!(dp_resp.status(), StatusCode::BAD_REQUEST, "{dp_resp:?}");
            let body: serde_json::Value =
                serde_json::from_slice(dp_resp.body()).map_err(model::Error::backend)?;
            assert_eq!(
                body["__type"],
                crate::error::DynamoErrorCode::ResourceNotFoundException.wire_type()
            );

            client.assert_plane_admissions().await?;
            gw.shutdown().await
        },
    )
    .await
}
