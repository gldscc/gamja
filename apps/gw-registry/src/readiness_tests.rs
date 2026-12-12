use crate::{RegistryGatewayConfig, RegistryGatewayNode};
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
        PeerRole::GatewayRegistry,
        dir.path(),
        MultiplexServices::default(),
        |binds| {
            let mut cfg = RegistryGatewayConfig::default();
            binds.apply(&mut cfg.base);
            cfg.origin.public_origin = format!("http://localhost:{}", cfg.base.bind.port());
            cfg.origin.allow_insecure_loopback = true;
            RegistryGatewayNode::start(cfg)
        },
        |gw, client| async move {
            let reply = client
                .signed_request(&SignedCall {
                    method: Method::POST,
                    path: "/",
                    service: "ecr",
                    region: "us-east-1",
                    headers: &[
                        (
                            "x-amz-target",
                            "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken",
                        ),
                        ("content-type", "application/x-amz-json-1.1"),
                        ("x-forwarded-proto", "https"),
                    ],
                    body: b"{}",
                })
                .await;
            assert_eq!(reply.status(), StatusCode::OK, "{reply:?}");
            let body: serde_json::Value =
                serde_json::from_slice(reply.body()).map_err(model::Error::backend)?;
            assert!(body["authorizationData"][0]["authorizationToken"].is_string());
            gw.shutdown().await
        },
    )
    .await
}
