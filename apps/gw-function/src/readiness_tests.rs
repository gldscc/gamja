use bytes::Bytes;
use contracts::sqs::{CreateQueueResp, ReceiveMessageResp, SqsRpcResponse, encode_rpc_response};
use gateway_kit::http::{
    PeerRole,
    test_support::{SignedCall, readiness::assert_delayed_master_startup},
};
use http::{Method, StatusCode};
use model::Result;
use std::sync::Arc;
use transport::MultiplexServices;
use transport::{
    CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute,
    MultiplexRouter, QosTier, RpcServiceExtension,
};
const FUNCTIONS: &str = "/2015-03-31/functions";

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
        "startup-function-sqs-metrics-test"
    }

    fn register(&self, router: &mut MultiplexRouter) -> model::Result<()> {
        let create_bytes = encode_rpc_response(&SqsRpcResponse::CreateQueue(CreateQueueResp {
            queue_url: "http://127.0.0.1:8085/_gamja/function-async".into(),
            queue_arn: "arn:aws:sqs:us-east-1:_gamja:function-async".into(),
        }))?;
        let recv_bytes =
            encode_rpc_response(&SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
                messages: vec![],
            }))?;
        for (path, bytes) in [
            ("/v1/sqs/create_queue", create_bytes),
            ("/v1/sqs/receive_message", recv_bytes),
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

#[tokio::test]
async fn delayed_master_startup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    assert_delayed_master_startup(
        PeerRole::GatewayFunction,
        dir.path(),
        MultiplexServices::default().with_extension(&StartupSqsExtension)?,
        |binds| {
            let mut cfg = crate::FunctionGatewayConfig::default();
            binds.apply(&mut cfg.base);
            cfg.auth.public_origin = "http://127.0.0.1".into();
            cfg.auth.allow_insecure_loopback = true;
            cfg.runtime.max_isolates = 1;
            cfg.runtime.max_async_workers = 1;
            crate::gateway::FunctionGatewayNode::start(cfg)
        },
        |gw, client| async move {
            let cp_resp = client
                .signed_request(&SignedCall {
                    method: Method::GET,
                    path: FUNCTIONS,
                    service: "lambda",
                    region: "us-east-1",
                    headers: &[],
                    body: b"",
                })
                .await;
            assert_eq!(cp_resp.status(), StatusCode::OK);

            let _dp_resp = client
                .signed_request(&SignedCall {
                    method: Method::POST,
                    path: "/2015-03-31/functions/nonexistent/invocations",
                    service: "lambda",
                    region: "us-east-1",
                    headers: &[("content-type", "application/json")],
                    body: b"{}",
                })
                .await;

            client.assert_plane_admissions().await?;
            gw.shutdown().await
        },
    )
    .await
}
