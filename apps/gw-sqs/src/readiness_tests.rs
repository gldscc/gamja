use crate::error::SQS_JSON_CONTENT_TYPE;
use bytes::Bytes;
use contracts::sqs::{
    ListQueuesResp, QueueAuthzInfo, SendMessageResp, SqsRpcResponse, encode_rpc_response,
};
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

#[tokio::test]
async fn delayed_master_startup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    assert_delayed_master_startup(
        PeerRole::GatewaySqs,
        dir.path(),
        MultiplexServices::default().with_extension(&StartupSqsExtension)?,
        |binds| {
            let mut cfg = crate::SqsGatewayConfig::default();
            binds.apply(&mut cfg.base);
            cfg.auth.public_origin = "http://127.0.0.1".into();
            cfg.auth.allow_insecure_loopback = true;
            crate::SqsGatewayNode::start(cfg)
        },
        |gw, client| async move {
            let cp_resp = client
                .signed_request(&SignedCall {
                    method: Method::POST,
                    path: "/",
                    service: "sqs",
                    region: "us-east-1",
                    headers: &[
                        ("x-amz-target", "AmazonSQS.ListQueues"),
                        ("content-type", SQS_JSON_CONTENT_TYPE),
                    ],
                    body: b"{}",
                })
                .await;
            assert_eq!(cp_resp.status(), StatusCode::OK);

            let send_body = serde_json::to_vec(&serde_json::json!({
                "QueueUrl": "http://127.0.0.1:8085/root/orders",
                "MessageBody": "hello",
            }))
            .map_err(model::Error::backend)?;
            let dp_resp = client
                .signed_request(&SignedCall {
                    method: Method::POST,
                    path: "/",
                    service: "sqs",
                    region: "us-east-1",
                    headers: &[
                        ("x-amz-target", "AmazonSQS.SendMessage"),
                        ("content-type", SQS_JSON_CONTENT_TYPE),
                    ],
                    body: &send_body,
                })
                .await;
            assert_eq!(dp_resp.status(), StatusCode::OK);

            client.assert_plane_admissions().await?;
            gw.shutdown().await
        },
    )
    .await
}
