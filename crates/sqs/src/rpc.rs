//! `:7000` `/v1/sqs/*` `RpcServiceExtension` mounting [`SqsEngine`] on `MultiplexRouter`.

use crate::SqsEngine;
use bytes::Bytes;
use contracts::sqs::{
    SqsPort, SqsRpcRequest, SqsRpcResponse, decode_rpc_request, encode_rpc_response,
    is_lambda_system_queue_name, is_system_queue_name, parse_queue_url_parts,
};
use model::{Error, Result, io::Class};
use pki::{PeerPrincipal, PeerRole};
use std::sync::Arc;
use transport::{
    CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute, MultiplexRouter,
    QosTier, RpcServiceExtension, client::sqs as paths,
};

/// Allowed SPIFFE peer roles for internal `:7000` `/v1/sqs/*` RPC endpoints.
const SQS_RPC_ALLOWED_ROLES: [PeerRole; 5] = [
    PeerRole::GatewaySqs,
    PeerRole::GatewayS3,
    PeerRole::GatewayLambda,
    PeerRole::Agent,
    PeerRole::Controller,
];

/// `:7000` `RpcServiceExtension` exposing all 24 SQS operations backed by [`SqsEngine`].
#[derive(Clone)]
pub struct SqsRpcExtension {
    engine: Arc<SqsEngine>,
}

impl SqsRpcExtension {
    pub fn new(engine: Arc<SqsEngine>) -> Self {
        Self { engine }
    }

    pub fn engine(&self) -> &Arc<SqsEngine> {
        &self.engine
    }
}

impl RpcServiceExtension for SqsRpcExtension {
    fn name(&self) -> &str {
        "gamja-sqs-v1"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let handler: Arc<dyn CustomRouteHandler> = Arc::new(SqsRouteHandler {
            engine: Arc::clone(&self.engine),
        });
        let rbac = ExtensionRbacPolicy::roles(SQS_RPC_ALLOWED_ROLES);

        for (path, qos, io_class) in SQS_ROUTE_TABLE {
            router.register(
                ExtensionRoute::new(*path, rbac.clone(), Arc::clone(&handler))
                    .with_qos(*qos)
                    .with_io_class(*io_class),
            )?;
        }
        Ok(())
    }
}

const SQS_ROUTE_TABLE: &[(&str, QosTier, Class)] = &[
    (paths::PATH_SQS_CREATE_QUEUE, QosTier::P1, Class::Control),
    (paths::PATH_SQS_DELETE_QUEUE, QosTier::P1, Class::Control),
    (paths::PATH_SQS_GET_QUEUE_URL, QosTier::P1, Class::Control),
    (
        paths::PATH_SQS_GET_QUEUE_ATTRIBUTES,
        QosTier::P1,
        Class::Control,
    ),
    (
        paths::PATH_SQS_SET_QUEUE_ATTRIBUTES,
        QosTier::P1,
        Class::Control,
    ),
    (paths::PATH_SQS_LIST_QUEUES, QosTier::P1, Class::Control),
    (paths::PATH_SQS_PURGE_QUEUE, QosTier::P1, Class::Other),
    (paths::PATH_SQS_SEND_MESSAGE, QosTier::P0, Class::Other),
    (
        paths::PATH_SQS_SEND_MESSAGE_BATCH,
        QosTier::P0,
        Class::Other,
    ),
    (paths::PATH_SQS_RECEIVE_MESSAGE, QosTier::P0, Class::Other),
    (paths::PATH_SQS_DELETE_MESSAGE, QosTier::P0, Class::Other),
    (
        paths::PATH_SQS_DELETE_MESSAGE_BATCH,
        QosTier::P0,
        Class::Other,
    ),
    (paths::PATH_SQS_CHANGE_VISIBILITY, QosTier::P0, Class::Other),
    (
        paths::PATH_SQS_CHANGE_VISIBILITY_BATCH,
        QosTier::P0,
        Class::Other,
    ),
    (paths::PATH_SQS_ADD_PERMISSION, QosTier::P1, Class::Control),
    (
        paths::PATH_SQS_REMOVE_PERMISSION,
        QosTier::P1,
        Class::Control,
    ),
    (paths::PATH_SQS_TAG_QUEUE, QosTier::P1, Class::Control),
    (paths::PATH_SQS_UNTAG_QUEUE, QosTier::P1, Class::Control),
    (paths::PATH_SQS_LIST_QUEUE_TAGS, QosTier::P1, Class::Control),
    (
        paths::PATH_SQS_LIST_DLQ_SOURCES,
        QosTier::P1,
        Class::Control,
    ),
    (paths::PATH_SQS_START_MOVE_TASK, QosTier::P1, Class::Other),
    (paths::PATH_SQS_CANCEL_MOVE_TASK, QosTier::P1, Class::Other),
    (paths::PATH_SQS_LIST_MOVE_TASKS, QosTier::P1, Class::Control),
    (paths::PATH_SQS_AUTHZ_INFO, QosTier::P0, Class::Control),
];

struct SqsRouteHandler {
    engine: Arc<SqsEngine>,
}

impl CustomRouteHandler for SqsRouteHandler {
    fn handle(&self, ctx: ExtensionContext) -> transport::CustomRouteFuture {
        let engine = Arc::clone(&self.engine);
        Box::pin(async move {
            let req = decode_rpc_request(&ctx.body)?;
            authorize_sqs_rpc_request(ctx.peer.as_ref(), &req)?;
            let resp = dispatch_request(&engine, &ctx.path, req).await?;
            let encoded = encode_rpc_response(&resp)?;
            Ok(Bytes::from(encoded))
        })
    }
}

/// Enforce peer-role queue-scope isolation on `:7000` `/v1/sqs/*` RPCs.
///
/// - [`PeerRole::GatewayLambda`] is strictly restricted to `_gamja.lambda.*` internal system queues;
///   any tenant queue or non-scoped admin operation fails closed with [`Error::Unauthorized`].
/// - [`PeerRole::GatewaySqs`] cannot access `_gamja.*` internal system queues.
pub(crate) fn authorize_sqs_rpc_request(
    peer: Option<&PeerPrincipal>,
    req: &SqsRpcRequest,
) -> Result<()> {
    let Some(peer) = peer else {
        return Ok(());
    };
    match peer.role {
        PeerRole::GatewayLambda => {
            let queue_name = extract_request_queue_name(req).ok_or(Error::Unauthorized)?;
            if !is_lambda_system_queue_name(&queue_name) {
                return Err(Error::Unauthorized);
            }
            Ok(())
        }
        PeerRole::GatewaySqs => {
            if let Some(queue_name) = extract_request_queue_name(req)
                && is_system_queue_name(&queue_name)
            {
                return Err(Error::Unauthorized);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Extract the target queue name from a queue-scoped SQS RPC request.
/// Returns `None` for non-queue-scoped or admin operations that `GatewayLambda` may not invoke.
fn extract_request_queue_name(req: &SqsRpcRequest) -> Option<String> {
    let queue_url = match req {
        SqsRpcRequest::CreateQueue(r) => return Some(r.queue_name.clone()),
        SqsRpcRequest::GetQueueUrl(r) => return Some(r.queue_name.clone()),
        SqsRpcRequest::SendMessage(r) => &r.queue_url,
        SqsRpcRequest::SendMessageBatch(r) => &r.queue_url,
        SqsRpcRequest::ReceiveMessage(r) => &r.queue_url,
        SqsRpcRequest::DeleteMessage(r) => &r.queue_url,
        SqsRpcRequest::DeleteMessageBatch(r) => &r.queue_url,
        SqsRpcRequest::ChangeMessageVisibility(r) => &r.queue_url,
        SqsRpcRequest::ChangeMessageVisibilityBatch(r) => &r.queue_url,
        SqsRpcRequest::GetQueueAttributes(r) => &r.queue_url,
        SqsRpcRequest::SetQueueAttributes(r) => &r.queue_url,
        SqsRpcRequest::PurgeQueue(r) => &r.queue_url,
        SqsRpcRequest::DeleteQueue(r) => &r.queue_url,
        SqsRpcRequest::GetQueueAuthzInfo { queue_url } => queue_url,
        SqsRpcRequest::ListQueues(_)
        | SqsRpcRequest::AddPermission(_)
        | SqsRpcRequest::RemovePermission(_)
        | SqsRpcRequest::TagQueue(_)
        | SqsRpcRequest::UntagQueue(_)
        | SqsRpcRequest::ListQueueTags(_)
        | SqsRpcRequest::ListDeadLetterSourceQueues(_)
        | SqsRpcRequest::StartMessageMoveTask(_)
        | SqsRpcRequest::CancelMessageMoveTask(_)
        | SqsRpcRequest::ListMessageMoveTasks(_) => return None,
    };
    parse_queue_url_parts(queue_url, "root")
        .ok()
        .map(|(_, queue_name)| queue_name)
}

fn map_res<T>(
    res: contracts::sqs::SqsResult<T>,
    ok: impl FnOnce(T) -> SqsRpcResponse,
) -> SqsRpcResponse {
    match res {
        Ok(v) => ok(v),
        Err(e) => SqsRpcResponse::SqsErr(e),
    }
}

async fn dispatch_request(
    engine: &SqsEngine,
    path: &str,
    req: SqsRpcRequest,
) -> Result<SqsRpcResponse> {
    let resp = match req {
        SqsRpcRequest::CreateQueue(r) => {
            map_res(engine.create_queue(&r).await, SqsRpcResponse::CreateQueue)
        }
        SqsRpcRequest::DeleteQueue(r) => {
            map_res(engine.delete_queue(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::GetQueueUrl(r) => {
            map_res(engine.get_queue_url(&r).await, SqsRpcResponse::GetQueueUrl)
        }
        SqsRpcRequest::GetQueueAttributes(r) => map_res(
            engine.get_queue_attributes(&r).await,
            SqsRpcResponse::GetQueueAttributes,
        ),
        SqsRpcRequest::SetQueueAttributes(r) => {
            map_res(engine.set_queue_attributes(&r).await, |()| {
                SqsRpcResponse::Ack
            })
        }
        SqsRpcRequest::ListQueues(r) => {
            map_res(engine.list_queues(&r).await, SqsRpcResponse::ListQueues)
        }
        SqsRpcRequest::PurgeQueue(r) => {
            map_res(engine.purge_queue(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::SendMessage(r) => {
            map_res(engine.send_message(&r).await, SqsRpcResponse::SendMessage)
        }
        SqsRpcRequest::SendMessageBatch(r) => map_res(
            engine.send_message_batch(&r).await,
            SqsRpcResponse::SendMessageBatch,
        ),
        SqsRpcRequest::ReceiveMessage(r) => map_res(
            engine.receive_message(&r).await,
            SqsRpcResponse::ReceiveMessage,
        ),
        SqsRpcRequest::DeleteMessage(r) => {
            map_res(engine.delete_message(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::DeleteMessageBatch(r) => map_res(
            engine.delete_message_batch(&r).await,
            SqsRpcResponse::DeleteMessageBatch,
        ),
        SqsRpcRequest::ChangeMessageVisibility(r) => {
            map_res(engine.change_message_visibility(&r).await, |()| {
                SqsRpcResponse::Ack
            })
        }
        SqsRpcRequest::ChangeMessageVisibilityBatch(r) => map_res(
            engine.change_message_visibility_batch(&r).await,
            SqsRpcResponse::ChangeMessageVisibilityBatch,
        ),
        SqsRpcRequest::AddPermission(r) => {
            map_res(engine.add_permission(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::RemovePermission(r) => {
            map_res(engine.remove_permission(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::TagQueue(r) => map_res(engine.tag_queue(&r).await, |()| SqsRpcResponse::Ack),
        SqsRpcRequest::UntagQueue(r) => {
            map_res(engine.untag_queue(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::ListQueueTags(r) => map_res(
            engine.list_queue_tags(&r).await,
            SqsRpcResponse::ListQueueTags,
        ),
        SqsRpcRequest::ListDeadLetterSourceQueues(r) => map_res(
            engine.list_dead_letter_source_queues(&r).await,
            SqsRpcResponse::ListDeadLetterSourceQueues,
        ),
        SqsRpcRequest::StartMessageMoveTask(r) => map_res(
            engine.start_message_move_task(&r).await,
            SqsRpcResponse::StartMessageMoveTask,
        ),
        SqsRpcRequest::CancelMessageMoveTask(r) => map_res(
            engine.cancel_message_move_task(&r).await,
            SqsRpcResponse::CancelMessageMoveTask,
        ),
        SqsRpcRequest::ListMessageMoveTasks(r) => map_res(
            engine.list_message_move_tasks(&r).await,
            SqsRpcResponse::ListMessageMoveTasks,
        ),
        SqsRpcRequest::GetQueueAuthzInfo { queue_url } => map_res(
            engine.get_queue_authz_info(&queue_url).await,
            SqsRpcResponse::GetQueueAuthzInfo,
        ),
    };
    let _ = path;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::sqs::{
        ChangeMessageVisibilityReq, CreateQueueReq, DeleteMessageReq, GetQueueUrlReq,
        ListQueuesReq, ReceiveMessageReq, SendMessageReq, TagQueueReq,
    };

    fn peer(role: PeerRole) -> PeerPrincipal {
        PeerPrincipal {
            role,
            node_id: "node-1".into(),
            fingerprint: [0u8; 16],
        }
    }

    #[test]
    fn gateway_lambda_allowed_only_on_lambda_system_queues() {
        let lambda = peer(PeerRole::GatewayLambda);
        let ok_reqs = [
            SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: "_gamja".into(),
                queue_name: "_gamja.lambda.async".into(),
                ..Default::default()
            }),
            SqsRpcRequest::GetQueueUrl(GetQueueUrlReq {
                namespace: "_gamja".into(),
                queue_name: "_gamja.lambda.async".into(),
                ..Default::default()
            }),
            SqsRpcRequest::SendMessage(SendMessageReq {
                queue_url: "http://127.0.0.1:8085/_gamja/_gamja.lambda.async".into(),
                message_body: "{}".into(),
                ..Default::default()
            }),
            SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: "/_gamja/_gamja.lambda.async".into(),
                ..Default::default()
            }),
            SqsRpcRequest::DeleteMessage(DeleteMessageReq {
                queue_url: "/_gamja/_gamja.lambda.async".into(),
                receipt_handle: "rh-1".into(),
            }),
            SqsRpcRequest::ChangeMessageVisibility(ChangeMessageVisibilityReq {
                queue_url: "/_gamja/_gamja.lambda.async".into(),
                receipt_handle: "rh-1".into(),
                visibility_timeout: 60,
            }),
        ];
        for req in &ok_reqs {
            assert!(authorize_sqs_rpc_request(Some(&lambda), req).is_ok());
        }

        let denied_reqs = [
            SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: "root".into(),
                queue_name: "tenant-orders".into(),
                ..Default::default()
            }),
            SqsRpcRequest::SendMessage(SendMessageReq {
                queue_url: "http://127.0.0.1:8085/root/tenant-orders".into(),
                message_body: "{}".into(),
                ..Default::default()
            }),
            SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: "/root/_gamja.other.queue".into(),
                ..Default::default()
            }),
            SqsRpcRequest::SendMessage(SendMessageReq {
                queue_url: "".into(),
                message_body: "{}".into(),
                ..Default::default()
            }),
            SqsRpcRequest::ListQueues(ListQueuesReq {
                namespace: "root".into(),
                ..Default::default()
            }),
            SqsRpcRequest::TagQueue(TagQueueReq {
                queue_url: "/_gamja/_gamja.lambda.async".into(),
                ..Default::default()
            }),
        ];
        for req in &denied_reqs {
            assert!(matches!(
                authorize_sqs_rpc_request(Some(&lambda), req),
                Err(Error::Unauthorized)
            ));
        }
    }

    #[test]
    fn gateway_sqs_cannot_access_internal_system_queues() {
        let sqs_gw = peer(PeerRole::GatewaySqs);
        let tenant = SqsRpcRequest::SendMessage(SendMessageReq {
            queue_url: "/root/orders".into(),
            message_body: "ok".into(),
            ..Default::default()
        });
        assert!(authorize_sqs_rpc_request(Some(&sqs_gw), &tenant).is_ok());

        let system = SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
            queue_url: "/_gamja/_gamja.lambda.async".into(),
            ..Default::default()
        });
        assert!(matches!(
            authorize_sqs_rpc_request(Some(&sqs_gw), &system),
            Err(Error::Unauthorized)
        ));
    }
}
