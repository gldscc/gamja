//! `:7000` `/v1/sqs/*` `RpcServiceExtension` mounting [`SqsEngine`] on `MultiplexRouter`.

use crate::SqsEngine;
use bytes::Bytes;
use contracts::sqs::{
    SqsPort, SqsRpcRequest, SqsRpcResponse, decode_rpc_request, encode_rpc_response,
};
use model::{Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;
use transport::{
    CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute, MultiplexRouter,
    QosTier, RpcServiceExtension, client::sqs as paths,
};

/// Allowed SPIFFE peer roles for internal `:7000` `/v1/sqs/*` RPC endpoints.
const SQS_RPC_ALLOWED_ROLES: [PeerRole; 4] = [
    PeerRole::GatewaySqs,
    PeerRole::GatewayS3,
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
            let resp = dispatch_request(&engine, &ctx.path, req).await?;
            let encoded = encode_rpc_response(&resp)?;
            Ok(Bytes::from(encoded))
        })
    }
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
