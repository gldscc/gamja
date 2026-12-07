//! Binary `:7000` `/v1/sqs/*` keep-alive RPC client over `Connection` / `DirectPeerPool` / `AgentPool`.

use super::{ClientConfig, Connection};
use contracts::sqs::{
    AddPermissionReq, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
    ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp, ChangeMessageVisibilityReq,
    CreateQueueReq, CreateQueueResp, DeleteMessageBatchReq, DeleteMessageBatchResp,
    DeleteMessageReq, DeleteQueueReq, GetQueueAttributesReq, GetQueueAttributesResp,
    GetQueueUrlReq, GetQueueUrlResp, ListDeadLetterSourceQueuesReq, ListDeadLetterSourceQueuesResp,
    ListMessageMoveTasksReq, ListMessageMoveTasksResp, ListQueueTagsReq, ListQueueTagsResp,
    ListQueuesReq, ListQueuesResp, MAX_SQS_WIRE_FRAME_BYTES, PurgeQueueReq, QueueAuthzInfo,
    ReceiveMessageReq, ReceiveMessageResp, RemovePermissionReq, SendMessageBatchReq,
    SendMessageBatchResp, SendMessageReq, SendMessageResp, SetQueueAttributesReq, SqsError,
    SqsFuture, SqsPort, SqsResult, SqsRpcRequest, SqsRpcResponse, StartMessageMoveTaskReq,
    StartMessageMoveTaskResp, TagQueueReq, UntagQueueReq, decode_rpc_response, encode_rpc_request,
};
use model::Result;
use pki::tls::ClientTlsConfig;

pub const PATH_SQS_CREATE_QUEUE: &str = "/v1/sqs/create_queue";
pub const PATH_SQS_DELETE_QUEUE: &str = "/v1/sqs/delete_queue";
pub const PATH_SQS_GET_QUEUE_URL: &str = "/v1/sqs/get_queue_url";
pub const PATH_SQS_GET_QUEUE_ATTRIBUTES: &str = "/v1/sqs/get_queue_attributes";
pub const PATH_SQS_SET_QUEUE_ATTRIBUTES: &str = "/v1/sqs/set_queue_attributes";
pub const PATH_SQS_LIST_QUEUES: &str = "/v1/sqs/list_queues";
pub const PATH_SQS_PURGE_QUEUE: &str = "/v1/sqs/purge_queue";
pub const PATH_SQS_SEND_MESSAGE: &str = "/v1/sqs/send_message";
pub const PATH_SQS_SEND_MESSAGE_BATCH: &str = "/v1/sqs/send_message_batch";
pub const PATH_SQS_RECEIVE_MESSAGE: &str = "/v1/sqs/receive_message";
pub const PATH_SQS_DELETE_MESSAGE: &str = "/v1/sqs/delete_message";
pub const PATH_SQS_DELETE_MESSAGE_BATCH: &str = "/v1/sqs/delete_message_batch";
pub const PATH_SQS_CHANGE_VISIBILITY: &str = "/v1/sqs/change_visibility";
pub const PATH_SQS_CHANGE_VISIBILITY_BATCH: &str = "/v1/sqs/change_visibility_batch";
pub const PATH_SQS_ADD_PERMISSION: &str = "/v1/sqs/add_permission";
pub const PATH_SQS_REMOVE_PERMISSION: &str = "/v1/sqs/remove_permission";
pub const PATH_SQS_TAG_QUEUE: &str = "/v1/sqs/tag_queue";
pub const PATH_SQS_UNTAG_QUEUE: &str = "/v1/sqs/untag_queue";
pub const PATH_SQS_LIST_QUEUE_TAGS: &str = "/v1/sqs/list_queue_tags";
pub const PATH_SQS_LIST_DLQ_SOURCES: &str = "/v1/sqs/list_dlq_sources";
pub const PATH_SQS_START_MOVE_TASK: &str = "/v1/sqs/start_move_task";
pub const PATH_SQS_CANCEL_MOVE_TASK: &str = "/v1/sqs/cancel_move_task";
pub const PATH_SQS_LIST_MOVE_TASKS: &str = "/v1/sqs/list_move_tasks";
pub const PATH_SQS_AUTHZ_INFO: &str = "/v1/sqs/authz_info";

#[derive(Clone)]
enum SqsRpcTarget {
    Direct(Connection),
    Pooled(crate::AgentPool),
}

/// Keep-alive `:7000` `/v1/sqs/*` RPC client implementing [`SqsPort`].
#[derive(Clone)]
pub struct SqsRpcClient {
    target: SqsRpcTarget,
}

impl SqsRpcClient {
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(Connection::peer(config, tls)?))
    }

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: SqsRpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: SqsRpcTarget::Pooled(pool),
        }
    }

    fn connection(&self) -> Result<Connection> {
        match &self.target {
            SqsRpcTarget::Direct(conn) => Ok(conn.clone()),
            SqsRpcTarget::Pooled(pool) => pool.primary_connection(),
        }
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        match (self.connection(), other.connection()) {
            (Ok(a), Ok(b)) => a.shares_transport(&b),
            _ => false,
        }
    }

    async fn call_raw(&self, path: &str, req: &SqsRpcRequest) -> SqsResult<SqsRpcResponse> {
        let payload = encode_rpc_request(req).map_err(SqsError::from_model_error)?;
        let connection = self.connection().map_err(SqsError::from_model_error)?;
        let raw = connection
            .raw_binary_async(path, payload, MAX_SQS_WIRE_FRAME_BYTES)
            .await
            .map_err(SqsError::from_model_error)?;
        let resp = decode_rpc_response(&raw).map_err(SqsError::from_model_error)?;
        if let SqsRpcResponse::SqsErr(err) = resp {
            return Err(err);
        }
        Ok(resp)
    }
}

fn unexpected_resp() -> SqsError {
    SqsError::internal("unexpected SQS RPC response variant")
}

impl SqsPort for SqsRpcClient {
    fn create_queue<'a>(&'a self, req: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_CREATE_QUEUE,
                    &SqsRpcRequest::CreateQueue(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::CreateQueue(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn delete_queue<'a>(&'a self, req: &'a DeleteQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_DELETE_QUEUE,
                    &SqsRpcRequest::DeleteQueue(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::Ack => Ok(()),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_GET_QUEUE_URL,
                    &SqsRpcRequest::GetQueueUrl(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::GetQueueUrl(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn get_queue_attributes<'a>(
        &'a self,
        req: &'a GetQueueAttributesReq,
    ) -> SqsFuture<'a, GetQueueAttributesResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_GET_QUEUE_ATTRIBUTES,
                    &SqsRpcRequest::GetQueueAttributes(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::GetQueueAttributes(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn set_queue_attributes<'a>(&'a self, req: &'a SetQueueAttributesReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_SET_QUEUE_ATTRIBUTES,
                    &SqsRpcRequest::SetQueueAttributes(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::Ack => Ok(()),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn list_queues<'a>(&'a self, req: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_LIST_QUEUES,
                    &SqsRpcRequest::ListQueues(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::ListQueues(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn purge_queue<'a>(&'a self, req: &'a PurgeQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_PURGE_QUEUE,
                    &SqsRpcRequest::PurgeQueue(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::Ack => Ok(()),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_SEND_MESSAGE,
                    &SqsRpcRequest::SendMessage(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::SendMessage(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn send_message_batch<'a>(
        &'a self,
        req: &'a SendMessageBatchReq,
    ) -> SqsFuture<'a, SendMessageBatchResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_SEND_MESSAGE_BATCH,
                    &SqsRpcRequest::SendMessageBatch(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::SendMessageBatch(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn receive_message<'a>(
        &'a self,
        req: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_RECEIVE_MESSAGE,
                    &SqsRpcRequest::ReceiveMessage(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::ReceiveMessage(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_DELETE_MESSAGE,
                    &SqsRpcRequest::DeleteMessage(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::Ack => Ok(()),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn delete_message_batch<'a>(
        &'a self,
        req: &'a DeleteMessageBatchReq,
    ) -> SqsFuture<'a, DeleteMessageBatchResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_DELETE_MESSAGE_BATCH,
                    &SqsRpcRequest::DeleteMessageBatch(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::DeleteMessageBatch(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn change_message_visibility<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_CHANGE_VISIBILITY,
                    &SqsRpcRequest::ChangeMessageVisibility(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::Ack => Ok(()),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn change_message_visibility_batch<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, ChangeMessageVisibilityBatchResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_CHANGE_VISIBILITY_BATCH,
                    &SqsRpcRequest::ChangeMessageVisibilityBatch(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::ChangeMessageVisibilityBatch(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn add_permission<'a>(&'a self, req: &'a AddPermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_ADD_PERMISSION,
                    &SqsRpcRequest::AddPermission(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::Ack => Ok(()),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn remove_permission<'a>(&'a self, req: &'a RemovePermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_REMOVE_PERMISSION,
                    &SqsRpcRequest::RemovePermission(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::Ack => Ok(()),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn tag_queue<'a>(&'a self, req: &'a TagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            match self
                .call_raw(PATH_SQS_TAG_QUEUE, &SqsRpcRequest::TagQueue(req.clone()))
                .await?
            {
                SqsRpcResponse::Ack => Ok(()),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn untag_queue<'a>(&'a self, req: &'a UntagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_UNTAG_QUEUE,
                    &SqsRpcRequest::UntagQueue(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::Ack => Ok(()),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn list_queue_tags<'a>(
        &'a self,
        req: &'a ListQueueTagsReq,
    ) -> SqsFuture<'a, ListQueueTagsResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_LIST_QUEUE_TAGS,
                    &SqsRpcRequest::ListQueueTags(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::ListQueueTags(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn list_dead_letter_source_queues<'a>(
        &'a self,
        req: &'a ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, ListDeadLetterSourceQueuesResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_LIST_DLQ_SOURCES,
                    &SqsRpcRequest::ListDeadLetterSourceQueues(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::ListDeadLetterSourceQueues(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn start_message_move_task<'a>(
        &'a self,
        req: &'a StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, StartMessageMoveTaskResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_START_MOVE_TASK,
                    &SqsRpcRequest::StartMessageMoveTask(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::StartMessageMoveTask(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn cancel_message_move_task<'a>(
        &'a self,
        req: &'a CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, CancelMessageMoveTaskResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_CANCEL_MOVE_TASK,
                    &SqsRpcRequest::CancelMessageMoveTask(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::CancelMessageMoveTask(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn list_message_move_tasks<'a>(
        &'a self,
        req: &'a ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, ListMessageMoveTasksResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_LIST_MOVE_TASKS,
                    &SqsRpcRequest::ListMessageMoveTasks(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::ListMessageMoveTasks(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn get_queue_authz_info<'a>(&'a self, queue_url: &'a str) -> SqsFuture<'a, QueueAuthzInfo> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_AUTHZ_INFO,
                    &SqsRpcRequest::GetQueueAuthzInfo {
                        queue_url: queue_url.to_owned(),
                    },
                )
                .await?
            {
                SqsRpcResponse::GetQueueAuthzInfo(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }
}
