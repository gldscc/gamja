//! Sealed binary wire codec (`GJSQ01`) for internal `:7000` `/v1/sqs/*` RPC frames.

use super::{
    error::SqsError,
    types::{
        AddPermissionReq, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
        ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp,
        ChangeMessageVisibilityReq, CreateQueueReq, CreateQueueResp, DeleteMessageBatchReq,
        DeleteMessageBatchResp, DeleteMessageReq, DeleteQueueReq, GetQueueAttributesReq,
        GetQueueAttributesResp, GetQueueUrlReq, GetQueueUrlResp, ListDeadLetterSourceQueuesReq,
        ListDeadLetterSourceQueuesResp, ListMessageMoveTasksReq, ListMessageMoveTasksResp,
        ListQueueTagsReq, ListQueueTagsResp, ListQueuesReq, ListQueuesResp, PurgeQueueReq,
        QueueAuthzInfo, ReceiveMessageReq, ReceiveMessageResp, RemovePermissionReq,
        SendMessageBatchReq, SendMessageBatchResp, SendMessageReq, SendMessageResp,
        SetQueueAttributesReq, StartMessageMoveTaskReq, StartMessageMoveTaskResp, TagQueueReq,
        UntagQueueReq,
    },
};
use model::{
    Error, Result,
    binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use serde::{Deserialize, Serialize};

/// 6-byte magic header prefixing every internal SQS binary wire frame (`GJSQ01`).
pub const SQS_WIRE_MAGIC: &[u8; 6] = &Magic::SqsWire.as_6();

/// Wire format version for `GJSQ01` frames.
const SQS_WIRE_VERSION: u16 = 1;

/// Maximum encoded SQS RPC frame size (`24 MiB`, accommodating extended payloads).
pub const MAX_SQS_WIRE_FRAME_BYTES: usize = 24 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SqsRpcRequest {
    CreateQueue(CreateQueueReq),
    DeleteQueue(DeleteQueueReq),
    GetQueueUrl(GetQueueUrlReq),
    GetQueueAttributes(GetQueueAttributesReq),
    SetQueueAttributes(SetQueueAttributesReq),
    ListQueues(ListQueuesReq),
    PurgeQueue(PurgeQueueReq),
    SendMessage(SendMessageReq),
    SendMessageBatch(SendMessageBatchReq),
    ReceiveMessage(ReceiveMessageReq),
    DeleteMessage(DeleteMessageReq),
    DeleteMessageBatch(DeleteMessageBatchReq),
    ChangeMessageVisibility(ChangeMessageVisibilityReq),
    ChangeMessageVisibilityBatch(ChangeMessageVisibilityBatchReq),
    AddPermission(AddPermissionReq),
    RemovePermission(RemovePermissionReq),
    TagQueue(TagQueueReq),
    UntagQueue(UntagQueueReq),
    ListQueueTags(ListQueueTagsReq),
    ListDeadLetterSourceQueues(ListDeadLetterSourceQueuesReq),
    StartMessageMoveTask(StartMessageMoveTaskReq),
    CancelMessageMoveTask(CancelMessageMoveTaskReq),
    ListMessageMoveTasks(ListMessageMoveTasksReq),
    GetQueueAuthzInfo { queue_url: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SqsRpcResponse {
    Ack,
    CreateQueue(CreateQueueResp),
    GetQueueUrl(GetQueueUrlResp),
    GetQueueAttributes(GetQueueAttributesResp),
    ListQueues(ListQueuesResp),
    SendMessage(SendMessageResp),
    SendMessageBatch(SendMessageBatchResp),
    ReceiveMessage(ReceiveMessageResp),
    DeleteMessageBatch(DeleteMessageBatchResp),
    ChangeMessageVisibilityBatch(ChangeMessageVisibilityBatchResp),
    ListQueueTags(ListQueueTagsResp),
    ListDeadLetterSourceQueues(ListDeadLetterSourceQueuesResp),
    StartMessageMoveTask(StartMessageMoveTaskResp),
    CancelMessageMoveTask(CancelMessageMoveTaskResp),
    ListMessageMoveTasks(ListMessageMoveTasksResp),
    GetQueueAuthzInfo(QueueAuthzInfo),
    SqsErr(SqsError),
}

fn encode_sealed<T: Serialize>(kind: u8, value: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| Error::InvalidArgument(format!("sqs encode error: {e}").into()))?;
    if payload.len() > MAX_SQS_WIRE_FRAME_BYTES {
        return Err(Error::InvalidArgument(
            "sqs RPC frame exceeds 24 MiB limit".into(),
        ));
    }
    seal_versioned_frame(
        SQS_WIRE_MAGIC,
        SQS_WIRE_VERSION,
        Endian::Big,
        1usize.saturating_add(4).saturating_add(payload.len()),
        |w| {
            w.write_u8(kind);
            w.write_bytes_u32(&payload, MAX_SQS_WIRE_FRAME_BYTES, "sqs_rpc", Endian::Big)
        },
    )
}

fn decode_sealed<T: for<'de> Deserialize<'de>>(bytes: &[u8], expected_kind: u8) -> Result<T> {
    if bytes.len() > MAX_SQS_WIRE_FRAME_BYTES {
        return Err(Error::corruption("sqs RPC frame exceeds 24 MiB limit"));
    }
    let mut r = open_sealed_frame(
        bytes,
        SQS_WIRE_MAGIC,
        SQS_WIRE_VERSION,
        Endian::Big,
        "sqs_rpc",
    )?;
    let kind = r.read_u8()?;
    if kind != expected_kind {
        return Err(Error::corruption("unexpected sqs RPC frame kind"));
    }
    let payload = r.read_bytes_u32(MAX_SQS_WIRE_FRAME_BYTES, "sqs_rpc", Endian::Big)?;
    r.finish()?;
    serde_json::from_slice(payload)
        .map_err(|e| Error::Corruption(format!("corrupt sqs RPC payload: {e}").into()))
}

/// Encode an [`SqsRpcRequest`] into a BLAKE3-sealed `GJSQ01` binary wire frame.
pub fn encode_rpc_request(req: &SqsRpcRequest) -> Result<Vec<u8>> {
    encode_sealed(1, req)
}

/// Decode and BLAKE3-verify a `GJSQ01`-framed [`SqsRpcRequest`].
pub fn decode_rpc_request(bytes: &[u8]) -> Result<SqsRpcRequest> {
    decode_sealed(bytes, 1)
}

/// Encode an [`SqsRpcResponse`] into a BLAKE3-sealed `GJSQ01` binary wire frame.
pub fn encode_rpc_response(resp: &SqsRpcResponse) -> Result<Vec<u8>> {
    encode_sealed(2, resp)
}

/// Decode and BLAKE3-verify a `GJSQ01`-framed [`SqsRpcResponse`].
pub fn decode_rpc_response(bytes: &[u8]) -> Result<SqsRpcResponse> {
    decode_sealed(bytes, 2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqs::types::{CreateQueueReq, SendMessageReq};
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};
    use std::collections::BTreeMap;

    #[test]
    fn sqs_wire_codec_satisfies_sealed_contract_and_rejects_json() {
        let req = SqsRpcRequest::SendMessage(SendMessageReq {
            queue_url: "https://sqs.us-east-1.gamja.local/root/orders.fifo".into(),
            message_body: "hello-world".into(),
            delay_seconds: Some(5),
            message_attributes: BTreeMap::new(),
            message_system_attributes: BTreeMap::new(),
            message_deduplication_id: Some("dedup-1".into()),
            message_group_id: Some("group-1".into()),
        });
        assert_sealed_codec_contract(&req, Magic::SqsWire, encode_rpc_request, decode_rpc_request);
        assert_rejects_legacy_json(decode_rpc_request);

        let req_create = SqsRpcRequest::CreateQueue(CreateQueueReq {
            namespace: "root".into(),
            queue_name: "orders".into(),
            attributes: BTreeMap::from([("VisibilityTimeout".into(), "45".into())]),
            tags: BTreeMap::from([("env".into(), "prod".into())]),
        });
        assert_sealed_codec_contract(
            &req_create,
            Magic::SqsWire,
            encode_rpc_request,
            decode_rpc_request,
        );

        let resp = SqsRpcResponse::SqsErr(SqsError::non_existent_queue());
        assert_sealed_codec_contract(
            &resp,
            Magic::SqsWire,
            encode_rpc_response,
            decode_rpc_response,
        );
        assert_rejects_legacy_json(decode_rpc_response);
    }
}
