//! Sealed binary wire codec (`GJSQ01`) for internal `:7000` `/v1/sqs/*` RPC frames.

use super::{
    budget_de::from_json_slice_budgeted,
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

/// Maximum decoded owned-heap representation allowed for a single `GJSQ01` RPC frame (`72 MiB`).
///
/// Enforced during deserialization so attribute-heavy JSON collections (`Vec<String>`,
/// `Vec<Vec<u8>>`, `BTreeMap`) cannot amplify a 24 MiB wire frame into unbounded heap usage.
pub const MAX_SQS_DECODED_BYTES: usize = 3 * MAX_SQS_WIRE_FRAME_BYTES;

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

fn decode_sealed_with_limit<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    expected_kind: u8,
    max_decoded_bytes: usize,
) -> Result<T> {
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
    let (decoded, _used) = from_json_slice_budgeted(payload, max_decoded_bytes)
        .map_err(|e| Error::Corruption(format!("corrupt sqs RPC payload: {e}").into()))?;
    Ok(decoded)
}

/// Encode an [`SqsRpcRequest`] into a BLAKE3-sealed `GJSQ01` binary wire frame.
pub fn encode_rpc_request(req: &SqsRpcRequest) -> Result<Vec<u8>> {
    encode_sealed(1, req)
}

/// Decode and BLAKE3-verify a `GJSQ01`-framed [`SqsRpcRequest`].
pub fn decode_rpc_request(bytes: &[u8]) -> Result<SqsRpcRequest> {
    decode_sealed_with_limit(bytes, 1, MAX_SQS_DECODED_BYTES)
}

/// Encode an [`SqsRpcResponse`] into a BLAKE3-sealed `GJSQ01` binary wire frame.
pub fn encode_rpc_response(resp: &SqsRpcResponse) -> Result<Vec<u8>> {
    encode_sealed(2, resp)
}

/// Decode and BLAKE3-verify a `GJSQ01`-framed [`SqsRpcResponse`].
pub fn decode_rpc_response(bytes: &[u8]) -> Result<SqsRpcResponse> {
    decode_sealed_with_limit(bytes, 2, MAX_SQS_DECODED_BYTES)
}

/// Decode and BLAKE3-verify a `GJSQ01`-framed [`SqsRpcResponse`] with an explicit decoded-byte cap.
pub fn decode_rpc_response_with_limit(
    bytes: &[u8],
    max_decoded_bytes: usize,
) -> Result<SqsRpcResponse> {
    decode_sealed_with_limit(bytes, 2, max_decoded_bytes)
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

    #[test]
    fn decode_rpc_response_enforces_budget_on_attribute_heavy_collections() {
        use crate::sqs::types::{SqsMessage, SqsMessageAttributeValue};
        use std::mem::size_of;

        // 10 messages carrying short Vec<String> and Vec<Vec<u8>> entries whose wire form is
        // ~3 bytes per entry ("", or [],) while decoded Rust Vec slots take 24 bytes each.
        let list_len = 2_000usize;
        let resp = SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
            messages: (0..10)
                .map(|i| SqsMessage {
                    message_id: format!("m-{i}"),
                    receipt_handle: format!("rh-{i}"),
                    md5_of_body: "d41d8cd98f00b204e9800998ecf8427e".into(),
                    body: "x".repeat(256),
                    message_attributes: BTreeMap::from([(
                        "heavy".into(),
                        SqsMessageAttributeValue {
                            data_type: "String.List".into(),
                            string_list_values: vec![String::new(); list_len],
                            binary_list_values: vec![Vec::new(); list_len],
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                })
                .collect(),
        });
        let frame = encode_rpc_response(&resp).expect("encode attribute-heavy reply");
        // Wire frame is tiny (~120 KiB), but decoded Vec<String>/Vec<Vec<u8>> slots alone exceed
        // 10 * 2 * 2048 * size_of::<String>() (~960 KiB on 64-bit).
        let min_slot_bytes = 10 * 2 * list_len.next_power_of_two() * size_of::<String>();
        assert!(
            frame.len() * 4 < min_slot_bytes,
            "wire frame {} should be much smaller than decoded slots {}",
            frame.len(),
            min_slot_bytes
        );

        let err = decode_rpc_response_with_limit(&frame, min_slot_bytes / 2)
            .expect_err("decoder must reject attribute-heavy reply exceeding decoded budget");
        assert!(
            err.to_string().contains("memory budget"),
            "unexpected error: {err}"
        );

        let decoded = decode_rpc_response(&frame).expect("fits within default 72 MiB cap");
        assert_eq!(decoded, resp);
    }

    #[test]
    fn decode_rpc_response_does_not_overcharge_binary_u8_payloads() {
        use crate::sqs::types::{SqsMessage, SqsMessageAttributeValue};

        let bin = vec![7u8; 64 * 1024];
        let resp = SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
            messages: vec![SqsMessage {
                message_id: "b-1".into(),
                message_attributes: BTreeMap::from([(
                    "blob".into(),
                    SqsMessageAttributeValue {
                        data_type: "Binary".into(),
                        binary_value: Some(bin),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }],
        });
        let frame = encode_rpc_response(&resp).expect("encode binary reply");
        // A 64 KiB Vec<u8> should easily fit in a 160 KiB decoded budget (would fail if charged 24x).
        let decoded = decode_rpc_response_with_limit(&frame, 160 * 1024)
            .expect("Vec<u8> must be charged ~1 byte/elem, not 24 bytes/elem");
        assert_eq!(decoded, resp);
    }
}
