pub(crate) mod agent;
pub(crate) mod block;
pub(crate) mod catalog;
mod codec;
mod error;
pub(crate) mod files;
pub(crate) mod input;
pub(crate) mod state;
pub(crate) mod stream;
pub(crate) mod table;

pub(crate) use codec::{Decoder, Encoder};
pub(crate) use error::response as error_response;
pub(crate) const MAX_MESSAGE: usize = 1024 * 1024;
pub(crate) const MAX_STRING: usize = 4096;
pub(crate) const MAX_ERROR: usize = 2048;
pub(crate) const MAX_METADATA: usize = 16 * 1024;
pub(crate) const FRAME_BYTES: usize = 64 * 1024;
pub(crate) const REQUEST_MAGIC: &[u8; 8] = &model::binary::Magic::RpcRequest.as_8();
pub(crate) const RESPONSE_MAGIC: &[u8; 8] = &model::binary::Magic::RpcResponse.as_8();
pub(crate) const STREAM_MAGIC: &[u8; 8] = &model::binary::Magic::RpcStream.as_8();
pub(crate) const VERSION: u16 = 1;
pub(crate) const OBJECT_ACTIVATION_PATH: &str = "/v1/objects/activation";
pub(crate) const OBJECT_CLONE_PATH: &str = "/v1/objects/clone";
const RESPONSE_PREFIX_BYTES: usize = RESPONSE_MAGIC.len() + 2 + 1;
pub(crate) const MAX_OBJECT_ACTIVATION_REPLY: usize = RESPONSE_PREFIX_BYTES + 1 + 32;
pub(crate) const MAX_ERROR_REPLY: usize = RESPONSE_PREFIX_BYTES + 1 + 4 + MAX_ERROR;

pub(crate) fn object_owner_epoch(epoch: u64) -> model::Result<std::num::NonZeroU64> {
    std::num::NonZeroU64::new(epoch).ok_or(model::Error::InvalidArgument(
        "invalid object owner epoch".into(),
    ))
}

pub(crate) const BEGIN: u8 = 1;
pub(crate) const COMMIT: u8 = 2;
pub(crate) const ABORT: u8 = 3;
pub(crate) const DECISION: u8 = 4;
pub(crate) const HEAD: u8 = 5;
pub(crate) const SCAN: u8 = 6;
pub(crate) const ALLOCATE: u8 = 7;
pub(crate) const DELETE: u8 = 8;
pub(crate) const LIST: u8 = 9;
pub(crate) const RENAME: u8 = 10;
pub(crate) const COMMIT_OBJECT: u8 = 11;
pub(crate) const OBJECT_METADATA: u8 = 12;
pub(crate) const CAPABILITIES: u8 = 13;
pub(crate) const SCAN_OUTBOX: u8 = 14;
pub(crate) const ACKNOWLEDGE: u8 = 15;
pub(crate) const LOOKUP_PUBLICATION: u8 = 16;
pub(crate) const RESERVE_PUBLICATION: u8 = 17;
pub(crate) const COMMIT_PUBLICATION: u8 = 18;
pub(crate) const CAP_OUTBOX: u8 = 1;
pub(crate) const CAP_PUBLICATION: u8 = 2;
pub(crate) const PREPARE: u8 = 20;
pub(crate) const RANGE: u8 = 21;
pub(crate) const APPLY: u8 = 22;
pub(crate) const WRITE_OBJECT: u8 = 23;
pub(crate) const WRITE_OBJECT_ONCE: u8 = 24;
pub(crate) const CLONE_OBJECT: u8 = 25;
pub(crate) const MAX_OBJECT_WRITE_HEADER: usize = MAX_STRING + MAX_METADATA + 256;
pub(crate) const MAX_WIRE_OBJECT_BATCH: usize =
    (MAX_MESSAGE - MAX_STRING - 64) / (model::MAX_RESULT_BYTES + 4);

/// Validate terminal identities before invoking an acknowledgement receiver.
pub(crate) fn terminal_cursor(
    decision: &model::OperationDecision,
) -> model::Result<model::OperationCursor> {
    use model::{Error, OperationDecision};
    match decision {
        OperationDecision::Pending(_) => Err(Error::InvalidArgument(
            "pending decision cannot be acknowledged".into(),
        )),
        OperationDecision::Aborted(request) => {
            request.validate()?;
            Ok((request.dataset_id, request.operation_id))
        }
        OperationDecision::Committed(object) => {
            if object.key.is_empty()
                || object.key.len() > MAX_STRING
                || object.generation == 0
                || object.dataset_id != object.receipt.dataset_id
            {
                return Err(Error::InvalidArgument(
                    "invalid terminal committed identity".into(),
                ));
            }
            Ok((object.dataset_id, object.receipt.operation_id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_magics_are_distinct_and_non_colliding_with_volume() {
        assert_eq!(REQUEST_MAGIC, b"GJRPCREQ");
        assert_eq!(RESPONSE_MAGIC, b"GJRPCRSP");
        assert_eq!(STREAM_MAGIC, b"GJRPCSTM");
        assert_ne!(REQUEST_MAGIC, RESPONSE_MAGIC);
        assert_ne!(REQUEST_MAGIC, STREAM_MAGIC);
        assert_ne!(RESPONSE_MAGIC, STREAM_MAGIC);
    }
}
