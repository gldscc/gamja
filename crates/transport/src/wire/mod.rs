mod codec;
mod error;
pub(crate) mod stream;

pub(crate) use codec::{Decoder, Encoder};
pub(crate) use error::response as error_response;
pub(crate) const MAX_MESSAGE: usize = 1024 * 1024;
pub(crate) const MAX_STRING: usize = 4096;
pub(crate) const MAX_ERROR: usize = 2048;
pub(crate) const MAX_METADATA: usize = 16 * 1024;
pub(crate) const FRAME_BYTES: usize = 64 * 1024;
pub(crate) const REQUEST_MAGIC: &[u8; 8] = b"GAMJAR01";
pub(crate) const RESPONSE_MAGIC: &[u8; 8] = b"GAMJAS01";
pub(crate) const STREAM_MAGIC: &[u8; 8] = b"GAMJAB01";
pub(crate) const VERSION: u16 = 1;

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

/// Validate terminal identities before invoking an acknowledgement receiver.
pub(crate) fn terminal_cursor(
    decision: &model::OperationDecision,
) -> model::Result<model::OperationCursor> {
    use model::{Error, OperationDecision};
    match decision {
        OperationDecision::Pending(_) => Err(Error::InvalidArgument(
            "pending decision cannot be acknowledged",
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
                    "invalid terminal committed identity",
                ));
            }
            Ok((object.dataset_id, object.receipt.operation_id))
        }
    }
}
