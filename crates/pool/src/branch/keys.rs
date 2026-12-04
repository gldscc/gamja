#![forbid(unsafe_code)]
//! Pool-only GC-tracked receipt payload encoding for `\x82br/` COW branch overlays.

use contracts::branch::BRANCH_RECEIPT_MAGIC;
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};

const RECEIPT_HEADER_BYTES: usize = BRANCH_RECEIPT_MAGIC.len() + 8 + 16 + 32 + 8;

/// Encode a `PreparedReceipt` + optional metadata for GC-tracked branch overlay storage.
pub fn encode_receipt_payload(receipt: &PreparedReceipt, app_meta: &[u8]) -> Result<Vec<u8>> {
    let total = RECEIPT_HEADER_BYTES
        .checked_add(app_meta.len())
        .filter(|&len| len < volume::tree::MAX_VALUE_BYTES)
        .ok_or(Error::InvalidArgument(
            "branch receipt payload exceeds value limit".into(),
        ))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(BRANCH_RECEIPT_MAGIC);
    out.extend_from_slice(&receipt.dataset_id.0.to_be_bytes());
    out.extend_from_slice(&receipt.operation_id.0.to_be_bytes());
    out.extend_from_slice(&receipt.content_hash.0);
    out.extend_from_slice(&receipt.logical_bytes.to_be_bytes());
    out.extend_from_slice(app_meta);
    Ok(out)
}

/// Decode a receipt-tagged branch overlay value if it carries [`BRANCH_RECEIPT_MAGIC`].
pub fn decode_receipt_payload(bytes: &[u8]) -> Result<Option<(PreparedReceipt, &[u8])>> {
    let Some(rest) = bytes.strip_prefix(BRANCH_RECEIPT_MAGIC) else {
        return Ok(None);
    };
    if rest.len() < RECEIPT_HEADER_BYTES - BRANCH_RECEIPT_MAGIC.len() {
        return Err(Error::Corruption("truncated branch receipt payload".into()));
    }
    let dataset_id = DatasetId(model::binary::read_u64_be(&rest[..8])?);
    let operation_id = OperationId(model::binary::read_u128_be(&rest[8..24])?);
    let content_hash = ChunkId(model::binary::read_bytes::<32>(&rest[24..56])?);
    let logical_bytes = model::binary::read_u64_be(&rest[56..64])?;
    Ok(Some((
        PreparedReceipt {
            dataset_id,
            operation_id,
            content_hash,
            logical_bytes,
        },
        &rest[64..],
    )))
}
