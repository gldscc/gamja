#![forbid(unsafe_code)]
//! Keyspace encodings and payload codecs for `\x82branch*` and `\x82br/` COW records.

use contracts::branch::BranchId;
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::fmt::Write as _;

/// Catalog metadata key prefix: `\x82branch/<branch_id>`.
pub const BRANCH_PREFIX: &[u8] = b"\x82branch/";
/// Active generation pin prefix: `\x82branch_pin/<gen_u64_be>/<branch_id>`.
pub const BRANCH_PIN_PREFIX: &[u8] = b"\x82branch_pin/";
/// Timestamp-to-generation index prefix: `\x82branch_ts/<ts_ms_u64_be><gen_u64_be>`.
pub const BRANCH_TS_PREFIX: &[u8] = b"\x82branch_ts/";
/// Per-branch overlay key prefix: `\x82br/<branch_id>\0<user_key>`.
pub const BRANCH_OVERLAY_PREFIX: &[u8] = b"\x82br/";
/// Historical COW pre-image prefix for time-travel reads: `\x82branch_hist/<user_key>\0<gen_u64_be>`.
pub const BRANCH_HIST_PREFIX: &[u8] = b"\x82branch_hist/";
/// Per-branch internal state prefix: `\x82branch_state/<branch_id>`.
pub const BRANCH_STATE_PREFIX: &[u8] = b"\x82branch_state/";
/// Main trunk mutation tracker key.
pub const BRANCH_MAIN_LAST_GEN_KEY: &[u8] = b"\x82branch_main/last_write_gen";

/// Overlay tombstone marker byte (`0x00`).
pub const OVERLAY_TOMBSTONE: u8 = 0x00;
/// Overlay live payload marker byte (`0x01 || value`).
pub const OVERLAY_LIVE: u8 = 0x01;

/// Self-describing magic tag for receipt-backed branch overlay values.
pub const BRANCH_RECEIPT_MAGIC: &[u8] = b"\x82BR_RCPT\0";
const RECEIPT_HEADER_BYTES: usize = 9 + 8 + 16 + 32 + 8;

/// Decoded branch overlay entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayEntry<'a> {
    Live(&'a [u8]),
    Tombstone,
}

/// Returns `true` if `key` belongs to internal branch catalog/overlay metadata.
pub fn is_internal_branch_key(key: &[u8]) -> bool {
    key.starts_with(BRANCH_PREFIX)
        || key.starts_with(BRANCH_PIN_PREFIX)
        || key.starts_with(BRANCH_TS_PREFIX)
        || key.starts_with(BRANCH_OVERLAY_PREFIX)
        || key.starts_with(BRANCH_HIST_PREFIX)
        || key.starts_with(BRANCH_STATE_PREFIX)
        || key == BRANCH_MAIN_LAST_GEN_KEY
}

/// Encode a live overlay value (`0x01 || value`).
pub fn encode_live_value(value: &[u8]) -> Result<Vec<u8>> {
    let total = 1usize
        .checked_add(value.len())
        .filter(|&len| len <= volume::tree::MAX_VALUE_BYTES)
        .ok_or(Error::InvalidArgument(
            "branch overlay value exceeds tree value limit",
        ))?;
    let mut out = Vec::with_capacity(total);
    out.push(OVERLAY_LIVE);
    out.extend_from_slice(value);
    Ok(out)
}

/// Encode a tombstone overlay value (`[0x00]`).
pub const fn encode_tombstone() -> [u8; 1] {
    [OVERLAY_TOMBSTONE]
}

/// Decode an overlay value into [`OverlayEntry`].
pub fn decode_overlay_value(raw: &[u8]) -> Result<OverlayEntry<'_>> {
    let Some((&tag, rest)) = raw.split_first() else {
        return Err(Error::Corruption("empty branch overlay value".into()));
    };
    match tag {
        OVERLAY_TOMBSTONE => {
            if !rest.is_empty() {
                return Err(Error::Corruption(
                    "invalid branch tombstone payload length".into(),
                ));
            }
            Ok(OverlayEntry::Tombstone)
        }
        OVERLAY_LIVE => Ok(OverlayEntry::Live(rest)),
        _ => Err(Error::Corruption("unknown branch overlay entry tag".into())),
    }
}

/// `\x82branch/<branch_id>`
pub fn branch_meta_key(branch_id: &BranchId) -> Vec<u8> {
    let mut key = Vec::with_capacity(BRANCH_PREFIX.len() + branch_id.as_bytes().len());
    key.extend_from_slice(BRANCH_PREFIX);
    key.extend_from_slice(branch_id.as_bytes());
    key
}

/// `\x82branch_state/<branch_id>`
pub fn branch_state_key(branch_id: &BranchId) -> Vec<u8> {
    let mut key = Vec::with_capacity(BRANCH_STATE_PREFIX.len() + branch_id.as_bytes().len());
    key.extend_from_slice(BRANCH_STATE_PREFIX);
    key.extend_from_slice(branch_id.as_bytes());
    key
}

/// `\x82branch_pin/<gen_u64_be>/<branch_id>`
pub fn branch_pin_key(generation: u64, branch_id: &BranchId) -> Vec<u8> {
    let mut key = Vec::with_capacity(BRANCH_PIN_PREFIX.len() + 8 + 1 + branch_id.as_bytes().len());
    key.extend_from_slice(BRANCH_PIN_PREFIX);
    key.extend_from_slice(&generation.to_be_bytes());
    key.push(b'/');
    key.extend_from_slice(branch_id.as_bytes());
    key
}

/// Decode `\x82branch_pin/<gen_u64_be>/<branch_id>`.
pub fn decode_branch_pin_key(key: &[u8]) -> Result<(u64, BranchId)> {
    let rest = key
        .strip_prefix(BRANCH_PIN_PREFIX)
        .filter(|r| r.len() >= 10 && r[8] == b'/')
        .ok_or_else(|| Error::Corruption("invalid branch pin key".into()))?;
    let generation = model::binary::read_u64_be(&rest[..8])?;
    let id_str = std::str::from_utf8(&rest[9..])
        .map_err(|_| Error::Corruption("non-UTF8 branch_id in pin key".into()))?;
    let branch_id = BranchId::parse(id_str)?;
    Ok((generation, branch_id))
}

/// `\x82branch_ts/<ts_ms_u64_be><gen_u64_be>`
pub fn branch_ts_key(timestamp_ms: u64, generation: u64) -> [u8; 27] {
    let mut key = [0u8; 27];
    key[..BRANCH_TS_PREFIX.len()].copy_from_slice(BRANCH_TS_PREFIX);
    key[BRANCH_TS_PREFIX.len()..BRANCH_TS_PREFIX.len() + 8]
        .copy_from_slice(&timestamp_ms.to_be_bytes());
    key[BRANCH_TS_PREFIX.len() + 8..].copy_from_slice(&generation.to_be_bytes());
    key
}

/// Exclusive upper bound key for `scan_reverse` at `timestamp_ms`.
pub fn branch_ts_upper_bound(timestamp_ms: u64) -> [u8; 28] {
    let mut key = [0u8; 28];
    key[..27].copy_from_slice(&branch_ts_key(timestamp_ms, u64::MAX));
    key[27] = 0x00;
    key
}

/// Decode `\x82branch_ts/<ts_ms_u64_be><gen_u64_be>`.
pub fn decode_branch_ts_key(key: &[u8]) -> Result<(u64, u64)> {
    let rest = key
        .strip_prefix(BRANCH_TS_PREFIX)
        .filter(|r| r.len() == 16)
        .ok_or_else(|| Error::Corruption("invalid branch timestamp key".into()))?;
    let ts = model::binary::read_u64_be(&rest[..8])?;
    let gen_num = model::binary::read_u64_be(&rest[8..])?;
    Ok((ts, gen_num))
}

/// Prefix for all overlay keys belonging to `branch_id`: `\x82br/<branch_id>\0`.
///
/// Using `\0` as delimiter guarantees prefix-free isolation even when `branch_id` contains `/`.
pub fn branch_overlay_prefix(branch_id: &BranchId) -> Vec<u8> {
    let mut prefix =
        Vec::with_capacity(BRANCH_OVERLAY_PREFIX.len() + branch_id.as_bytes().len() + 1);
    prefix.extend_from_slice(BRANCH_OVERLAY_PREFIX);
    prefix.extend_from_slice(branch_id.as_bytes());
    prefix.push(0);
    prefix
}

/// Full overlay key: `\x82br/<branch_id>\0<user_key>`.
pub fn branch_overlay_key(branch_id: &BranchId, user_key: &[u8]) -> Result<Vec<u8>> {
    let prefix_len = BRANCH_OVERLAY_PREFIX.len() + branch_id.as_bytes().len() + 1;
    let total = prefix_len
        .checked_add(user_key.len())
        .filter(|&len| len <= volume::tree::MAX_KEY_BYTES)
        .ok_or(Error::InvalidArgument(
            "branch overlay key exceeds tree key limit",
        ))?;
    let mut key = Vec::with_capacity(total);
    key.extend_from_slice(BRANCH_OVERLAY_PREFIX);
    key.extend_from_slice(branch_id.as_bytes());
    key.push(0);
    key.extend_from_slice(user_key);
    Ok(key)
}

/// Decode `\x82br/<branch_id>\0<user_key>` into `(BranchId, user_key)`.
pub fn decode_branch_overlay_key(key: &[u8]) -> Result<(BranchId, &[u8])> {
    let rest = key
        .strip_prefix(BRANCH_OVERLAY_PREFIX)
        .ok_or_else(|| Error::Corruption("invalid branch overlay key prefix".into()))?;
    let sep = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| Error::Corruption("missing delimiter in branch overlay key".into()))?;
    let id_str = std::str::from_utf8(&rest[..sep])
        .map_err(|_| Error::Corruption("non-UTF8 branch_id in overlay key".into()))?;
    let branch_id = BranchId::parse(id_str)?;
    Ok((branch_id, &rest[sep + 1..]))
}

/// Prefix for historical COW pre-images of `user_key`: `\x82branch_hist/<user_key>\0`.
pub fn branch_hist_prefix(user_key: &[u8]) -> Result<Vec<u8>> {
    let total = BRANCH_HIST_PREFIX
        .len()
        .checked_add(user_key.len())
        .and_then(|n| n.checked_add(9))
        .filter(|&len| len <= volume::tree::MAX_KEY_BYTES)
        .ok_or(Error::InvalidArgument(
            "branch history key exceeds tree key limit",
        ))?;
    let mut key = Vec::with_capacity(total - 8);
    key.extend_from_slice(BRANCH_HIST_PREFIX);
    key.extend_from_slice(user_key);
    key.push(0);
    Ok(key)
}

/// Full historical pre-image key: `\x82branch_hist/<user_key>\0<write_gen_u64_be>`.
pub fn branch_hist_key(user_key: &[u8], write_gen: u64) -> Result<Vec<u8>> {
    let mut key = branch_hist_prefix(user_key)?;
    key.extend_from_slice(&write_gen.to_be_bytes());
    Ok(key)
}

/// Decode `\x82branch_hist/<user_key>\0<write_gen_u64_be>`.
pub fn decode_branch_hist_key(key: &[u8]) -> Result<(&[u8], u64)> {
    let rest = key
        .strip_prefix(BRANCH_HIST_PREFIX)
        .ok_or_else(|| Error::Corruption("invalid branch history key prefix".into()))?;
    if rest.len() < 9 || rest[rest.len() - 9] != 0 {
        return Err(Error::Corruption(
            "invalid branch history key suffix".into(),
        ));
    }
    let user_key = &rest[..rest.len() - 9];
    let write_gen = model::binary::read_u64_be(&rest[rest.len() - 8..])?;
    Ok((user_key, write_gen))
}

/// Encode a `PreparedReceipt` + optional metadata for GC-tracked branch overlay storage.
pub fn encode_receipt_payload(receipt: &PreparedReceipt, app_meta: &[u8]) -> Result<Vec<u8>> {
    let total = RECEIPT_HEADER_BYTES
        .checked_add(app_meta.len())
        .filter(|&len| len < volume::tree::MAX_VALUE_BYTES)
        .ok_or(Error::InvalidArgument(
            "branch receipt payload exceeds value limit",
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

/// Encode bytes as lowercase hex string.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Decode even-length hex string into raw bytes.
pub fn decode_hex(hex: &str) -> Result<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return Err(Error::InvalidArgument("hex string must have even length"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for &[hi_byte, lo_byte] in hex.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(hi_byte)?;
        let lo = hex_nibble(lo_byte)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::InvalidArgument("invalid hex digit")),
    }
}
