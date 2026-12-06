#![forbid(unsafe_code)]
//! WORM keyspace codecs, branch-lock inspection, and offline/online GC root marking.

use crate::{
    SCAN_PAGE,
    roots::{RootReason, RootReference},
};
use contracts::security_shield::{WORM_LOCK_PREFIX, WormLockRecord};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use volume::Snapshot;

/// Active WORM generation pin prefix: `\x82worm_pin/<gen_u64_be>/<lock_id>`.
pub const WORM_PIN_PREFIX: &[u8] = b"\x82worm_pin/";
/// WORM-pinned `PreparedReceipt` prefix: `\x82worm_rcpt/<lock_id>\0<dataset_be><op_be>`.
pub const WORM_RCPT_PREFIX: &[u8] = b"\x82worm_rcpt/";
pub(super) const WORM_SNAP_PREFIX: &[u8] = b"\x82worm_snap/";
pub(super) const WORM_OBJ_PREFIX: &[u8] = b"\x82worm_obj/";
pub(super) const WORM_BLK_PREFIX: &[u8] = b"\x82worm_blk/";

/// Return the highest `base_generation` pinned by any active WORM lock (`\x82worm_pin/`).
///
/// Uses `may_contain_prefix` for an `O(1)` 0-page-read fast path when no WORM locks exist.
pub fn max_worm_pin_generation(source: &Snapshot) -> Result<Option<u64>> {
    if !source.may_contain_prefix(WORM_PIN_PREFIX) {
        return Ok(None);
    }
    let mut max_gen: Option<u64> = None;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = source.scan_prefix(WORM_PIN_PREFIX, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, _) in &page.entries {
            if !key.starts_with(WORM_PIN_PREFIX) {
                return Ok(max_gen);
            }
            let gen_num = decode_worm_pin_gen(key)?;
            max_gen = Some(max_gen.map_or(gen_num, |cur| cur.max(gen_num)));
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(max_gen)
}

/// Count active WORM generation pins (`\x82worm_pin/`).
pub fn worm_pin_count(source: &Snapshot) -> Result<u64> {
    if !source.may_contain_prefix(WORM_PIN_PREFIX) {
        return Ok(0);
    }
    let mut count = 0u64;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = source.scan_prefix(WORM_PIN_PREFIX, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, _) in &page.entries {
            if !key.starts_with(WORM_PIN_PREFIX) {
                return Ok(count);
            }
            decode_worm_pin_gen(key)?;
            count = count.saturating_add(1);
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(count)
}

/// Emit all `PreparedReceipt`s pinned by active WORM locks (`\x82worm_rcpt/` and `\x82worm_pin/`).
pub fn visit_worm_live_receipts(
    source: &Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    let active_locks: std::collections::BTreeSet<String> =
        if source.may_contain_prefix(WORM_RCPT_PREFIX) {
            list_worm_locks_from_snapshot(source)?
                .into_iter()
                .map(|record| record.lock_id)
                .collect()
        } else {
            std::collections::BTreeSet::new()
        };
    if !active_locks.is_empty() {
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = source.scan_prefix(WORM_RCPT_PREFIX, cursor.as_deref(), SCAN_PAGE)?;
            if page.entries.is_empty() {
                break;
            }
            for (key, value) in &page.entries {
                if !key.starts_with(WORM_RCPT_PREFIX) {
                    break;
                }
                let lock_id = decode_worm_rcpt_lock_id(key)?;
                if !active_locks.contains(lock_id) {
                    continue;
                }
                let receipt = decode_receipt(value)?;
                emit(RootReference {
                    receipt,
                    reason: RootReason::Live,
                })?;
            }
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }
    }
    if let Some(max_pin) = max_worm_pin_generation(source)? {
        crate::branch::visit_pinned_base_stages(source, max_pin, emit)?;
    }
    Ok(())
}

/// Check if `branch_id` is currently protected by any active WORM lock record in `source`.
pub fn is_branch_worm_locked(source: &Snapshot, branch_id: &str) -> Result<bool> {
    if !source.may_contain_prefix(WORM_LOCK_PREFIX) {
        return Ok(false);
    }
    let locks = list_worm_locks_from_snapshot(source)?;
    Ok(locks
        .iter()
        .any(|lock| lock.target.branch_id.as_deref() == Some(branch_id)))
}

pub(super) fn list_worm_locks_from_snapshot(snap: &Snapshot) -> Result<Vec<WormLockRecord>> {
    if !snap.may_contain_prefix(WORM_LOCK_PREFIX) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(WORM_LOCK_PREFIX, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, value) in &page.entries {
            if !key.starts_with(WORM_LOCK_PREFIX) {
                return Ok(out);
            }
            let record = super::codec::decode_worm_lock(value)?;
            out.push(record);
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(out)
}

pub(super) fn worm_lock_key(lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORM_LOCK_PREFIX.len() + lock_id.len());
    key.extend_from_slice(WORM_LOCK_PREFIX);
    key.extend_from_slice(lock_id.as_bytes());
    key
}

pub(super) fn worm_pin_key(generation: u64, lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORM_PIN_PREFIX.len() + 8 + 1 + lock_id.len());
    key.extend_from_slice(WORM_PIN_PREFIX);
    key.extend_from_slice(&generation.to_be_bytes());
    key.push(b'/');
    key.extend_from_slice(lock_id.as_bytes());
    key
}

fn decode_worm_pin_gen(key: &[u8]) -> Result<u64> {
    let rest = key
        .strip_prefix(WORM_PIN_PREFIX)
        .filter(|r| r.len() >= 10 && r[8] == b'/')
        .ok_or_else(|| Error::Corruption("invalid WORM pin key".into()))?;
    model::binary::read_u64_be(&rest[..8])
}

pub(super) fn worm_rcpt_prefix(lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORM_RCPT_PREFIX.len() + lock_id.len() + 1);
    key.extend_from_slice(WORM_RCPT_PREFIX);
    key.extend_from_slice(lock_id.as_bytes());
    key.push(0);
    key
}

pub(super) fn worm_rcpt_key(lock_id: &str, receipt: &PreparedReceipt) -> Vec<u8> {
    let mut key = worm_rcpt_prefix(lock_id);
    key.extend_from_slice(&receipt.dataset_id.0.to_be_bytes());
    key.extend_from_slice(&receipt.operation_id.0.to_be_bytes());
    key
}

fn decode_worm_rcpt_lock_id(key: &[u8]) -> Result<&str> {
    let rest = key
        .strip_prefix(WORM_RCPT_PREFIX)
        .ok_or_else(|| Error::Corruption("invalid WORM receipt key prefix".into()))?;
    let sep = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| Error::Corruption("missing delimiter in WORM receipt key".into()))?;
    std::str::from_utf8(&rest[..sep])
        .map_err(|_| Error::Corruption("non-UTF8 lock_id in WORM receipt key".into()))
}

pub(super) fn worm_snap_key(lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORM_SNAP_PREFIX.len() + lock_id.len());
    key.extend_from_slice(WORM_SNAP_PREFIX);
    key.extend_from_slice(lock_id.as_bytes());
    key
}

pub(super) fn worm_obj_prefix(lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORM_OBJ_PREFIX.len() + lock_id.len() + 1);
    key.extend_from_slice(WORM_OBJ_PREFIX);
    key.extend_from_slice(lock_id.as_bytes());
    key.push(0);
    key
}

pub(super) fn worm_obj_key(lock_id: &str, idx: u64) -> Vec<u8> {
    let mut key = worm_obj_prefix(lock_id);
    key.extend_from_slice(&idx.to_be_bytes());
    key
}

pub(super) fn worm_blk_prefix(lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORM_BLK_PREFIX.len() + lock_id.len() + 1);
    key.extend_from_slice(WORM_BLK_PREFIX);
    key.extend_from_slice(lock_id.as_bytes());
    key.push(0);
    key
}

pub(super) fn worm_blk_key(lock_id: &str, blake3_hex: &str) -> Vec<u8> {
    let mut key = worm_blk_prefix(lock_id);
    key.extend_from_slice(blake3_hex.as_bytes());
    key
}

pub(super) fn encode_receipt(receipt: &PreparedReceipt) -> [u8; 64] {
    let mut buf = [0u8; 64];
    buf[..8].copy_from_slice(&receipt.dataset_id.0.to_be_bytes());
    buf[8..24].copy_from_slice(&receipt.operation_id.0.to_be_bytes());
    buf[24..56].copy_from_slice(&receipt.content_hash.0);
    buf[56..64].copy_from_slice(&receipt.logical_bytes.to_be_bytes());
    buf
}

fn decode_receipt(bytes: &[u8]) -> Result<PreparedReceipt> {
    if bytes.len() != 64 {
        return Err(Error::Corruption("invalid WORM receipt payload".into()));
    }
    Ok(PreparedReceipt {
        dataset_id: DatasetId(model::binary::read_u64_be(&bytes[..8])?),
        operation_id: OperationId(model::binary::read_u128_be(&bytes[8..24])?),
        content_hash: ChunkId(model::binary::read_bytes::<32>(&bytes[24..56])?),
        logical_bytes: model::binary::read_u64_be(&bytes[56..64])?,
    })
}
