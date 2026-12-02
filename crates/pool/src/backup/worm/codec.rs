#![forbid(unsafe_code)]
//! WORM snapshot manifest/object encoding, validation, and BLAKE3 verification helpers.

use super::{
    SealWormSnapshotReq,
    roots::{worm_blk_key, worm_obj_key, worm_pin_key, worm_snap_key},
};
use crate::backup::{BackupObjectInput, BlockExtent, validate_snapshot_id};
use contracts::security_shield::WormLockRecord;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use volume::Snapshot;

pub(super) const WORM_BLOCK_BYTES: usize = 32 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct WormSnapshotHeader {
    pub(super) version: u32,
    pub(super) lock_id: String,
    pub(super) snapshot_id: String,
    pub(super) object_count: u64,
    pub(super) total_bytes: u64,
    pub(super) manifest_blake3_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct WormObjectEntry {
    pub(super) dataset_id: u64,
    pub(super) key: String,
    pub(super) generation: u64,
    pub(super) total_bytes: u64,
    pub(super) content_blake3_hex: String,
    pub(super) extents: Vec<BlockExtent>,
}

pub(super) fn build_and_validate_lock_record(req: &SealWormSnapshotReq) -> Result<WormLockRecord> {
    if req.retain_secs == 0 {
        return Err(Error::InvalidArgument("worm retain_secs must be >= 1"));
    }
    validate_snapshot_id(&req.snapshot_id)?;
    let retain_until_ms = req
        .sealed_at_ms
        .checked_add(req.retain_secs.saturating_mul(1000))
        .ok_or(Error::InvalidArgument("worm retain_until_ms overflow"))?;
    let record = WormLockRecord {
        lock_id: req.lock_id.clone(),
        scope: req.scope.clone(),
        snapshot_id: req.snapshot_id.clone(),
        branch_id: req.branch_id.clone(),
        base_generation: req.base_generation,
        retain_until_ms,
        sealed_at_ms: req.sealed_at_ms,
        reason: req.reason.clone(),
        principal_id: req.principal_id.clone(),
        sealed_by: req.sealed_by.clone(),
    };
    record.validate()?;
    Ok(record)
}

pub(super) fn sort_and_validate_objects(
    objects: &[BackupObjectInput],
) -> Result<Vec<&BackupObjectInput>> {
    let mut sorted: Vec<&BackupObjectInput> = objects.iter().collect();
    sorted.sort_by(|a, b| {
        a.dataset_id
            .cmp(&b.dataset_id)
            .then_with(|| a.key.cmp(&b.key))
    });
    for pair in sorted.windows(2) {
        if pair[0].dataset_id == pair[1].dataset_id && pair[0].key == pair[1].key {
            return Err(Error::InvalidArgument(
                "duplicate (dataset_id, key) in WORM snapshot input",
            ));
        }
    }
    Ok(sorted)
}

pub(super) fn encode_worm_objects(
    lock_id: &str,
    sorted_objects: &[&BackupObjectInput],
    kv_writes: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(u64, u64, String)> {
    let mut seen_blocks: BTreeSet<String> = BTreeSet::new();
    let mut total_bytes = 0u64;
    let mut manifest_hasher = blake3::Hasher::new();

    for (idx, obj) in sorted_objects.iter().enumerate() {
        let content_hash = blake3::hash(&obj.payload).to_hex().to_string();
        let mut extents = Vec::new();
        let mut offset = 0u64;
        for block in obj.payload.chunks(WORM_BLOCK_BYTES) {
            let hex = blake3::hash(block).to_hex().to_string();
            let len = block.len() as u32;
            extents.push(BlockExtent {
                offset,
                len,
                blake3_hex: hex.clone(),
            });
            offset += u64::from(len);
            if seen_blocks.insert(hex.clone()) {
                kv_writes.push((worm_blk_key(lock_id, &hex), block.to_vec()));
            }
        }
        let entry = WormObjectEntry {
            dataset_id: obj.dataset_id,
            key: obj.key.clone(),
            generation: obj.generation,
            total_bytes: obj.payload.len() as u64,
            content_blake3_hex: content_hash,
            extents,
        };
        let encoded_entry = serde_json::to_vec(&entry).map_err(|e| Error::Backend(Box::new(e)))?;
        manifest_hasher.update(&(idx as u64).to_be_bytes());
        manifest_hasher.update(&encoded_entry);
        kv_writes.push((worm_obj_key(lock_id, idx as u64), encoded_entry));
        total_bytes = total_bytes.saturating_add(entry.total_bytes);
    }

    Ok((
        sorted_objects.len() as u64,
        total_bytes,
        manifest_hasher.finalize().to_hex().to_string(),
    ))
}

pub(super) fn append_manifest_and_pin_writes(
    record: &WormLockRecord,
    object_count: u64,
    total_bytes: u64,
    manifest_blake3_hex: String,
    kv_writes: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<()> {
    let header = WormSnapshotHeader {
        version: 1,
        lock_id: record.lock_id.clone(),
        snapshot_id: record.snapshot_id.clone(),
        object_count,
        total_bytes,
        manifest_blake3_hex,
    };
    let encoded_header = serde_json::to_vec(&header).map_err(|e| Error::Backend(Box::new(e)))?;
    kv_writes.push((worm_snap_key(&record.lock_id), encoded_header));

    let mut pin_payload = [0u8; 16];
    pin_payload[..8].copy_from_slice(&record.sealed_at_ms.to_be_bytes());
    pin_payload[8..].copy_from_slice(&record.retain_until_ms.to_be_bytes());
    kv_writes.push((
        worm_pin_key(record.base_generation, &record.lock_id),
        pin_payload.to_vec(),
    ));
    Ok(())
}

pub(super) fn verify_and_assemble_object(
    snap: &Snapshot,
    lock_id: &str,
    entry: &WormObjectEntry,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(entry.total_bytes as usize);
    let mut expected_offset = 0u64;
    for ext in &entry.extents {
        if ext.offset != expected_offset {
            return Err(Error::Corruption(format!(
                "non-contiguous WORM extent offset in '{}'",
                entry.key
            )));
        }
        let blk_raw = snap
            .get(&worm_blk_key(lock_id, &ext.blake3_hex))?
            .ok_or_else(|| {
                Error::Corruption(format!(
                    "missing WORM chunk {} for '{}'",
                    ext.blake3_hex, entry.key
                ))
            })?;
        if blk_raw.len() != ext.len as usize {
            return Err(Error::Corruption(format!(
                "WORM chunk length mismatch for '{}'",
                entry.key
            )));
        }
        let actual_blk_hex = blake3::hash(&blk_raw).to_hex().to_string();
        if actual_blk_hex != ext.blake3_hex {
            return Err(Error::Corruption(format!(
                "WORM chunk BLAKE3 mismatch for '{}'",
                entry.key
            )));
        }
        buf.extend_from_slice(&blk_raw);
        expected_offset += u64::from(ext.len);
    }
    if buf.len() as u64 != entry.total_bytes {
        return Err(Error::Corruption(format!(
            "WORM restored object '{}' byte length mismatch",
            entry.key
        )));
    }
    let actual_obj_hex = blake3::hash(&buf).to_hex().to_string();
    if actual_obj_hex != entry.content_blake3_hex {
        return Err(Error::Corruption(format!(
            "WORM restored object '{}' content BLAKE3 mismatch",
            entry.key
        )));
    }
    Ok(buf)
}
