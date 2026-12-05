#![forbid(unsafe_code)]
//! Binary encoding, lock-record validation, and snapshot write assembly for WORM backups.

use super::{
    MAX_WORM_BRANCH_ID_BYTES, MAX_WORM_LOCK_BYTES, MAX_WORM_OBJ_ENTRY_BYTES,
    MAX_WORM_OBJECT_EXTENTS, MAX_WORM_OBJECT_KEY_BYTES, MAX_WORM_SNAP_HEADER_BYTES,
    WORM_BLOCK_BYTES, WORM_LOCK_MAGIC, WORM_LOCK_VERSION, WORM_OBJ_MAGIC, WORM_OBJ_VERSION,
    WORM_SNAP_MAGIC, WORM_SNAP_VERSION, WormSnapshotHeader,
};
use crate::backup::{
    BackupObjectEntry, BackupObjectInput, BlockExtent, validate_snapshot_id,
    worm::{
        SealWormSnapshotReq,
        roots::{worm_blk_key, worm_obj_key, worm_pin_key, worm_snap_key},
    },
};
use contracts::security_shield::{MAX_SHIELD_ID_BYTES, MAX_SHIELD_TEXT_BYTES, WormLockRecord};
use model::{
    Error, Result,
    binary::{BinaryWriter, Encode, Endian, encode_sealed_frame, seal_versioned_frame},
};
use std::collections::BTreeSet;

fn parse_blake3_hex(hex: &str, label: &'static str) -> Result<[u8; 32]> {
    let hash = blake3::Hash::from_hex(hex).map_err(|_| Error::InvalidArgument(label.into()))?;
    Ok(*hash.as_bytes())
}

impl Encode for WormSnapshotHeader {
    fn encode(&self, w: &mut BinaryWriter) -> Result<()> {
        w.write_str_u16(
            &self.lock_id,
            MAX_SHIELD_ID_BYTES,
            "worm lock_id",
            Endian::Little,
        )?;
        w.write_str_u16(
            &self.snapshot_id,
            MAX_SHIELD_ID_BYTES,
            "worm snapshot_id",
            Endian::Little,
        )?;
        w.write_u64_le(self.object_count);
        w.write_u64_le(self.total_bytes);
        w.write_bytes(&self.manifest_blake3);
        Ok(())
    }
}

impl Encode for BackupObjectEntry {
    fn encode(&self, w: &mut BinaryWriter) -> Result<()> {
        w.write_u64_le(self.dataset_id);
        w.write_str_u16(
            &self.key,
            MAX_WORM_OBJECT_KEY_BYTES,
            "worm object key",
            Endian::Little,
        )?;
        w.write_u64_le(self.generation);
        w.write_u64_le(self.total_bytes);
        w.write_bytes(&parse_blake3_hex(
            &self.content_blake3_hex,
            "invalid worm object content_blake3_hex",
        )?);
        w.write_len_u32(
            self.extents.len(),
            MAX_WORM_OBJECT_EXTENTS,
            "worm extents",
            Endian::Little,
        )?;
        for ext in &self.extents {
            w.write_u64_le(ext.offset);
            w.write_u32_le(ext.len);
            w.write_bytes(&parse_blake3_hex(
                &ext.blake3_hex,
                "invalid worm extent blake3_hex",
            )?);
        }
        Ok(())
    }
}

pub(in crate::backup::worm) fn encode_worm_lock(record: &WormLockRecord) -> Result<Vec<u8>> {
    record.validate()?;
    let target = &record.target;
    let hint = 64
        + record.lock_id.len()
        + target.scope.len()
        + target.snapshot_id.len()
        + target.branch_id.as_ref().map_or(0, String::len)
        + target.reason.len()
        + target.principal_id.len()
        + record.sealed_by.len();
    let frame = seal_versioned_frame(
        WORM_LOCK_MAGIC,
        WORM_LOCK_VERSION,
        Endian::Little,
        hint,
        |w| {
            w.write_str_u16(
                &record.lock_id,
                MAX_SHIELD_ID_BYTES,
                "worm lock_id",
                Endian::Little,
            )?;
            w.write_str_u16(
                &target.scope,
                MAX_SHIELD_TEXT_BYTES,
                "worm scope",
                Endian::Little,
            )?;
            w.write_str_u16(
                &target.snapshot_id,
                MAX_SHIELD_ID_BYTES,
                "worm snapshot_id",
                Endian::Little,
            )?;
            w.write_opt_str_u16(
                target.branch_id.as_deref(),
                MAX_WORM_BRANCH_ID_BYTES,
                "worm branch_id",
                Endian::Little,
            )?;
            w.write_u64_le(target.base_generation);
            w.write_u64_le(record.retain_until_ms);
            w.write_u64_le(record.sealed_at_ms);
            w.write_str_u16(
                &target.reason,
                MAX_SHIELD_TEXT_BYTES,
                "worm reason",
                Endian::Little,
            )?;
            w.write_str_u16(
                &target.principal_id,
                MAX_SHIELD_ID_BYTES,
                "worm principal_id",
                Endian::Little,
            )?;
            w.write_str_u16(
                &record.sealed_by,
                MAX_SHIELD_ID_BYTES,
                "worm sealed_by",
                Endian::Little,
            )?;
            Ok(())
        },
    )?;
    if frame.len() > MAX_WORM_LOCK_BYTES {
        return Err(Error::InvalidArgument(
            "serialized WORM lock record exceeds 16 KiB bound".into(),
        ));
    }
    Ok(frame)
}

pub(in crate::backup::worm) fn encode_worm_snapshot_header(
    header: &WormSnapshotHeader,
) -> Result<Vec<u8>> {
    let hint = 52 + header.lock_id.len() + header.snapshot_id.len();
    let frame = encode_sealed_frame(
        WORM_SNAP_MAGIC,
        WORM_SNAP_VERSION,
        Endian::Little,
        hint,
        header,
    )?;
    if frame.len() > MAX_WORM_SNAP_HEADER_BYTES {
        return Err(Error::InvalidArgument(
            "serialized WORM snapshot header exceeds 4 KiB bound".into(),
        ));
    }
    Ok(frame)
}

pub(in crate::backup::worm) fn encode_worm_object_entry(
    entry: &BackupObjectEntry,
) -> Result<Vec<u8>> {
    let hint = 62 + entry.key.len() + entry.extents.len().saturating_mul(44);
    let frame = encode_sealed_frame(
        WORM_OBJ_MAGIC,
        WORM_OBJ_VERSION,
        Endian::Little,
        hint,
        entry,
    )?;
    if frame.len() > MAX_WORM_OBJ_ENTRY_BYTES {
        return Err(Error::InvalidArgument(
            "serialized WORM object entry exceeds 4 MiB bound".into(),
        ));
    }
    Ok(frame)
}

pub(in crate::backup::worm) fn build_and_validate_lock_record(
    req: &SealWormSnapshotReq,
) -> Result<WormLockRecord> {
    if req.retain_secs == 0 {
        return Err(Error::InvalidArgument(
            "worm retain_secs must be >= 1".into(),
        ));
    }
    validate_snapshot_id(&req.target.snapshot_id)?;
    let retain_until_ms = req
        .sealed_at_ms
        .checked_add(req.retain_secs.saturating_mul(1000))
        .ok_or(Error::InvalidArgument(
            "worm retain_until_ms overflow".into(),
        ))?;
    let record = WormLockRecord {
        lock_id: req.lock_id.clone(),
        target: req.target.clone(),
        retain_until_ms,
        sealed_at_ms: req.sealed_at_ms,
        sealed_by: req.sealed_by.clone(),
    };
    record.validate()?;
    Ok(record)
}

pub(in crate::backup::worm) fn sort_and_validate_objects(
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
                "duplicate (dataset_id, key) in WORM snapshot input".into(),
            ));
        }
    }
    Ok(sorted)
}

pub(in crate::backup::worm) fn encode_worm_objects(
    lock_id: &str,
    sorted_objects: &[&BackupObjectInput],
    kv_writes: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(u64, u64, [u8; 32])> {
    let mut seen_blocks: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut total_bytes = 0u64;
    let mut manifest_hasher = blake3::Hasher::new();

    for (idx, obj) in sorted_objects.iter().enumerate() {
        let content_blake3_hex = blake3::hash(&obj.payload).to_hex().to_string();
        let mut extents = Vec::new();
        let mut offset = 0u64;
        for block in obj.payload.chunks(WORM_BLOCK_BYTES) {
            let digest = blake3::hash(block);
            let hash_bytes = *digest.as_bytes();
            let hex = digest.to_hex().to_string();
            let len = model::binary::checked_u32_len(block.len(), "WORM backup block")?;
            if seen_blocks.insert(hash_bytes) {
                kv_writes.push((worm_blk_key(lock_id, &hex), block.to_vec()));
            }
            extents.push(BlockExtent {
                offset,
                len,
                blake3_hex: hex,
            });
            offset += u64::from(len);
        }
        let entry = BackupObjectEntry {
            dataset_id: obj.dataset_id,
            key: obj.key.clone(),
            generation: obj.generation,
            total_bytes: obj.payload.len() as u64,
            content_blake3_hex,
            extents,
        };
        let encoded_entry = encode_worm_object_entry(&entry)?;
        manifest_hasher.update(&(idx as u64).to_be_bytes());
        manifest_hasher.update(&encoded_entry);
        kv_writes.push((worm_obj_key(lock_id, idx as u64), encoded_entry));
        total_bytes = total_bytes.saturating_add(entry.total_bytes);
    }

    Ok((
        sorted_objects.len() as u64,
        total_bytes,
        *manifest_hasher.finalize().as_bytes(),
    ))
}

pub(in crate::backup::worm) fn append_manifest_and_pin_writes(
    record: &WormLockRecord,
    object_count: u64,
    total_bytes: u64,
    manifest_blake3: [u8; 32],
    kv_writes: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<()> {
    let header = WormSnapshotHeader {
        lock_id: record.lock_id.clone(),
        snapshot_id: record.target.snapshot_id.clone(),
        object_count,
        total_bytes,
        manifest_blake3,
    };
    let encoded_header = encode_worm_snapshot_header(&header)?;
    kv_writes.push((worm_snap_key(&record.lock_id), encoded_header));

    let mut pin_payload = [0u8; 16];
    pin_payload[..8].copy_from_slice(&record.sealed_at_ms.to_be_bytes());
    pin_payload[8..].copy_from_slice(&record.retain_until_ms.to_be_bytes());
    kv_writes.push((
        worm_pin_key(record.target.base_generation, &record.lock_id),
        pin_payload.to_vec(),
    ));
    Ok(())
}
