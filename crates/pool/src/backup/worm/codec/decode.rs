#![forbid(unsafe_code)]
//! Fail-closed binary decoding and BLAKE3 chunk verification for WORM backups.

use super::{
    MAX_WORM_BRANCH_ID_BYTES, MAX_WORM_LOCK_BYTES, MAX_WORM_OBJ_ENTRY_BYTES,
    MAX_WORM_OBJECT_EXTENTS, MAX_WORM_OBJECT_KEY_BYTES, MAX_WORM_SNAP_HEADER_BYTES,
    WORM_LOCK_MAGIC, WORM_LOCK_VERSION, WORM_OBJ_MAGIC, WORM_OBJ_VERSION, WORM_SNAP_MAGIC,
    WORM_SNAP_VERSION, WormSnapshotHeader,
};
use crate::backup::{BackupObjectEntry, BlockExtent, worm::roots::worm_blk_key};
use contracts::security_shield::{
    MAX_SHIELD_ID_BYTES, MAX_SHIELD_TEXT_BYTES, WormLockRecord, WormLockTarget,
};
use model::{
    Error, Result,
    binary::{BinaryReader, Decode, Endian, decode_sealed_frame, open_sealed_frame},
};
use volume::Snapshot;

impl Decode for WormSnapshotHeader {
    fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
        let lock_id = r
            .read_str_u16(MAX_SHIELD_ID_BYTES, "worm lock_id", Endian::Little)?
            .to_owned();
        let snapshot_id = r
            .read_str_u16(MAX_SHIELD_ID_BYTES, "worm snapshot_id", Endian::Little)?
            .to_owned();
        let object_count = r.read_u64_le()?;
        let total_bytes = r.read_u64_le()?;
        let manifest_blake3 = r.read_bytes::<32>()?;
        Ok(Self {
            lock_id,
            snapshot_id,
            object_count,
            total_bytes,
            manifest_blake3,
        })
    }
}

impl Decode for BackupObjectEntry {
    fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
        let dataset_id = r.read_u64_le()?;
        let key = r
            .read_str_u16(MAX_WORM_OBJECT_KEY_BYTES, "worm object key", Endian::Little)?
            .to_owned();
        let generation = r.read_u64_le()?;
        let total_bytes = r.read_u64_le()?;
        let content_blake3_hex = blake3::Hash::from_bytes(r.read_bytes::<32>()?)
            .to_hex()
            .to_string();
        let extent_count =
            r.read_len_u32(MAX_WORM_OBJECT_EXTENTS, "worm extents", Endian::Little)?;
        let mut extents = Vec::with_capacity(extent_count);
        for _ in 0..extent_count {
            let offset = r.read_u64_le()?;
            let len = r.read_u32_le()?;
            let blake3_hex = blake3::Hash::from_bytes(r.read_bytes::<32>()?)
                .to_hex()
                .to_string();
            extents.push(BlockExtent {
                offset,
                len,
                blake3_hex,
            });
        }
        Ok(Self {
            dataset_id,
            key,
            generation,
            total_bytes,
            content_blake3_hex,
            extents,
        })
    }
}

pub(in crate::backup::worm) fn decode_worm_lock(bytes: &[u8]) -> Result<WormLockRecord> {
    if bytes.len() > MAX_WORM_LOCK_BYTES {
        return Err(Error::Corruption(
            "corrupt WORM lock record: exceeds 16 KiB bound".into(),
        ));
    }
    let mut r = open_sealed_frame(
        bytes,
        WORM_LOCK_MAGIC,
        WORM_LOCK_VERSION,
        Endian::Little,
        "WORM lock record",
    )?;
    let lock_id = r
        .read_str_u16(MAX_SHIELD_ID_BYTES, "worm lock_id", Endian::Little)?
        .to_owned();
    let scope = r
        .read_str_u16(MAX_SHIELD_TEXT_BYTES, "worm scope", Endian::Little)?
        .to_owned();
    let snapshot_id = r
        .read_str_u16(MAX_SHIELD_ID_BYTES, "worm snapshot_id", Endian::Little)?
        .to_owned();
    let branch_id = r
        .read_opt_str_u16(MAX_WORM_BRANCH_ID_BYTES, "worm branch_id", Endian::Little)?
        .map(str::to_owned);
    let base_generation = r.read_u64_le()?;
    let retain_until_ms = r.read_u64_le()?;
    let sealed_at_ms = r.read_u64_le()?;
    let reason = r
        .read_str_u16(MAX_SHIELD_TEXT_BYTES, "worm reason", Endian::Little)?
        .to_owned();
    let principal_id = r
        .read_str_u16(MAX_SHIELD_ID_BYTES, "worm principal_id", Endian::Little)?
        .to_owned();
    let sealed_by = r
        .read_str_u16(MAX_SHIELD_ID_BYTES, "worm sealed_by", Endian::Little)?
        .to_owned();
    let record = WormLockRecord {
        lock_id,
        target: WormLockTarget {
            scope,
            snapshot_id,
            branch_id,
            base_generation,
            principal_id,
            reason,
        },
        retain_until_ms,
        sealed_at_ms,
        sealed_by,
    };
    r.finish()?;
    record
        .validate()
        .map_err(|_| Error::Corruption("corrupt WORM lock record fields".into()))?;
    Ok(record)
}

pub(in crate::backup::worm) fn decode_worm_snapshot_header(
    bytes: &[u8],
) -> Result<WormSnapshotHeader> {
    if bytes.len() > MAX_WORM_SNAP_HEADER_BYTES {
        return Err(Error::Corruption(
            "corrupt WORM snapshot manifest header: exceeds 4 KiB bound".into(),
        ));
    }
    decode_sealed_frame(
        bytes,
        WORM_SNAP_MAGIC,
        WORM_SNAP_VERSION,
        Endian::Little,
        "WORM snapshot manifest header",
    )
}

pub(in crate::backup::worm) fn decode_worm_object_entry(bytes: &[u8]) -> Result<BackupObjectEntry> {
    if bytes.len() > MAX_WORM_OBJ_ENTRY_BYTES {
        return Err(Error::Corruption(
            "corrupt WORM object entry: exceeds 4 MiB bound".into(),
        ));
    }
    decode_sealed_frame(
        bytes,
        WORM_OBJ_MAGIC,
        WORM_OBJ_VERSION,
        Endian::Little,
        "WORM object entry",
    )
}

pub(in crate::backup::worm) fn verify_and_assemble_object(
    snap: &Snapshot,
    lock_id: &str,
    entry: &BackupObjectEntry,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(entry.total_bytes as usize);
    let mut expected_offset = 0u64;
    for ext in &entry.extents {
        if ext.offset != expected_offset {
            return Err(Error::Corruption(
                format!("non-contiguous WORM extent offset in '{}'", entry.key).into(),
            ));
        }
        let blk_raw = snap
            .get(&worm_blk_key(lock_id, &ext.blake3_hex))?
            .ok_or_else(|| {
                Error::Corruption(
                    format!("missing WORM chunk {} for '{}'", ext.blake3_hex, entry.key).into(),
                )
            })?;
        if blk_raw.len() != ext.len as usize {
            return Err(Error::Corruption(
                format!("WORM chunk length mismatch for '{}'", entry.key).into(),
            ));
        }
        if blake3::hash(&blk_raw).to_hex().as_str() != ext.blake3_hex {
            return Err(Error::Corruption(
                format!("WORM chunk BLAKE3 mismatch for '{}'", entry.key).into(),
            ));
        }
        buf.extend_from_slice(&blk_raw);
        expected_offset += u64::from(ext.len);
    }
    if buf.len() as u64 != entry.total_bytes {
        return Err(Error::Corruption(
            format!("WORM restored object '{}' byte length mismatch", entry.key).into(),
        ));
    }
    if blake3::hash(&buf).to_hex().as_str() != entry.content_blake3_hex {
        return Err(Error::Corruption(
            format!(
                "WORM restored object '{}' content BLAKE3 mismatch",
                entry.key
            )
            .into(),
        ));
    }
    Ok(buf)
}
