#![forbid(unsafe_code)]
//! Fail-closed binary decoding and BLAKE3 chunk verification for WORM backups.

use super::{
    MAX_INLINE_WORM_EXTENTS, MAX_WORM_BRANCH_ID_BYTES, MAX_WORM_LOCK_BYTES,
    MAX_WORM_OBJ_ENTRY_BYTES, MAX_WORM_OBJECT_KEY_BYTES, MAX_WORM_SNAP_HEADER_BYTES,
    WORM_LOCK_MAGIC, WORM_LOCK_VERSION, WORM_OBJ_MAGIC, WORM_OBJ_VERSION, WORM_SNAP_MAGIC,
    WORM_SNAP_VERSION, WormObjectEntry, WormSnapshotHeader,
};
use crate::{
    backup::worm::roots::decode_receipt,
    blob::{format as blob_format, keys as blob_keys},
};
use contracts::{
    security_shield::{MAX_SHIELD_ID_BYTES, MAX_SHIELD_TEXT_BYTES, WormLockRecord, WormLockTarget},
    slab::{ExtentPtr, SlabPort},
};
use model::{
    Error, MAX_META_BYTES, Result,
    binary::{BinaryReader, Decode, Endian, decode_sealed_frame, open_sealed_frame},
    crypto::ct_eq,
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

impl Decode for WormObjectEntry {
    fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
        let dataset_id = r.read_u64_le()?;
        let key = r
            .read_str_u16(MAX_WORM_OBJECT_KEY_BYTES, "worm object key", Endian::Little)?
            .to_owned();
        let generation = r.read_u64_le()?;
        let total_bytes = r.read_u64_le()?;
        let content_blake3 = r.read_bytes::<32>()?;
        let receipt = match r.read_u8()? {
            0 => None,
            1 => Some(decode_receipt(&r.read_bytes::<64>()?)?),
            _ => {
                return Err(Error::Corruption(
                    "invalid WORM object entry receipt flag".into(),
                ));
            }
        };
        let meta_len =
            r.read_len_u32(MAX_META_BYTES, "worm application_metadata", Endian::Little)?;
        let application_metadata = r.read_slice(meta_len)?.to_vec();
        let extents_via_receipt = match r.read_u8()? {
            0 => false,
            1 => true,
            _ => {
                return Err(Error::Corruption(
                    "invalid WORM object entry extents flag".into(),
                ));
            }
        };
        let extent_count =
            r.read_len_u32(MAX_INLINE_WORM_EXTENTS, "worm extents", Endian::Little)?;
        let mut extents = Vec::with_capacity(extent_count);
        for _ in 0..extent_count {
            let ptr_len = usize::from(r.read_u16_le()?);
            let ptr = ExtentPtr::decode(r.read_slice(ptr_len)?)?;
            ptr.validate()?;
            extents.push(ptr);
        }
        if extents_via_receipt && (receipt.is_none() || !extents.is_empty()) {
            return Err(Error::Corruption(
                "invalid WORM object entry receipt-backed extent flags".into(),
            ));
        }
        Ok(Self {
            dataset_id,
            key,
            generation,
            total_bytes,
            content_blake3,
            receipt,
            application_metadata,
            extents_via_receipt,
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

pub(in crate::backup::worm) fn decode_worm_object_entry(bytes: &[u8]) -> Result<WormObjectEntry> {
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

pub(in crate::backup::worm) fn resolve_entry_extents(
    snap: &Snapshot,
    entry: &WormObjectEntry,
) -> Result<Vec<ExtentPtr>> {
    if !entry.extents_via_receipt {
        let sum: u64 = entry
            .extents
            .iter()
            .try_fold(0u64, |acc, p| acc.checked_add(u64::from(p.raw_len)))
            .ok_or_else(|| Error::Corruption("WORM extent byte total overflow".into()))?;
        if sum != entry.total_bytes {
            return Err(Error::Corruption(
                format!("WORM object '{}' extent byte total mismatch", entry.key).into(),
            ));
        }
        return Ok(entry.extents.clone());
    }
    let Some(rcpt) = &entry.receipt else {
        return Err(Error::Corruption(
            "WORM receipt-backed object missing receipt".into(),
        ));
    };
    let stage_bytes = snap
        .get(&blob_keys::stage(rcpt.dataset_id, rcpt.operation_id))?
        .ok_or_else(|| Error::Corruption("WORM pinned receipt missing native blob stage".into()))?;
    let stage = blob_format::Stage::decode(&stage_bytes)?;
    let body = stage.manifest_id(rcpt.operation_id);
    let prefix = blob_keys::manifest_prefix(rcpt.dataset_id, body);
    let mut rows = snap.try_clone()?.export(Some(&prefix))?;
    let mut ptrs = Vec::new();
    let mut expected_offset = 0u64;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&prefix) {
            break;
        }
        if blob_keys::offset(row.key(), &prefix)? != expected_offset {
            return Err(Error::Corruption(
                "WORM manifest continuity mismatch".into(),
            ));
        }
        let block = blob_format::Block::decode(row.value())?;
        for ptr in block.ptrs {
            ptr.validate()?;
            expected_offset = expected_offset
                .checked_add(u64::from(ptr.raw_len))
                .ok_or_else(|| Error::Corruption("WORM manifest offset overflow".into()))?;
            ptrs.push(ptr);
        }
    }
    if expected_offset != entry.total_bytes || ptrs.len() as u64 != stage.chunks {
        return Err(Error::Corruption(
            format!("WORM object '{}' manifest length mismatch", entry.key).into(),
        ));
    }
    Ok(ptrs)
}

pub(in crate::backup::worm) fn assemble_and_verify_payload(
    slab: &dyn SlabPort,
    entry: &WormObjectEntry,
    extents: &[ExtentPtr],
) -> Result<Vec<u8>> {
    if entry.total_bytes == 0 {
        if !ct_eq(blake3::hash(b"").as_bytes(), &entry.content_blake3) {
            return Err(Error::Corruption(
                format!(
                    "WORM restored object '{}' content BLAKE3 mismatch",
                    entry.key
                )
                .into(),
            ));
        }
        return Ok(Vec::new());
    }
    let total_bytes = usize::try_from(entry.total_bytes)
        .map_err(|_| Error::InvalidArgument("WORM object size exceeds address space".into()))?;
    let mut buf = Vec::with_capacity(total_bytes);
    for chunk in extents.chunks(16) {
        let fetched = slab.get_extents_parallel(chunk)?;
        for (ptr, bytes) in chunk.iter().zip(fetched) {
            if bytes.len() != ptr.raw_len as usize {
                return Err(Error::Corruption(
                    format!("WORM slab extent length mismatch for '{}'", entry.key).into(),
                ));
            }
            if !ct_eq(blake3::hash(&bytes).as_bytes(), &ptr.content_id.0) {
                return Err(Error::Corruption(
                    format!("WORM slab extent BLAKE3 mismatch for '{}'", entry.key).into(),
                ));
            }
            buf.extend_from_slice(&bytes);
        }
    }
    if buf.len() as u64 != entry.total_bytes {
        return Err(Error::Corruption(
            format!("WORM restored object '{}' byte length mismatch", entry.key).into(),
        ));
    }
    if !ct_eq(blake3::hash(&buf).as_bytes(), &entry.content_blake3) {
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
