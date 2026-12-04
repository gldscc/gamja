#![forbid(unsafe_code)]
//! Sealed magic-prefixed binary codecs (`WML1`, `WMS1`, `WMO1`), validation,
//! and BLAKE3 verification helpers for immutable WORM snapshots.

use super::{
    SealWormSnapshotReq,
    roots::{worm_blk_key, worm_obj_key, worm_pin_key, worm_snap_key},
};
use crate::backup::{BackupObjectEntry, BackupObjectInput, BlockExtent, validate_snapshot_id};
use contracts::security_shield::{
    MAX_SHIELD_ID_BYTES, MAX_SHIELD_TEXT_BYTES, WormLockRecord, WormLockTarget,
};
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Decode, Encode, Endian, decode_sealed_frame,
        encode_sealed_frame, open_sealed_frame, seal_versioned_frame,
    },
};
use std::collections::BTreeSet;
use volume::Snapshot;

pub(super) const WORM_BLOCK_BYTES: usize = 32 * 1024;
pub(super) const WORM_LOCK_MAGIC: &[u8; 4] = b"WML1";
pub(super) const WORM_LOCK_VERSION: u16 = 1;
pub(super) const WORM_SNAP_MAGIC: &[u8; 4] = b"WMS1";
pub(super) const WORM_SNAP_VERSION: u16 = 1;
pub(super) const WORM_OBJ_MAGIC: &[u8; 4] = b"WMO1";
pub(super) const WORM_OBJ_VERSION: u16 = 1;

const MAX_WORM_LOCK_BYTES: usize = 16 * 1024;
const MAX_WORM_SNAP_HEADER_BYTES: usize = 4 * 1024;
const MAX_WORM_OBJ_ENTRY_BYTES: usize = 4 * 1024 * 1024;
const MAX_WORM_BRANCH_ID_BYTES: usize = 256;
const MAX_WORM_OBJECT_KEY_BYTES: usize = 4096;
const MAX_WORM_OBJECT_EXTENTS: usize = 65_536;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WormSnapshotHeader {
    pub(super) lock_id: String,
    pub(super) snapshot_id: String,
    pub(super) object_count: u64,
    pub(super) total_bytes: u64,
    pub(super) manifest_blake3: [u8; 32],
}

impl WormSnapshotHeader {
    pub(super) fn manifest_blake3_hex(&self) -> String {
        blake3::Hash::from_bytes(self.manifest_blake3)
            .to_hex()
            .to_string()
    }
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

fn parse_blake3_hex(hex: &str, label: &'static str) -> Result<[u8; 32]> {
    let hash = blake3::Hash::from_hex(hex).map_err(|_| Error::InvalidArgument(label.into()))?;
    Ok(*hash.as_bytes())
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

pub(super) fn encode_worm_lock(record: &WormLockRecord) -> Result<Vec<u8>> {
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

pub(super) fn decode_worm_lock(bytes: &[u8]) -> Result<WormLockRecord> {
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

pub(super) fn encode_worm_snapshot_header(header: &WormSnapshotHeader) -> Result<Vec<u8>> {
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

pub(super) fn decode_worm_snapshot_header(bytes: &[u8]) -> Result<WormSnapshotHeader> {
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

pub(super) fn encode_worm_object_entry(entry: &BackupObjectEntry) -> Result<Vec<u8>> {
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

pub(super) fn decode_worm_object_entry(bytes: &[u8]) -> Result<BackupObjectEntry> {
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

pub(super) fn build_and_validate_lock_record(req: &SealWormSnapshotReq) -> Result<WormLockRecord> {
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
                "duplicate (dataset_id, key) in WORM snapshot input".into(),
            ));
        }
    }
    Ok(sorted)
}

pub(super) fn encode_worm_objects(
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

pub(super) fn append_manifest_and_pin_writes(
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

pub(super) fn verify_and_assemble_object(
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

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::{BLAKE3_TRAILER_LEN, seal_blake3_frame};

    fn sample_lock(branch_id: Option<&str>) -> WormLockRecord {
        WormLockRecord {
            lock_id: "worm-1".into(),
            target: WormLockTarget {
                scope: "bucket:finance".into(),
                snapshot_id: "snap-1".into(),
                branch_id: branch_id.map(str::to_owned),
                base_generation: 42,
                principal_id: "user:mallory".into(),
                reason: "ransomware suspected".into(),
            },
            retain_until_ms: 4_600_000,
            sealed_at_ms: 1_000_000,
            sealed_by: "native-decision-engine".into(),
        }
    }

    #[test]
    fn worm_lock_binary_codec_roundtrips_and_rejects_corruption_and_legacy_json() -> Result<()> {
        for branch in [None, Some("worm/pre-attack")] {
            let record = sample_lock(branch);
            let encoded = encode_worm_lock(&record)?;
            assert_eq!(&encoded[..4], WORM_LOCK_MAGIC);
            assert_eq!(decode_worm_lock(&encoded)?, record);

            for cut in 0..encoded.len() {
                assert!(matches!(
                    decode_worm_lock(&encoded[..cut]),
                    Err(Error::Corruption(_))
                ));
            }
            let mut bad_magic = encoded.clone();
            bad_magic[0] ^= 0xFF;
            let mut bad_trailer = encoded.clone();
            *bad_trailer.last_mut().unwrap() ^= 0x01;
            let mut bad_body = encoded.clone();
            bad_body[8] ^= 0x01;
            let mut wrong_ver_body =
                encoded[WORM_LOCK_MAGIC.len()..encoded.len() - BLAKE3_TRAILER_LEN].to_vec();
            wrong_ver_body[0..2].copy_from_slice(&99u16.to_le_bytes());
            let wrong_ver = seal_blake3_frame(WORM_LOCK_MAGIC, &wrong_ver_body);
            let legacy_json = serde_json::to_vec(&record).unwrap();

            for bad in [bad_magic, bad_trailer, bad_body, wrong_ver, legacy_json] {
                assert!(matches!(decode_worm_lock(&bad), Err(Error::Corruption(_))));
            }
        }
        Ok(())
    }

    #[test]
    fn worm_header_and_object_binary_codecs_roundtrip_and_reject_corrupt_or_json() -> Result<()> {
        let header = WormSnapshotHeader {
            lock_id: "worm-2".into(),
            snapshot_id: "snap-2".into(),
            object_count: 3,
            total_bytes: 98_304,
            manifest_blake3: *blake3::hash(b"manifest-digest").as_bytes(),
        };
        let hdr_bytes = encode_worm_snapshot_header(&header)?;
        assert_eq!(&hdr_bytes[..4], WORM_SNAP_MAGIC);
        assert_eq!(decode_worm_snapshot_header(&hdr_bytes)?, header);
        assert!(matches!(
            decode_worm_snapshot_header(&hdr_bytes[..hdr_bytes.len() - 1]),
            Err(Error::Corruption(_))
        ));
        let mut hdr_bad_trailer = hdr_bytes.clone();
        *hdr_bad_trailer.last_mut().unwrap() ^= 0x80;
        assert!(matches!(
            decode_worm_snapshot_header(&hdr_bad_trailer),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            decode_worm_snapshot_header(
                br#"{"version":1,"lock_id":"worm-2","snapshot_id":"snap-2","object_count":3,"total_bytes":98304,"manifest_blake3_hex":"00"}"#
            ),
            Err(Error::Corruption(_))
        ));

        let content_digest = blake3::hash(b"object-body");
        let blk0_digest = blake3::hash(b"blk-0");
        let blk1_digest = blake3::hash(b"blk-1");
        let entry = BackupObjectEntry {
            dataset_id: 7,
            key: "ledger/2026.csv".into(),
            generation: 11,
            total_bytes: 65_536,
            content_blake3_hex: content_digest.to_hex().to_string(),
            extents: vec![
                BlockExtent {
                    offset: 0,
                    len: 32_768,
                    blake3_hex: blk0_digest.to_hex().to_string(),
                },
                BlockExtent {
                    offset: 32_768,
                    len: 32_768,
                    blake3_hex: blk1_digest.to_hex().to_string(),
                },
            ],
        };
        let obj_bytes = encode_worm_object_entry(&entry)?;
        assert_eq!(&obj_bytes[..4], WORM_OBJ_MAGIC);
        // Verify exact Stage 3 WMO1 binary wire layout (magic + v1 + raw 32-byte digests + trailer).
        let mut expected_body = BinaryWriter::with_capacity(160);
        expected_body.write_u16_le(WORM_OBJ_VERSION);
        expected_body.write_u64_le(7);
        expected_body.write_str_u16(
            "ledger/2026.csv",
            MAX_WORM_OBJECT_KEY_BYTES,
            "key",
            Endian::Little,
        )?;
        expected_body.write_u64_le(11);
        expected_body.write_u64_le(65_536);
        expected_body.write_bytes(content_digest.as_bytes());
        expected_body.write_u32_le(2);
        expected_body.write_u64_le(0);
        expected_body.write_u32_le(32_768);
        expected_body.write_bytes(blk0_digest.as_bytes());
        expected_body.write_u64_le(32_768);
        expected_body.write_u32_le(32_768);
        expected_body.write_bytes(blk1_digest.as_bytes());
        assert_eq!(
            obj_bytes,
            seal_blake3_frame(WORM_OBJ_MAGIC, &expected_body.into_bytes())
        );
        assert_eq!(decode_worm_object_entry(&obj_bytes)?, entry);
        for cut in [
            0,
            4,
            obj_bytes.len() - BLAKE3_TRAILER_LEN,
            obj_bytes.len() - 1,
        ] {
            assert!(matches!(
                decode_worm_object_entry(&obj_bytes[..cut]),
                Err(Error::Corruption(_))
            ));
        }
        let mut obj_bad_magic = obj_bytes.clone();
        obj_bad_magic[3] = b'9';
        let mut obj_bad_trailer = obj_bytes.clone();
        *obj_bad_trailer.last_mut().unwrap() ^= 0x40;
        assert!(matches!(
            decode_worm_object_entry(&obj_bad_magic),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            decode_worm_object_entry(&obj_bad_trailer),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            decode_worm_object_entry(br#"{"dataset_id":7,"key":"ledger/2026.csv"}"#),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
