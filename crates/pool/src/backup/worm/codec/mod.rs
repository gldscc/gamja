#![forbid(unsafe_code)]
//! Sealed magic-prefixed binary codecs (`WML1`, `WMS1`, `WMO1`), validation,
//! and BLAKE3 verification helpers for immutable WORM snapshots.

mod decode;
mod encode;

pub(super) use decode::{
    decode_worm_lock, decode_worm_object_entry, decode_worm_snapshot_header,
    verify_and_assemble_object,
};
pub(super) use encode::{
    append_manifest_and_pin_writes, build_and_validate_lock_record, encode_worm_lock,
    encode_worm_objects, sort_and_validate_objects,
};
#[cfg(test)]
use encode::{encode_worm_object_entry, encode_worm_snapshot_header};

use model::binary::Magic;

pub(super) const WORM_BLOCK_BYTES: usize = 32 * 1024;
pub(super) const WORM_LOCK_MAGIC: &[u8; 4] = &Magic::PoolWormLock.as_4();
pub(super) const WORM_LOCK_VERSION: u16 = 1;
pub(super) const WORM_SNAP_MAGIC: &[u8; 4] = &Magic::PoolWormSnapshot.as_4();
pub(super) const WORM_SNAP_VERSION: u16 = 1;
pub(super) const WORM_OBJ_MAGIC: &[u8; 4] = &Magic::PoolWormObject.as_4();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::{BackupObjectEntry, BlockExtent};
    use contracts::security_shield::{WormLockRecord, WormLockTarget};
    use model::{
        Error, Result,
        binary::{BLAKE3_TRAILER_LEN, BinaryWriter, Endian, seal_blake3_frame},
    };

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
            model::binary::assert_sealed_codec_contract(
                &record,
                Magic::PoolWormLock,
                encode_worm_lock,
                decode_worm_lock,
            );
            let encoded = encode_worm_lock(&record)?;
            let mut wrong_ver_body =
                encoded[WORM_LOCK_MAGIC.len()..encoded.len() - BLAKE3_TRAILER_LEN].to_vec();
            wrong_ver_body[0..2].copy_from_slice(&99u16.to_le_bytes());
            let wrong_ver = seal_blake3_frame(WORM_LOCK_MAGIC, &wrong_ver_body);
            let legacy_json = serde_json::to_vec(&record).unwrap();

            for bad in [wrong_ver, legacy_json] {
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
        model::binary::assert_sealed_codec_contract(
            &header,
            Magic::PoolWormSnapshot,
            encode_worm_snapshot_header,
            decode_worm_snapshot_header,
        );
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
        model::binary::assert_sealed_codec_contract(
            &entry,
            Magic::PoolWormObject,
            encode_worm_object_entry,
            decode_worm_object_entry,
        );
        assert!(matches!(
            decode_worm_object_entry(br#"{"dataset_id":7,"key":"ledger/2026.csv"}"#),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
