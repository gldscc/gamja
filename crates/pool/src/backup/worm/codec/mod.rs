#![forbid(unsafe_code)]
//! Sealed magic-prefixed binary codecs (`WML1`, `WMS1`, `WMO1`), validation,
//! and zero-copy `ExtentPtr` manifest encoding for immutable WORM snapshots.

mod decode;
mod encode;

pub(super) use decode::{
    assemble_and_verify_payload, decode_worm_lock, decode_worm_object_entry,
    decode_worm_snapshot_header, resolve_entry_extents,
};
pub(super) use encode::{
    append_manifest_and_pin_writes, build_and_validate_lock_record, encode_worm_lock,
    encode_worm_objects, matches_existing_worm_lock, sort_and_validate_objects,
};
#[cfg(test)]
use encode::{encode_worm_object_entry, encode_worm_snapshot_header};

use contracts::slab::ExtentPtr;
use model::{PreparedReceipt, binary::Magic};

pub(super) const WORM_LOCK_MAGIC: &[u8; 4] = &Magic::PoolWormLock.as_4();
pub(super) const WORM_LOCK_VERSION: u16 = 1;
pub(super) const WORM_SNAP_MAGIC: &[u8; 4] = &Magic::PoolWormSnapshot.as_4();
pub(super) const WORM_SNAP_VERSION: u16 = 1;
pub(super) const WORM_OBJ_MAGIC: &[u8; 4] = &Magic::PoolWormObject.as_4();
pub(super) const WORM_OBJ_VERSION: u16 = 2;

const MAX_WORM_LOCK_BYTES: usize = 16 * 1024;
const MAX_WORM_SNAP_HEADER_BYTES: usize = 4 * 1024;
const MAX_WORM_OBJ_ENTRY_BYTES: usize = 4 * 1024 * 1024;
const MAX_WORM_BRANCH_ID_BYTES: usize = 256;
const MAX_WORM_OBJECT_KEY_BYTES: usize = 4096;
pub(super) const MAX_INLINE_WORM_EXTENTS: usize = 16_384;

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
        model::hex::encode(&self.manifest_blake3)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WormObjectEntry {
    pub(super) dataset_id: u64,
    pub(super) key: String,
    pub(super) generation: u64,
    pub(super) total_bytes: u64,
    pub(super) content_blake3: [u8; 32],
    pub(super) receipt: Option<PreparedReceipt>,
    pub(super) application_metadata: Vec<u8>,
    pub(super) extents_via_receipt: bool,
    pub(super) extents: Vec<ExtentPtr>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        security_shield::{WormLockRecord, WormLockTarget},
        slab::{Codec, ContentId, SlabId},
    };
    use model::{
        ChunkId, DatasetId, Error, OperationId, Result,
        binary::{BLAKE3_TRAILER_LEN, seal_blake3_frame},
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

        let content_digest = *blake3::hash(b"object-body").as_bytes();
        let receipt = PreparedReceipt {
            dataset_id: DatasetId(7),
            operation_id: OperationId(55),
            content_hash: ChunkId(content_digest),
            logical_bytes: 65_536,
        };
        let entry = WormObjectEntry {
            dataset_id: 7,
            key: "ledger/2026.csv".into(),
            generation: 11,
            total_bytes: 65_536,
            content_blake3: content_digest,
            receipt: Some(receipt),
            application_metadata: b"content-type:text/csv".to_vec(),
            extents_via_receipt: false,
            extents: vec![
                ExtentPtr {
                    content_id: ContentId(*blake3::hash(b"blk-0").as_bytes()),
                    slab_id: SlabId(1),
                    byte_offset: 0,
                    stored_len: 16_384,
                    raw_len: 32_768,
                    codec: Codec::Zstd,
                    delta_base: None,
                },
                ExtentPtr {
                    content_id: ContentId(*blake3::hash(b"blk-1").as_bytes()),
                    slab_id: SlabId(1),
                    byte_offset: 16_384,
                    stored_len: 16_384,
                    raw_len: 32_768,
                    codec: Codec::Zstd,
                    delta_base: None,
                },
            ],
        };
        let obj_bytes = encode_worm_object_entry(&entry)?;
        assert_eq!(&obj_bytes[..4], WORM_OBJ_MAGIC);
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
