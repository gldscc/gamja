//! Compact BLAKE3-sealed binary codecs for Cold Tier 2 `StripeManifest` and `ColdVectorManifest`.

use crate::keys;
use contracts::{
    replication::{
        ErasureScheme, MAX_SHARDS_PER_STRIPE, ReplicaGroupId, ReplicaId, SegmentId, ShardDigest,
        ShardPlacement, StripeManifest, StripeState,
    },
    table::TableId,
};
use model::{
    ChunkId, Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, seal_blake3_frame_with, verify_blake3_frame},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vector::spfresh::PostingListId;

const COLD_MANIFEST_MAGIC: &[u8; 6] = b"GJSCV2";
const COLD_MANIFEST_VERSION: u16 = 1;
const MAX_DOMAIN_ID_BYTES: usize = 128;
const MAX_COLD_LISTS: usize = 1_000_000;
const COLD_LIST_EXTENT_BYTES: usize = 4 + 8 + 4 + 32 + 8 + 4 + 32;

/// Byte span and BLAKE3 integrity descriptor of one sealed posting list and its companion
/// raw vector array inside a Cold Tier 2 erasure-coded segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdListExtent {
    pub offset: u64,
    pub byte_len: u32,
    pub digest: [u8; 32],
    pub raw_offset: u64,
    pub raw_byte_len: u32,
    pub raw_digest: [u8; 32],
}

/// Persisted Cold Tier 2 segment manifest for one SPFresh vector index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdVectorManifest {
    pub segment_id: SegmentId,
    pub stripe_manifest: StripeManifest,
    pub lists: BTreeMap<PostingListId, ColdListExtent>,
}

impl ColdVectorManifest {
    pub fn meta_key(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
        keys::spfresh_cold_meta_key(table_id, vidx_id)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.segment_id.validate()?;
        let body_hint = 2 + 16 + 256 + 4 + self.lists.len().saturating_mul(COLD_LIST_EXTENT_BYTES);
        seal_blake3_frame_with(COLD_MANIFEST_MAGIC, body_hint, |out| {
            let mut w = BinaryWriter::from_vec(std::mem::take(out));
            let res = (|| -> Result<()> {
                w.write_u16_le(COLD_MANIFEST_VERSION);
                w.write_bytes(&self.segment_id.0);
                write_stripe_manifest(&mut w, &self.stripe_manifest)?;
                w.write_len_u32(
                    self.lists.len(),
                    MAX_COLD_LISTS,
                    "cold_vector_lists",
                    Endian::Little,
                )?;
                for (&list_id, extent) in &self.lists {
                    w.write_u32_le(list_id);
                    w.write_u64_le(extent.offset);
                    w.write_u32_le(extent.byte_len);
                    w.write_bytes(&extent.digest);
                    w.write_u64_le(extent.raw_offset);
                    w.write_u32_le(extent.raw_byte_len);
                    w.write_bytes(&extent.raw_digest);
                }
                Ok(())
            })();
            *out = w.into_bytes();
            res
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, COLD_MANIFEST_MAGIC, 2 + 16 + 4)?;
        let mut r = BinaryReader::new(body, "ColdVectorManifest");
        let version = r.read_u16_le()?;
        if version != COLD_MANIFEST_VERSION {
            return Err(Error::Corruption(
                format!("corrupt ColdVectorManifest: unsupported version {version}").into(),
            ));
        }
        let segment_id = SegmentId(r.read_bytes::<16>()?);
        segment_id
            .validate()
            .map_err(|_| Error::Corruption("corrupt ColdVectorManifest: zero segment_id".into()))?;
        let stripe_manifest = read_stripe_manifest(&mut r)?;
        let list_count = r.read_len_u32(MAX_COLD_LISTS, "lists", Endian::Little)?;
        let min_remaining = list_count
            .checked_mul(COLD_LIST_EXTENT_BYTES)
            .ok_or_else(|| {
                Error::Corruption("corrupt ColdVectorManifest: list count overflow".into())
            })?;
        if r.len() < min_remaining {
            return Err(Error::Corruption(
                "corrupt ColdVectorManifest: truncated lists payload".into(),
            ));
        }
        let mut lists = BTreeMap::new();
        for _ in 0..list_count {
            let list_id = r.read_u32_le()?;
            let extent = ColdListExtent {
                offset: r.read_u64_le()?,
                byte_len: r.read_u32_le()?,
                digest: r.read_bytes::<32>()?,
                raw_offset: r.read_u64_le()?,
                raw_byte_len: r.read_u32_le()?,
                raw_digest: r.read_bytes::<32>()?,
            };
            if lists.insert(list_id, extent).is_some() {
                return Err(Error::Corruption(
                    "corrupt ColdVectorManifest: duplicate posting list_id".into(),
                ));
            }
        }
        r.finish()?;
        Ok(Self {
            segment_id,
            stripe_manifest,
            lists,
        })
    }
}

/// Encodes a validated [`StripeManifest`] into `writer` in compact little-endian binary form.
pub(crate) fn write_stripe_manifest(w: &mut BinaryWriter, manifest: &StripeManifest) -> Result<()> {
    manifest.validate()?;
    w.write_u16_le(manifest.version);
    w.write_bytes(&manifest.segment.0);
    w.write_bytes(&manifest.group.0);
    w.write_u64_le(manifest.manifest_epoch);
    match manifest.scheme {
        ErasureScheme::Rs {
            data_shards,
            parity_shards,
        } => {
            w.write_u8(0);
            w.write_u8(data_shards);
            w.write_u8(parity_shards);
        }
        ErasureScheme::Lrc {
            data_shards,
            local_parities,
            global_parities,
        } => {
            w.write_u8(1);
            w.write_u8(data_shards);
            w.write_u8(local_parities);
            w.write_u8(global_parities);
        }
    }
    w.write_u64_le(manifest.segment_bytes);
    w.write_u64_le(manifest.shard_bytes);
    w.write_bytes(manifest.segment_digest.as_bytes());
    w.write_u8(match manifest.state {
        StripeState::Sealed => 0,
        StripeState::Repairing => 1,
        StripeState::Retired => 2,
    });
    w.write_bool(manifest.hot_local_released);
    let shard_count = u8::try_from(manifest.shards.len())
        .map_err(|_| Error::InvalidArgument("stripe manifest shard count exceeds u8".into()))?;
    w.write_u8(shard_count);
    for placement in &manifest.shards {
        w.write_u8(placement.shard_index);
        w.write_bytes(&placement.replica.0);
        w.write_str_u16(
            &placement.node,
            MAX_DOMAIN_ID_BYTES,
            "stripe_manifest.node",
            Endian::Little,
        )?;
        w.write_bytes(placement.digest.as_bytes());
    }
    Ok(())
}

/// Decodes and validates a [`StripeManifest`] from `reader`, failing closed with `Error::Corruption`.
pub(crate) fn read_stripe_manifest(r: &mut BinaryReader<'_>) -> Result<StripeManifest> {
    let version = r.read_u16_le()?;
    if version != StripeManifest::VERSION {
        return Err(Error::Corruption(
            format!("corrupt StripeManifest: unsupported version {version}").into(),
        ));
    }
    let segment = SegmentId(r.read_bytes::<16>()?);
    let group = ReplicaGroupId(r.read_bytes::<16>()?);
    let manifest_epoch = r.read_u64_le()?;
    let scheme = match r.read_u8()? {
        0 => ErasureScheme::Rs {
            data_shards: r.read_u8()?,
            parity_shards: r.read_u8()?,
        },
        1 => ErasureScheme::Lrc {
            data_shards: r.read_u8()?,
            local_parities: r.read_u8()?,
            global_parities: r.read_u8()?,
        },
        other => {
            return Err(Error::Corruption(
                format!("corrupt StripeManifest: unknown scheme tag {other}").into(),
            ));
        }
    };
    scheme
        .validate()
        .map_err(|e| Error::Corruption(format!("corrupt StripeManifest scheme: {e}").into()))?;
    let segment_bytes = r.read_u64_le()?;
    let shard_bytes = r.read_u64_le()?;
    let segment_digest = ShardDigest(ChunkId(r.read_bytes::<32>()?));
    let state = match r.read_u8()? {
        0 => StripeState::Sealed,
        1 => StripeState::Repairing,
        2 => StripeState::Retired,
        other => {
            return Err(Error::Corruption(
                format!("corrupt StripeManifest: unknown state tag {other}").into(),
            ));
        }
    };
    let hot_local_released = r.read_bool()?;
    let shard_count = usize::from(r.read_u8()?);
    if shard_count > MAX_SHARDS_PER_STRIPE || shard_count != scheme.total_shards() {
        return Err(Error::Corruption(
            "corrupt StripeManifest: shard count out of bounds".into(),
        ));
    }
    let mut shards = Vec::with_capacity(shard_count);
    for _ in 0..shard_count {
        let shard_index = r.read_u8()?;
        let replica = ReplicaId(r.read_bytes::<16>()?);
        let node = r
            .read_str_u16(MAX_DOMAIN_ID_BYTES, "node", Endian::Little)?
            .to_owned();
        let digest = ShardDigest(ChunkId(r.read_bytes::<32>()?));
        shards.push(ShardPlacement {
            shard_index,
            replica,
            node,
            digest,
        });
    }
    let manifest = StripeManifest {
        version,
        segment,
        group,
        manifest_epoch,
        scheme,
        segment_bytes,
        shard_bytes,
        segment_digest,
        shards,
        state,
        hot_local_released,
    };
    manifest
        .validate()
        .map_err(|e| Error::Corruption(format!("corrupt StripeManifest: {e}").into()))?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::dummy_stripe_manifest;

    fn sample_manifest() -> ColdVectorManifest {
        let seg = SegmentId([0x42u8; 16]);
        let payload = vec![0xABu8; 256];
        let mut lists = BTreeMap::new();
        lists.insert(
            7,
            ColdListExtent {
                offset: 0,
                byte_len: 128,
                digest: *blake3::hash(&payload[..128]).as_bytes(),
                raw_offset: 128,
                raw_byte_len: 128,
                raw_digest: *blake3::hash(&payload[128..]).as_bytes(),
            },
        );
        ColdVectorManifest {
            segment_id: seg,
            stripe_manifest: dummy_stripe_manifest(seg, 256, 128, &payload),
            lists,
        }
    }

    #[test]
    fn cold_vector_manifest_binary_roundtrip_and_hardcut_rejections() -> Result<()> {
        let manifest = sample_manifest();
        let encoded = manifest.encode()?;
        assert!(encoded.starts_with(COLD_MANIFEST_MAGIC));
        assert_eq!(ColdVectorManifest::decode(&encoded)?, manifest);

        // Corrupted payload bit flip fails BLAKE3 verification.
        let mut flipped = encoded.clone();
        let mid = encoded.len() / 2;
        flipped[mid] ^= 0x01;
        assert!(matches!(
            ColdVectorManifest::decode(&flipped),
            Err(Error::Corruption(_))
        ));

        // Bad magic fails closed.
        let mut bad_magic = encoded.clone();
        bad_magic[..6].copy_from_slice(b"BADMAG");
        assert!(matches!(
            ColdVectorManifest::decode(&bad_magic),
            Err(Error::Corruption(_))
        ));

        // Legacy raw JSON and legacy GJSCV1 JSON-in-BLAKE3 frames are both rejected.
        let legacy_json = serde_json::to_vec(&manifest).unwrap();
        assert!(matches!(
            ColdVectorManifest::decode(&legacy_json),
            Err(Error::Corruption(_))
        ));
        let legacy_v1 = model::binary::seal_blake3_frame(b"GJSCV1", &legacy_json);
        assert!(matches!(
            ColdVectorManifest::decode(&legacy_v1),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
