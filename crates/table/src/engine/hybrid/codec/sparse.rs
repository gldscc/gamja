//! Binary codecs and BM25 adapter for sparse inverted indexes and Cold Tier 2 manifests.

use crate::engine::vector_tiering::codec::{read_stripe_manifest, write_stripe_manifest};
use contracts::{
    replication::{SegmentId, StripeManifest},
    table::TableId,
};
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, ByteCursor, Endian, Magic, seal_blake3_frame_with,
        verify_blake3_frame,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vector::sparse::{PostingList, decode_posting_list, encode_posting_list};

const SPARSE_META_MAGIC: &[u8; 6] = &Magic::TableSparseMeta.as_6();
const SPARSE_DOC_MAGIC: &[u8; 6] = &Magic::TableSparseDoc.as_6();
const SPARSE_BUCKET_MAGIC: &[u8; 6] = &Magic::TableSparseBucket.as_6();
pub(super) const COLD_SPARSE_MAGIC: &[u8; 6] = &Magic::TableColdSparse.as_6();
const COLD_SPARSE_VERSION: u16 = 1;
const MAX_COLD_BUCKETS: usize = 1_000_000;
const COLD_SPARSE_EXTENT_BYTES: usize = 4 + 8 + 4 + 32;

/// Persisted corpus statistics and monotonic version for one sparse index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SparseIndexMeta {
    pub total_doc_len: u64,
    pub doc_count: u64,
    pub version: u64,
}

impl SparseIndexMeta {
    pub fn avg_doc_len(&self) -> f32 {
        if self.doc_count == 0 {
            return 1.0;
        }
        (self.total_doc_len as f64 / self.doc_count as f64).max(1.0) as f32
    }

    pub fn encode(&self) -> [u8; 30] {
        let mut out = [0u8; 30];
        out[..6].copy_from_slice(SPARSE_META_MAGIC);
        out[6..14].copy_from_slice(&self.total_doc_len.to_be_bytes());
        out[14..22].copy_from_slice(&self.doc_count.to_be_bytes());
        out[22..30].copy_from_slice(&self.version.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 30 || &bytes[..6] != SPARSE_META_MAGIC {
            return Err(Error::corruption("invalid SparseIndexMeta record"));
        }
        let mut cur = ByteCursor::new(&bytes[6..]);
        Ok(Self {
            total_doc_len: cur.read_u64_be()?,
            doc_count: cur.read_u64_be()?,
            version: cur.read_u64_be()?,
        })
    }
}

/// Per-document sparse length and indexed term IDs stored at `meta/sparse_doc/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparseDocRecord {
    pub doc_len: u32,
    pub term_ids: Vec<u32>,
}

impl SparseDocRecord {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let count = u32::try_from(self.term_ids.len())
            .map_err(|_| Error::InvalidArgument("sparse_doc term count exceeds u32".into()))?;
        let mut out = Vec::with_capacity(14 + self.term_ids.len() * 4);
        out.extend_from_slice(SPARSE_DOC_MAGIC);
        out.extend_from_slice(&self.doc_len.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for &tid in &self.term_ids {
            out.extend_from_slice(&tid.to_le_bytes());
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 14 || &bytes[..6] != SPARSE_DOC_MAGIC {
            return Err(Error::corruption("invalid SparseDocRecord header"));
        }
        let mut cur = ByteCursor::new(&bytes[6..]);
        let doc_len = cur.read_u32_le()?;
        let count = cur.read_u32_le()? as usize;
        let mut term_ids = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            term_ids.push(cur.read_u32_le()?);
        }
        cur.finish()?;
        Ok(Self { doc_len, term_ids })
    }
}

/// Encodes one bucket of `(term_id, PostingList)` entries (each framed as `GJSLST01`).
pub fn encode_sparse_bucket(lists: &BTreeMap<u32, PostingList>) -> Result<Vec<u8>> {
    let count = u32::try_from(lists.len())
        .map_err(|_| Error::InvalidArgument("sparse bucket term count exceeds u32".into()))?;
    let mut out = Vec::with_capacity(10 + lists.len() * 96);
    out.extend_from_slice(SPARSE_BUCKET_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    for (&term_id, list) in lists {
        let encoded = encode_posting_list(term_id, list)?;
        let len = u32::try_from(encoded.len())
            .map_err(|_| Error::InvalidArgument("sparse posting list exceeds u32".into()))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&encoded);
    }
    Ok(out)
}

/// Decodes and BLAKE3-verifies every `GJSLST01` posting list in a sparse bucket extent.
pub fn decode_sparse_bucket(bytes: &[u8]) -> Result<BTreeMap<u32, PostingList>> {
    if bytes.len() < 10 || &bytes[..6] != SPARSE_BUCKET_MAGIC {
        return Err(Error::corruption("invalid sparse bucket extent header"));
    }
    let mut cur = ByteCursor::new(&bytes[6..]);
    let count = cur.read_u32_le()? as usize;
    let mut out = BTreeMap::new();
    for _ in 0..count {
        let len = cur.read_u32_le()? as usize;
        let slice = cur.read_slice(len)?;
        let (term_id, list) = decode_posting_list(slice)?;
        if out.insert(term_id, list).is_some() {
            return Err(Error::corruption("duplicate term_id inside sparse bucket"));
        }
    }
    cur.finish()?;
    Ok(out)
}

/// Byte span and BLAKE3 integrity descriptor of one sealed sparse bucket in Cold Tier 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdSparseExtent {
    pub offset: u64,
    pub byte_len: u32,
    pub digest: [u8; 32],
}

/// Persisted Cold Tier 2 `LRC(12,2,2)` segment manifest for one sparse index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdSparseManifest {
    pub segment_id: SegmentId,
    pub stripe_manifest: StripeManifest,
    pub buckets: BTreeMap<u32, ColdSparseExtent>,
}

impl ColdSparseManifest {
    pub fn meta_key(table_id: TableId, sidx_id: u32) -> Result<Vec<u8>> {
        crate::keys::sparse_cold_meta_key(table_id, sidx_id)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.segment_id.validate()?;
        let body_hint =
            2 + 16 + 256 + 4 + self.buckets.len().saturating_mul(COLD_SPARSE_EXTENT_BYTES);
        seal_blake3_frame_with(COLD_SPARSE_MAGIC, body_hint, |out| {
            let mut w = BinaryWriter::from_vec(std::mem::take(out));
            let res = (|| -> Result<()> {
                w.write_u16_le(COLD_SPARSE_VERSION);
                w.write_bytes(&self.segment_id.0);
                write_stripe_manifest(&mut w, &self.stripe_manifest)?;
                w.write_len_u32(
                    self.buckets.len(),
                    MAX_COLD_BUCKETS,
                    "cold_sparse_buckets",
                    Endian::Little,
                )?;
                for (&bucket_id, extent) in &self.buckets {
                    w.write_u32_le(bucket_id);
                    w.write_u64_le(extent.offset);
                    w.write_u32_le(extent.byte_len);
                    w.write_bytes(&extent.digest);
                }
                Ok(())
            })();
            *out = w.into_bytes();
            res
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, COLD_SPARSE_MAGIC, 2 + 16 + 4)?;
        let mut r = BinaryReader::new(body, "ColdSparseManifest");
        let version = r.read_u16_le()?;
        if version != COLD_SPARSE_VERSION {
            return Err(Error::Corruption(
                format!("corrupt ColdSparseManifest: unsupported version {version}").into(),
            ));
        }
        let segment_id = SegmentId(r.read_bytes::<16>()?);
        segment_id
            .validate()
            .map_err(|_| Error::Corruption("corrupt ColdSparseManifest: zero segment_id".into()))?;
        let stripe_manifest = read_stripe_manifest(&mut r)?;
        let bucket_count = r.read_len_u32(MAX_COLD_BUCKETS, "buckets", Endian::Little)?;
        let min_remaining = bucket_count
            .checked_mul(COLD_SPARSE_EXTENT_BYTES)
            .ok_or_else(|| {
                Error::Corruption("corrupt ColdSparseManifest: bucket count overflow".into())
            })?;
        if r.len() < min_remaining {
            return Err(Error::Corruption(
                "corrupt ColdSparseManifest: truncated buckets payload".into(),
            ));
        }
        let mut buckets = BTreeMap::new();
        for _ in 0..bucket_count {
            let bucket_id = r.read_u32_le()?;
            let extent = ColdSparseExtent {
                offset: r.read_u64_le()?,
                byte_len: r.read_u32_le()?,
                digest: r.read_bytes::<32>()?,
            };
            if buckets.insert(bucket_id, extent).is_some() {
                return Err(Error::Corruption(
                    "corrupt ColdSparseManifest: duplicate bucket_id".into(),
                ));
            }
        }
        r.finish()?;
        Ok(Self {
            segment_id,
            stripe_manifest,
            buckets,
        })
    }
}
