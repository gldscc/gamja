//! Binary codecs and schema/predicate adapters for sparse, payload, and multi-vector indexes.

use crate::engine::{
    codec::corrupt,
    vector_tiering::codec::{read_stripe_manifest, write_stripe_manifest},
};
use contracts::{
    replication::{SegmentId, StripeManifest},
    table::{
        AttributeValue, Item, PayloadFieldType as CPayloadFieldType,
        PayloadPredicate as CPayloadPredicate, PayloadValue as CPayloadValue, QuantizationKind,
        SparseMetric, TableId, TableSchema,
    },
};
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, ByteCursor, Endian, seal_blake3_frame_with, verify_blake3_frame,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vector::{
    Bm25Params, MultiVectorCompression, PayloadPredicate as VPayloadPredicate,
    PayloadQueryValue as VPayloadQueryValue, PayloadValue as VPayloadValue,
    sparse::{PostingList, decode_posting_list, encode_posting_list},
};

const SPARSE_META_MAGIC: &[u8; 6] = b"GJSM01";
const SPARSE_DOC_MAGIC: &[u8; 6] = b"GJSD01";
const SPARSE_BUCKET_MAGIC: &[u8; 6] = b"GJSB01";
const COLD_SPARSE_MAGIC: &[u8; 6] = b"GJSCS2";
const COLD_SPARSE_VERSION: u16 = 1;
const MAX_COLD_BUCKETS: usize = 1_000_000;
const COLD_SPARSE_EXTENT_BYTES: usize = 4 + 8 + 4 + 32;
const PAYLOAD_DOC_MAGIC: &[u8; 6] = b"GJPD01";
const MV_DOC_MAGIC: &[u8; 6] = b"GJMV01";

const TAG_KW: u8 = 1;
const TAG_NUM: u8 = 2;
const TAG_BOOL: u8 = 3;
const TAG_TAGS: u8 = 4;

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
            return Err(corrupt("invalid SparseIndexMeta record"));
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
            .map_err(|_| Error::InvalidArgument("sparse_doc term count exceeds u32"))?;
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
            return Err(corrupt("invalid SparseDocRecord header"));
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
        .map_err(|_| Error::InvalidArgument("sparse bucket term count exceeds u32"))?;
    let mut out = Vec::with_capacity(10 + lists.len() * 96);
    out.extend_from_slice(SPARSE_BUCKET_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    for (&term_id, list) in lists {
        let encoded = encode_posting_list(term_id, list)?;
        let len = u32::try_from(encoded.len())
            .map_err(|_| Error::InvalidArgument("sparse posting list exceeds u32"))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&encoded);
    }
    Ok(out)
}

/// Decodes and BLAKE3-verifies every `GJSLST01` posting list in a sparse bucket extent.
pub fn decode_sparse_bucket(bytes: &[u8]) -> Result<BTreeMap<u32, PostingList>> {
    if bytes.len() < 10 || &bytes[..6] != SPARSE_BUCKET_MAGIC {
        return Err(corrupt("invalid sparse bucket extent header"));
    }
    let mut cur = ByteCursor::new(&bytes[6..]);
    let count = cur.read_u32_le()? as usize;
    let mut out = BTreeMap::new();
    for _ in 0..count {
        let len = cur.read_u32_le()? as usize;
        let slice = cur.read_slice(len)?;
        let (term_id, list) = decode_posting_list(slice)?;
        if out.insert(term_id, list).is_some() {
            return Err(corrupt("duplicate term_id inside sparse bucket"));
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
            return Err(Error::Corruption(format!(
                "corrupt ColdSparseManifest: unsupported version {version}"
            )));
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

/// Encodes indexed payload attributes of a single document for `payload_doc/`.
pub fn encode_payload_doc(attrs: &[(String, VPayloadValue)]) -> Result<Vec<u8>> {
    let count = u16::try_from(attrs.len())
        .map_err(|_| Error::InvalidArgument("payload attribute count exceeds u16"))?;
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(PAYLOAD_DOC_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    for (name, val) in attrs {
        let nlen = u16::try_from(name.len())
            .map_err(|_| Error::InvalidArgument("payload field name exceeds u16"))?;
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        match val {
            VPayloadValue::Keyword(s) => {
                out.push(TAG_KW);
                let slen = u32::try_from(s.len())
                    .map_err(|_| Error::InvalidArgument("payload keyword exceeds u32"))?;
                out.extend_from_slice(&slen.to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            VPayloadValue::Numeric(n) => {
                out.push(TAG_NUM);
                out.extend_from_slice(&n.to_le_bytes());
            }
            VPayloadValue::Bool(b) => {
                out.push(TAG_BOOL);
                out.push(u8::from(*b));
            }
            VPayloadValue::TagSet(tags) => {
                out.push(TAG_TAGS);
                let tcount = u32::try_from(tags.len())
                    .map_err(|_| Error::InvalidArgument("payload tag count exceeds u32"))?;
                out.extend_from_slice(&tcount.to_le_bytes());
                for tag in tags {
                    let tlen = u32::try_from(tag.len())
                        .map_err(|_| Error::InvalidArgument("payload tag exceeds u32"))?;
                    out.extend_from_slice(&tlen.to_le_bytes());
                    out.extend_from_slice(tag.as_bytes());
                }
            }
        }
    }
    Ok(out)
}

/// Decodes indexed payload attributes of a single document from `payload_doc/`.
pub fn decode_payload_doc(bytes: &[u8]) -> Result<Vec<(String, VPayloadValue)>> {
    if bytes.len() < 8 || &bytes[..6] != PAYLOAD_DOC_MAGIC {
        return Err(corrupt("invalid payload_doc header"));
    }
    let mut cur = ByteCursor::new(&bytes[6..]);
    let count = cur.read_u16_le()? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let nlen = cur.read_u16_le()? as usize;
        let name = std::str::from_utf8(cur.read_slice(nlen)?)
            .map_err(|_| corrupt("invalid UTF-8 in payload field name"))?
            .to_owned();
        let val = match cur.read_u8()? {
            TAG_KW => {
                let slen = cur.read_u32_le()? as usize;
                let s = std::str::from_utf8(cur.read_slice(slen)?)
                    .map_err(|_| corrupt("invalid UTF-8 in payload keyword"))?
                    .to_owned();
                VPayloadValue::Keyword(s)
            }
            TAG_NUM => {
                let n = f64::from_le_bytes(cur.read_bytes::<8>()?);
                if !n.is_finite() {
                    return Err(corrupt("non-finite numeric value in payload_doc"));
                }
                VPayloadValue::Numeric(n)
            }
            TAG_BOOL => match cur.read_u8()? {
                0 => VPayloadValue::Bool(false),
                1 => VPayloadValue::Bool(true),
                _ => return Err(corrupt("invalid bool tag in payload_doc")),
            },
            TAG_TAGS => {
                let tcount = cur.read_u32_le()? as usize;
                let mut tags = Vec::with_capacity(tcount.min(256));
                for _ in 0..tcount {
                    let tlen = cur.read_u32_le()? as usize;
                    let t = std::str::from_utf8(cur.read_slice(tlen)?)
                        .map_err(|_| corrupt("invalid UTF-8 in payload tag"))?
                        .to_owned();
                    tags.push(t);
                }
                VPayloadValue::TagSet(tags)
            }
            _ => return Err(corrupt("unknown payload value tag")),
        };
        out.push((name, val));
    }
    cur.finish()?;
    Ok(out)
}

/// Encodes a document's multi-vector token matrix for 1-hop `\x82ext/mv/` storage.
pub fn encode_mv_doc_tokens(tokens: &[Vec<f32>], expected_dim: usize) -> Result<Vec<u8>> {
    if tokens.is_empty() {
        return Err(Error::InvalidArgument(
            "multi-vector attribute must contain at least 1 token",
        ));
    }
    let num_tokens = u32::try_from(tokens.len())
        .map_err(|_| Error::InvalidArgument("multi-vector token count exceeds u32"))?;
    let dim = u16::try_from(expected_dim)
        .map_err(|_| Error::InvalidArgument("multi-vector dimension exceeds u16"))?;
    let mut out = Vec::with_capacity(12 + tokens.len() * expected_dim * 4);
    out.extend_from_slice(MV_DOC_MAGIC);
    out.extend_from_slice(&num_tokens.to_le_bytes());
    out.extend_from_slice(&dim.to_le_bytes());
    for tok in tokens {
        if tok.len() != expected_dim {
            return Err(Error::InvalidArgument(
                "multi-vector token dimension mismatches index spec",
            ));
        }
        for &v in tok {
            if !v.is_finite() {
                return Err(Error::InvalidArgument(
                    "multi-vector token contains non-finite value",
                ));
            }
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    Ok(out)
}

/// Decodes a document's multi-vector token matrix from `\x82ext/mv/`.
pub fn decode_mv_doc_tokens(bytes: &[u8]) -> Result<Vec<Vec<f32>>> {
    if bytes.len() < 12 || &bytes[..6] != MV_DOC_MAGIC {
        return Err(corrupt("invalid mv extent header"));
    }
    let mut cur = ByteCursor::new(&bytes[6..]);
    let num_tokens = cur.read_u32_le()? as usize;
    let dim = cur.read_u16_le()? as usize;
    if num_tokens == 0 || dim == 0 {
        return Err(corrupt("empty multi-vector token matrix"));
    }
    let payload_bytes = num_tokens
        .checked_mul(dim)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| corrupt("multi-vector byte size overflow"))?;
    let raw = cur.read_slice(payload_bytes)?;
    cur.finish()?;
    let mut tokens = Vec::with_capacity(num_tokens);
    let (chunks, _) = raw.as_chunks::<4>();
    for tok_idx in 0..num_tokens {
        let start = tok_idx * dim;
        let mut vec = Vec::with_capacity(dim);
        for c in &chunks[start..start + dim] {
            let v = f32::from_le_bytes(*c);
            if !v.is_finite() {
                return Err(corrupt("non-finite f32 in mv extent"));
            }
            vec.push(v);
        }
        tokens.push(vec);
    }
    Ok(tokens)
}

/// Converts contracts `SparseMetric` into `vector::Bm25Params`.
pub fn to_bm25_params(metric: SparseMetric) -> Result<Bm25Params> {
    match metric {
        SparseMetric::Bm25 {
            k1_millis,
            b_millis,
        } => Bm25Params::from_millis(k1_millis, b_millis),
        SparseMetric::DotProduct => Ok(Bm25Params::default()),
    }
}

/// Converts contracts `QuantizationKind` into `vector::MultiVectorCompression`.
pub const fn to_mv_compression(q: QuantizationKind) -> MultiVectorCompression {
    match q {
        QuantizationKind::RaBitQ4 => MultiVectorCompression::RaBitQ4,
        QuantizationKind::Float32 | QuantizationKind::Float16 | QuantizationKind::Int8Scalar => {
            MultiVectorCompression::ExactF32
        }
    }
}

/// Extracts typed payload attributes declared in `schema.payload_indexes` from `item`.
pub fn extract_payload_attrs(
    item: &Item,
    schema: &TableSchema,
) -> Result<Vec<(String, VPayloadValue)>> {
    let mut out = Vec::new();
    for spec in &schema.payload_indexes {
        let Some(raw) = item.get(&spec.attribute) else {
            continue;
        };
        let val = match (spec.field_type, raw) {
            (CPayloadFieldType::Keyword, AttributeValue::S(s)) => VPayloadValue::Keyword(s.clone()),
            (CPayloadFieldType::Numeric, AttributeValue::N(n)) => {
                let parsed = n.trim().parse::<f64>().map_err(|_| {
                    Error::InvalidArgument("numeric payload attribute is not a valid f64")
                })?;
                if !parsed.is_finite() {
                    return Err(Error::InvalidArgument(
                        "numeric payload attribute must be finite",
                    ));
                }
                VPayloadValue::Numeric(parsed)
            }
            (CPayloadFieldType::Bool, AttributeValue::Bool(b)) => VPayloadValue::Bool(*b),
            (CPayloadFieldType::TagSet, AttributeValue::Ss(tags)) => {
                VPayloadValue::TagSet(tags.clone())
            }
            (CPayloadFieldType::TagSet, AttributeValue::L(elems)) => {
                let mut tags = Vec::with_capacity(elems.len());
                for elem in elems {
                    let AttributeValue::S(s) = elem else {
                        return Err(Error::InvalidArgument(
                            "TagSet list payload attribute must contain only strings",
                        ));
                    };
                    tags.push(s.clone());
                }
                VPayloadValue::TagSet(tags)
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "payload attribute type does not match PayloadIndexSpec",
                ));
            }
        };
        out.push((spec.attribute.clone(), val));
    }
    Ok(out)
}

/// Validates and converts a `contracts::table::PayloadPredicate` into `vector::PayloadPredicate`.
pub fn convert_payload_predicate(
    pred: &CPayloadPredicate,
    schema: &TableSchema,
) -> Result<VPayloadPredicate> {
    match pred {
        CPayloadPredicate::Eq { attribute, value } => {
            let ftype = lookup_payload_field_type(schema, attribute)?;
            let qv = convert_query_value(ftype, value)?;
            Ok(VPayloadPredicate::Eq {
                field: attribute.clone(),
                value: qv,
            })
        }
        CPayloadPredicate::In { attribute, values } => {
            let ftype = lookup_payload_field_type(schema, attribute)?;
            let mut converted = Vec::with_capacity(values.len());
            for v in values {
                converted.push(convert_query_value(ftype, v)?);
            }
            Ok(VPayloadPredicate::In {
                field: attribute.clone(),
                values: converted,
            })
        }
        CPayloadPredicate::Range {
            attribute,
            min,
            max,
        } => {
            if lookup_payload_field_type(schema, attribute)? != CPayloadFieldType::Numeric {
                return Err(Error::InvalidArgument(
                    "Range predicate requires Numeric payload index",
                ));
            }
            Ok(VPayloadPredicate::Range {
                field: attribute.clone(),
                min: *min,
                min_inclusive: true,
                max: *max,
                max_inclusive: true,
            })
        }
        CPayloadPredicate::BoolEq { attribute, value } => {
            if lookup_payload_field_type(schema, attribute)? != CPayloadFieldType::Bool {
                return Err(Error::InvalidArgument(
                    "BoolEq predicate requires Bool payload index",
                ));
            }
            Ok(VPayloadPredicate::BoolEq {
                field: attribute.clone(),
                value: *value,
            })
        }
        CPayloadPredicate::TagContainsAny { attribute, tags } => {
            if lookup_payload_field_type(schema, attribute)? != CPayloadFieldType::TagSet {
                return Err(Error::InvalidArgument(
                    "TagContainsAny predicate requires TagSet payload index",
                ));
            }
            Ok(VPayloadPredicate::TagContainsAny {
                field: attribute.clone(),
                tags: tags.clone(),
            })
        }
        CPayloadPredicate::And(children) => {
            let mut out = Vec::with_capacity(children.len());
            for child in children {
                out.push(convert_payload_predicate(child, schema)?);
            }
            Ok(VPayloadPredicate::And(out))
        }
        CPayloadPredicate::Or(children) => {
            let mut out = Vec::with_capacity(children.len());
            for child in children {
                out.push(convert_payload_predicate(child, schema)?);
            }
            Ok(VPayloadPredicate::Or(out))
        }
    }
}

fn lookup_payload_field_type(schema: &TableSchema, attribute: &str) -> Result<CPayloadFieldType> {
    schema
        .payload_indexes
        .iter()
        .find(|p| p.attribute == attribute)
        .map(|p| p.field_type)
        .ok_or(Error::InvalidArgument(
            "payload filter references unindexed attribute",
        ))
}

fn convert_query_value(
    ftype: CPayloadFieldType,
    value: &CPayloadValue,
) -> Result<VPayloadQueryValue> {
    match (ftype, value) {
        (CPayloadFieldType::Keyword | CPayloadFieldType::TagSet, CPayloadValue::Keyword(s)) => {
            Ok(VPayloadQueryValue::Keyword(s.clone()))
        }
        (CPayloadFieldType::Numeric, CPayloadValue::Int(i)) => {
            Ok(VPayloadQueryValue::Numeric(*i as f64))
        }
        (CPayloadFieldType::Numeric, CPayloadValue::Float(f)) => {
            if !f.is_finite() {
                return Err(Error::InvalidArgument("payload float value must be finite"));
            }
            Ok(VPayloadQueryValue::Numeric(*f))
        }
        (CPayloadFieldType::Bool, CPayloadValue::Bool(b)) => Ok(VPayloadQueryValue::Bool(*b)),
        _ => Err(Error::InvalidArgument(
            "payload predicate value type does not match PayloadIndexSpec",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::dummy_stripe_manifest;

    #[test]
    fn cold_sparse_manifest_binary_roundtrip_and_hardcut_rejections() -> Result<()> {
        let seg = SegmentId([0x24u8; 16]);
        let payload = vec![0x5Au8; 128];
        let mut buckets = BTreeMap::new();
        buckets.insert(
            3,
            ColdSparseExtent {
                offset: 0,
                byte_len: 128,
                digest: *blake3::hash(&payload).as_bytes(),
            },
        );
        let manifest = ColdSparseManifest {
            segment_id: seg,
            stripe_manifest: dummy_stripe_manifest(seg, 128, 64, &payload),
            buckets,
        };
        let encoded = manifest.encode()?;
        assert!(encoded.starts_with(COLD_SPARSE_MAGIC));
        assert_eq!(ColdSparseManifest::decode(&encoded)?, manifest);

        let mut flipped = encoded.clone();
        let mid = encoded.len() / 2;
        flipped[mid] ^= 0x80;
        assert!(matches!(
            ColdSparseManifest::decode(&flipped),
            Err(Error::Corruption(_))
        ));

        let mut bad_magic = encoded.clone();
        bad_magic[..6].copy_from_slice(b"BADMAG");
        assert!(matches!(
            ColdSparseManifest::decode(&bad_magic),
            Err(Error::Corruption(_))
        ));

        let legacy_json = serde_json::to_vec(&manifest).unwrap();
        assert!(matches!(
            ColdSparseManifest::decode(&legacy_json),
            Err(Error::Corruption(_))
        ));
        let legacy_v1 = model::binary::seal_blake3_frame(b"GJSCS1", &legacy_json);
        assert!(matches!(
            ColdSparseManifest::decode(&legacy_v1),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
