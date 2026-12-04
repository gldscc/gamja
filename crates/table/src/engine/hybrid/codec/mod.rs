//! Binary codecs and schema/predicate adapters for sparse, payload, and multi-vector indexes.

mod multivec;
mod payload;
mod sparse;

pub use multivec::{decode_mv_doc_tokens, encode_mv_doc_tokens, to_mv_compression};
pub use payload::{decode_payload_doc, encode_payload_doc, extract_payload_attrs};
pub use sparse::{
    ColdSparseExtent, ColdSparseManifest, SparseDocRecord, SparseIndexMeta, decode_sparse_bucket,
    encode_sparse_bucket,
};

use contracts::table::{
    PayloadFieldType as CType, PayloadPredicate as CPred, PayloadValue as CVal, SparseMetric,
    TableSchema,
};
use model::{Error, Result};
use vector::{Bm25Params, PayloadPredicate as VPred, PayloadQueryValue as VQVal};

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

/// Validates and converts a `contracts::table::PayloadPredicate` into `vector::PayloadPredicate`.
pub fn convert_payload_predicate(pred: &CPred, schema: &TableSchema) -> Result<VPred> {
    match pred {
        CPred::Eq { attribute, value } => {
            let ftype = lookup_field_type(schema, attribute)?;
            Ok(VPred::Eq {
                field: attribute.clone(),
                value: convert_query_value(ftype, value)?,
            })
        }
        CPred::In { attribute, values } => {
            let ftype = lookup_field_type(schema, attribute)?;
            let values = values
                .iter()
                .map(|v| convert_query_value(ftype, v))
                .collect::<Result<Vec<_>>>()?;
            Ok(VPred::In {
                field: attribute.clone(),
                values,
            })
        }
        CPred::Range {
            attribute,
            min,
            max,
        } => {
            require_type(
                schema,
                attribute,
                CType::Numeric,
                "Range predicate requires Numeric payload index",
            )?;
            Ok(VPred::Range {
                field: attribute.clone(),
                min: *min,
                min_inclusive: true,
                max: *max,
                max_inclusive: true,
            })
        }
        CPred::BoolEq { attribute, value } => {
            require_type(
                schema,
                attribute,
                CType::Bool,
                "BoolEq predicate requires Bool payload index",
            )?;
            Ok(VPred::BoolEq {
                field: attribute.clone(),
                value: *value,
            })
        }
        CPred::TagContainsAny { attribute, tags } => {
            require_type(
                schema,
                attribute,
                CType::TagSet,
                "TagContainsAny predicate requires TagSet payload index",
            )?;
            Ok(VPred::TagContainsAny {
                field: attribute.clone(),
                tags: tags.clone(),
            })
        }
        CPred::And(children) => Ok(VPred::And(convert_children(children, schema)?)),
        CPred::Or(children) => Ok(VPred::Or(convert_children(children, schema)?)),
    }
}

fn convert_children(children: &[CPred], schema: &TableSchema) -> Result<Vec<VPred>> {
    children
        .iter()
        .map(|c| convert_payload_predicate(c, schema))
        .collect()
}

fn require_type(
    schema: &TableSchema,
    attr: &str,
    expected: CType,
    msg: &'static str,
) -> Result<()> {
    if lookup_field_type(schema, attr)? != expected {
        return Err(Error::InvalidArgument(msg.into()));
    }
    Ok(())
}

fn lookup_field_type(schema: &TableSchema, attribute: &str) -> Result<CType> {
    schema
        .payload_indexes
        .iter()
        .find(|p| p.attribute == attribute)
        .map(|p| p.field_type)
        .ok_or(Error::InvalidArgument(
            "payload filter references unindexed attribute".into(),
        ))
}

fn convert_query_value(ftype: CType, value: &CVal) -> Result<VQVal> {
    match (ftype, value) {
        (CType::Keyword | CType::TagSet, CVal::Keyword(s)) => Ok(VQVal::Keyword(s.clone())),
        (CType::Numeric, CVal::Int(i)) => Ok(VQVal::Numeric(*i as f64)),
        (CType::Numeric, CVal::Float(f)) => {
            if !f.is_finite() {
                return Err(Error::InvalidArgument(
                    "payload float value must be finite".into(),
                ));
            }
            Ok(VQVal::Numeric(*f))
        }
        (CType::Bool, CVal::Bool(b)) => Ok(VQVal::Bool(*b)),
        _ => Err(Error::InvalidArgument(
            "payload predicate value type does not match PayloadIndexSpec".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::dummy_stripe_manifest;
    use contracts::replication::SegmentId;
    use std::collections::BTreeMap;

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
        assert!(encoded.starts_with(sparse::COLD_SPARSE_MAGIC));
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
