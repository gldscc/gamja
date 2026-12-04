//! Table creation request DTOs and `TableSchema` builder/validators.
//!
//! Note: `UserTable*Spec` input DTOs intentionally stay separate from `contracts::table::*Spec`
//! because Dashboard Web (`CreateTableSheet.tsx`) sends lowercase/alias tokens (e.g. `"cosine"`,
//! `"rabitq4"`, `"f32"`, `"maxsim_cosine"`, `"S"`) and omits optional defaulted fields
//! (`nlist`, `compression`, `tokenizer`) that are required PascalCase fields on canonical contract specs.

use crate::shared::now_ms;
use contracts::table::{
    AttributeType, DistanceMetric, KeyAttribute, KeySchema, MAX_MULTI_VECTOR_DIMENSION,
    MAX_VECTOR_DIMENSION, MAX_VECTOR_NLIST, MultiVectorIndexSpec, PayloadFieldType,
    PayloadIndexSpec, ProvisionedThroughput, QuantizationKind, SparseIndexSpec, SparseMetric,
    SparseTokenizerMode, TableId, TableName, TableSchema, VectorIndexSpec,
};
use model::{Error, Result};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserTableKeySpec {
    pub name: String,
    pub kind: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserTableVectorSpec {
    pub name: String,
    pub vector_attr: String,
    pub dimension: u16,
    pub metric: String,
    pub quantization: String,
    #[serde(default)]
    pub nlist: Option<u16>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserTableSparseSpec {
    pub name: String,
    pub attribute: String,
    pub metric: String,
    #[serde(default)]
    pub tokenizer: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserTablePayloadSpec {
    pub name: String,
    pub attribute: String,
    pub field_type: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserTableMultiVecSpec {
    pub name: String,
    pub attribute: String,
    pub dimensions: u16,
    pub metric: String,
    #[serde(default)]
    pub compression: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserTableRequest {
    pub name: String,
    pub partition_key: UserTableKeySpec,
    #[serde(default)]
    pub sort_key: Option<UserTableKeySpec>,
    #[serde(default)]
    pub read_capacity_units: Option<u64>,
    #[serde(default)]
    pub write_capacity_units: Option<u64>,
    #[serde(default)]
    pub vector_indexes: Vec<UserTableVectorSpec>,
    #[serde(default)]
    pub sparse_indexes: Vec<UserTableSparseSpec>,
    #[serde(default)]
    pub payload_indexes: Vec<UserTablePayloadSpec>,
    #[serde(default)]
    pub multi_vector_indexes: Vec<UserTableMultiVecSpec>,
}

pub(crate) fn build_schema_from_req(req: CreateUserTableRequest) -> Result<TableSchema> {
    TableName::validate_str(&req.name)?;
    let pk = KeyAttribute {
        name: req.partition_key.name,
        kind: parse_attr_type(&req.partition_key.kind)?,
    };
    let sk = req
        .sort_key
        .map(|s| {
            Ok::<_, Error>(KeyAttribute {
                name: s.name,
                kind: parse_attr_type(&s.kind)?,
            })
        })
        .transpose()?;
    let mut vector_indexes = Vec::with_capacity(req.vector_indexes.len());
    for v in req.vector_indexes {
        if v.dimension == 0 || v.dimension > MAX_VECTOR_DIMENSION {
            return Err(Error::InvalidArgument(
                "vector dimension must be within 1..=16384".into(),
            ));
        }
        let nlist = v.nlist.unwrap_or(16);
        if nlist == 0 || nlist > MAX_VECTOR_NLIST {
            return Err(Error::InvalidArgument(
                "vector nlist must be within 1..=16384".into(),
            ));
        }
        vector_indexes.push(VectorIndexSpec {
            name: v.name,
            vector_attr: v.vector_attr,
            dimension: v.dimension,
            metric: parse_distance_metric(&v.metric)?,
            quantization: parse_quantization(&v.quantization)?,
            nlist,
        });
    }
    let mut sparse_indexes = Vec::with_capacity(req.sparse_indexes.len());
    for s in req.sparse_indexes {
        let metric = match s.metric.to_ascii_lowercase().as_str() {
            "bm25" => SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            "splade" | "dot" | "dot_product" => SparseMetric::DotProduct,
            _ => {
                return Err(Error::InvalidArgument(
                    "unsupported sparse index metric".into(),
                ));
            }
        };
        let tokenizer = match s.tokenizer.as_deref() {
            None | Some("standard") => SparseTokenizerMode::UnicodeWordCjk2Gram,
            Some("whitespace") => SparseTokenizerMode::PreTokenizedSparse,
            Some(_) => {
                return Err(Error::InvalidArgument(
                    "unsupported sparse tokenizer".into(),
                ));
            }
        };
        sparse_indexes.push(SparseIndexSpec {
            name: s.name,
            attribute: s.attribute,
            metric,
            tokenizer,
        });
    }
    let mut payload_indexes = Vec::with_capacity(req.payload_indexes.len());
    for p in req.payload_indexes {
        let field_type = match p.field_type.to_ascii_lowercase().as_str() {
            "keyword" => PayloadFieldType::Keyword,
            "integer" | "float" | "numeric" => PayloadFieldType::Numeric,
            "bool" => PayloadFieldType::Bool,
            "tags" | "tagset" => PayloadFieldType::TagSet,
            _ => {
                return Err(Error::InvalidArgument(
                    "unsupported payload field_type".into(),
                ));
            }
        };
        payload_indexes.push(PayloadIndexSpec {
            name: p.name,
            attribute: p.attribute,
            field_type,
        });
    }
    let mut multi_vector_indexes = Vec::with_capacity(req.multi_vector_indexes.len());
    for mv in req.multi_vector_indexes {
        if mv.dimensions == 0 || mv.dimensions > MAX_MULTI_VECTOR_DIMENSION {
            return Err(Error::InvalidArgument(
                "multi-vector dimensions must be within 1..=4096".into(),
            ));
        }
        let metric = match mv.metric.to_ascii_lowercase().as_str() {
            "maxsim_cosine" | "cosine" => DistanceMetric::Cosine,
            "maxsim_dot" | "dot" => DistanceMetric::Dot,
            _ => {
                return Err(Error::InvalidArgument(
                    "unsupported multi-vector metric".into(),
                ));
            }
        };
        let compression = match mv.compression.as_deref() {
            None => QuantizationKind::RaBitQ4,
            Some(c) => parse_quantization(c)?,
        };
        multi_vector_indexes.push(MultiVectorIndexSpec {
            name: mv.name,
            attribute: mv.attribute,
            dimensions: mv.dimensions,
            metric,
            compression,
        });
    }
    let rcu = req.read_capacity_units.unwrap_or(0);
    let wcu = req.write_capacity_units.unwrap_or(0);
    if rcu > 1_000_000 || wcu > 1_000_000 {
        return Err(Error::InvalidArgument(
            "provisioned capacity exceeds 1,000,000 units".into(),
        ));
    }
    let schema = TableSchema {
        id: TableId(1),
        name: req.name,
        key_schema: KeySchema {
            partition_key: pk,
            sort_key: sk,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes,
        sparse_indexes,
        payload_indexes,
        multi_vector_indexes,
        ttl: None,
        throughput: ProvisionedThroughput {
            read_capacity_units: rcu,
            write_capacity_units: wcu,
        },
        created_at_ms: now_ms(),
    };
    schema.validate()?;
    Ok(schema)
}

fn parse_attr_type(kind: &str) -> Result<AttributeType> {
    match kind.trim().to_ascii_uppercase().as_str() {
        "S" | "STRING" => Ok(AttributeType::String),
        "N" | "NUMBER" => Ok(AttributeType::Number),
        "B" | "BINARY" => Ok(AttributeType::Binary),
        _ => Err(Error::InvalidArgument(
            "key attribute kind must be 'S', 'N', or 'B'".into(),
        )),
    }
}

fn parse_distance_metric(raw: &str) -> Result<DistanceMetric> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cosine" => Ok(DistanceMetric::Cosine),
        "l2" => Ok(DistanceMetric::L2),
        "dot" => Ok(DistanceMetric::Dot),
        _ => Err(Error::InvalidArgument("unsupported distance metric".into())),
    }
}

fn parse_quantization(raw: &str) -> Result<QuantizationKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rabitq4" => Ok(QuantizationKind::RaBitQ4),
        "f32" | "float32" => Ok(QuantizationKind::Float32),
        "f16" | "float16" => Ok(QuantizationKind::Float16),
        "int8" | "int8scalar" => Ok(QuantizationKind::Int8Scalar),
        _ => Err(Error::InvalidArgument(
            "unsupported vector quantization".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboard_web_create_table_payload_builds_canonical_schema_with_defaults() {
        // Mirrors Dashboard Web `CreateTableSheet.tsx` exact wire JSON (lowercase aliases + omitted nlist).
        let req: CreateUserTableRequest = serde_json::from_str(
            r#"{
                "name": "docs_rag",
                "partition_key": {"name": "pk", "kind": "S"},
                "sort_key": {"name": "sk", "kind": "N"},
                "read_capacity_units": 100,
                "write_capacity_units": 100,
                "vector_indexes": [{
                    "name": "vec_idx",
                    "vector_attr": "embedding",
                    "dimension": 384,
                    "metric": "cosine",
                    "quantization": "rabitq4"
                }],
                "sparse_indexes": [{
                    "name": "bm25_idx",
                    "attribute": "body",
                    "metric": "bm25"
                }],
                "payload_indexes": [{
                    "name": "tenant_idx",
                    "attribute": "tenant",
                    "field_type": "keyword"
                }],
                "multi_vector_indexes": [{
                    "name": "colbert_idx",
                    "attribute": "tokens",
                    "dimensions": 128,
                    "metric": "maxsim_cosine"
                }]
            }"#,
        )
        .unwrap();
        let schema = build_schema_from_req(req).unwrap();
        assert_eq!(schema.vector_indexes.len(), 1);
        assert_eq!(
            schema.vector_indexes[0],
            VectorIndexSpec {
                name: "vec_idx".into(),
                vector_attr: "embedding".into(),
                dimension: 384,
                metric: DistanceMetric::Cosine,
                quantization: QuantizationKind::RaBitQ4,
                nlist: 16,
            }
        );
        assert_eq!(
            schema.multi_vector_indexes[0],
            MultiVectorIndexSpec {
                name: "colbert_idx".into(),
                attribute: "tokens".into(),
                dimensions: 128,
                metric: DistanceMetric::Cosine,
                compression: QuantizationKind::RaBitQ4,
            }
        );
        // Reject unknown fields on vector/multi-vector specs.
        assert!(
            serde_json::from_str::<CreateUserTableRequest>(
                r#"{
                    "name": "bad_tbl",
                    "partition_key": {"name": "pk", "kind": "S"},
                    "vector_indexes": [{
                        "name": "v1",
                        "vector_attr": "e",
                        "dimension": 8,
                        "metric": "cosine",
                        "quantization": "f32",
                        "unknown_field": true
                    }]
                }"#
            )
            .is_err()
        );
    }
}
