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
    let key_schema = build_key_schema(req.partition_key, req.sort_key)?;
    let vector_indexes = build_vector_indexes(req.vector_indexes)?;
    let sparse_indexes = build_sparse_indexes(req.sparse_indexes)?;
    let payload_indexes = build_payload_indexes(req.payload_indexes)?;
    let multi_vector_indexes = build_multi_vector_indexes(req.multi_vector_indexes)?;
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
        ownership: contracts::table::TableOwnership::default(),
        key_schema,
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

fn build_key_schema(
    partition_key: UserTableKeySpec,
    sort_key: Option<UserTableKeySpec>,
) -> Result<KeySchema> {
    let pk = KeyAttribute {
        name: partition_key.name,
        kind: parse_attr_type(&partition_key.kind)?,
    };
    let sk = sort_key
        .map(|s| {
            Ok::<_, Error>(KeyAttribute {
                name: s.name,
                kind: parse_attr_type(&s.kind)?,
            })
        })
        .transpose()?;
    Ok(KeySchema {
        partition_key: pk,
        sort_key: sk,
    })
}

fn build_vector_indexes(specs: Vec<UserTableVectorSpec>) -> Result<Vec<VectorIndexSpec>> {
    let mut out = Vec::with_capacity(specs.len());
    for v in specs {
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
        out.push(VectorIndexSpec {
            name: v.name,
            vector_attr: v.vector_attr,
            dimension: v.dimension,
            metric: v.metric.parse::<DistanceMetric>()?,
            quantization: v.quantization.parse::<QuantizationKind>()?,
            nlist,
        });
    }
    Ok(out)
}

fn build_sparse_indexes(specs: Vec<UserTableSparseSpec>) -> Result<Vec<SparseIndexSpec>> {
    let mut out = Vec::with_capacity(specs.len());
    for s in specs {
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
        out.push(SparseIndexSpec {
            name: s.name,
            attribute: s.attribute,
            metric,
            tokenizer,
        });
    }
    Ok(out)
}

fn build_payload_indexes(specs: Vec<UserTablePayloadSpec>) -> Result<Vec<PayloadIndexSpec>> {
    let mut out = Vec::with_capacity(specs.len());
    for p in specs {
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
        out.push(PayloadIndexSpec {
            name: p.name,
            attribute: p.attribute,
            field_type,
        });
    }
    Ok(out)
}

fn build_multi_vector_indexes(
    specs: Vec<UserTableMultiVecSpec>,
) -> Result<Vec<MultiVectorIndexSpec>> {
    let mut out = Vec::with_capacity(specs.len());
    for mv in specs {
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
            Some(c) => c.parse::<QuantizationKind>()?,
        };
        out.push(MultiVectorIndexSpec {
            name: mv.name,
            attribute: mv.attribute,
            dimensions: mv.dimensions,
            metric,
            compression,
        });
    }
    Ok(out)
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
