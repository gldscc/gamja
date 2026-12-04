//! Sparse, Payload, and Multi-Vector index DDL codecs for `CreateTable` and `TableDescription`.

use super::schema::first_str;
use crate::error::{DynamoError, DynamoErrorMapper};
use contracts::table::{
    AttributeType, DistanceMetric, MultiVectorIndexSpec, PayloadFieldType, PayloadIndexSpec,
    Projection, QuantizationKind, SparseIndexSpec, SparseMetric, SparseTokenizerMode, TableSchema,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub(super) fn decode_sparse_index(val: &Value) -> Result<SparseIndexSpec, DynamoError> {
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("SparseIndex must be an object"))?;
    let name = first_str(obj, &["IndexName", "index_name"])
        .ok_or_else(|| DynamoError::validation("SparseIndex requires IndexName"))?;
    let attribute = first_str(
        obj,
        &["Attribute", "SparseAttribute", "AttributeName", "attribute"],
    )
    .ok_or_else(|| DynamoError::validation("SparseIndex requires Attribute"))?;
    let metric = decode_sparse_metric(obj)?;
    let tok_raw = first_str(obj, &["Tokenizer", "TokenizerMode", "tokenizer"])
        .unwrap_or("UNICODE_WORD_CJK_2GRAM")
        .to_ascii_uppercase();
    let tokenizer = match tok_raw.as_str() {
        "UNICODE_WORD_CJK_2GRAM" | "UNICODEWORDCJK2GRAM" | "CJK_2GRAM" | "TEXT" => {
            SparseTokenizerMode::UnicodeWordCjk2Gram
        }
        "PRE_TOKENIZED_SPARSE" | "PRETOKENIZEDSPARSE" | "PRE_TOKENIZED" | "SPARSE" => {
            SparseTokenizerMode::PreTokenizedSparse
        }
        other => {
            return Err(DynamoError::validation(format!(
                "unsupported SparseTokenizerMode '{other}'"
            )));
        }
    };
    Ok(SparseIndexSpec {
        name: name.to_owned(),
        attribute: attribute.to_owned(),
        metric,
        tokenizer,
    })
}

fn decode_sparse_metric(obj: &Map<String, Value>) -> Result<SparseMetric, DynamoError> {
    if let Some(m_obj) = obj.get("Metric").and_then(Value::as_object) {
        if let Some(bm25) = m_obj
            .get("Bm25")
            .or_else(|| m_obj.get("BM25"))
            .and_then(Value::as_object)
        {
            return parse_bm25_params(bm25);
        }
        if m_obj.contains_key("DotProduct") || m_obj.contains_key("DOT_PRODUCT") {
            return Ok(SparseMetric::DotProduct);
        }
        return Err(DynamoError::validation(
            "unsupported SparseIndex Metric object",
        ));
    }
    let tag = first_str(obj, &["Metric", "SparseMetric", "metric"])
        .unwrap_or("BM25")
        .to_ascii_uppercase();
    match tag.as_str() {
        "BM25" => parse_bm25_params(obj),
        "DOT_PRODUCT" | "DOTPRODUCT" | "DOT" => Ok(SparseMetric::DotProduct),
        other => Err(DynamoError::validation(format!(
            "unsupported SparseMetric '{other}'"
        ))),
    }
}

fn parse_bm25_params(obj: &Map<String, Value>) -> Result<SparseMetric, DynamoError> {
    let k1_u64 = obj
        .get("K1Millis")
        .or_else(|| obj.get("k1_millis"))
        .and_then(Value::as_u64)
        .unwrap_or(1200);
    let b_u64 = obj
        .get("BMillis")
        .or_else(|| obj.get("b_millis"))
        .and_then(Value::as_u64)
        .unwrap_or(750);
    let k1_millis = u16::try_from(k1_u64)
        .map_err(|_| DynamoError::validation("SparseIndex K1Millis exceeds u16"))?;
    let b_millis = u16::try_from(b_u64)
        .map_err(|_| DynamoError::validation("SparseIndex BMillis exceeds u16"))?;
    Ok(SparseMetric::Bm25 {
        k1_millis,
        b_millis,
    })
}

pub(super) fn decode_payload_index(val: &Value) -> Result<PayloadIndexSpec, DynamoError> {
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("PayloadIndex must be an object"))?;
    let name = first_str(obj, &["IndexName", "index_name"])
        .ok_or_else(|| DynamoError::validation("PayloadIndex requires IndexName"))?;
    let attribute = first_str(
        obj,
        &[
            "Attribute",
            "PayloadAttribute",
            "AttributeName",
            "attribute",
        ],
    )
    .ok_or_else(|| DynamoError::validation("PayloadIndex requires Attribute"))?;
    let ft_raw = first_str(obj, &["FieldType", "field_type"])
        .ok_or_else(|| DynamoError::validation("PayloadIndex requires FieldType"))?
        .to_ascii_uppercase();
    let field_type = match ft_raw.as_str() {
        "KEYWORD" => PayloadFieldType::Keyword,
        "NUMERIC" | "NUMBER" => PayloadFieldType::Numeric,
        "BOOL" | "BOOLEAN" => PayloadFieldType::Bool,
        "TAG_SET" | "TAGSET" => PayloadFieldType::TagSet,
        other => {
            return Err(DynamoError::validation(format!(
                "unsupported PayloadFieldType '{other}'"
            )));
        }
    };
    Ok(PayloadIndexSpec {
        name: name.to_owned(),
        attribute: attribute.to_owned(),
        field_type,
    })
}

pub(super) fn decode_multi_vector_index(val: &Value) -> Result<MultiVectorIndexSpec, DynamoError> {
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("MultiVectorIndex must be an object"))?;
    let name = first_str(obj, &["IndexName", "index_name"])
        .ok_or_else(|| DynamoError::validation("MultiVectorIndex requires IndexName"))?;
    let attribute = first_str(
        obj,
        &[
            "Attribute",
            "MultiVectorAttribute",
            "VectorAttribute",
            "AttributeName",
            "attribute",
        ],
    )
    .ok_or_else(|| DynamoError::validation("MultiVectorIndex requires Attribute"))?;
    let dim_u64 = obj
        .get("Dimensions")
        .or_else(|| obj.get("Dimension"))
        .or_else(|| obj.get("dimensions"))
        .and_then(Value::as_u64)
        .ok_or_else(|| DynamoError::validation("MultiVectorIndex requires Dimensions"))?;
    let dimensions = u16::try_from(dim_u64)
        .map_err(|_| DynamoError::validation("MultiVectorIndex Dimensions exceeds u16"))?;
    let metric = first_str(obj, &["DistanceMetric", "metric"])
        .map(|s| {
            s.parse::<DistanceMetric>()
                .map_err(DynamoErrorMapper::from_model_error)
        })
        .transpose()?
        .unwrap_or(DistanceMetric::Cosine);
    let compression = first_str(obj, &["Compression", "Quantization", "compression"])
        .map(|s| {
            s.parse::<QuantizationKind>()
                .map_err(DynamoErrorMapper::from_model_error)
        })
        .transpose()?
        .unwrap_or(QuantizationKind::Float32);
    Ok(MultiVectorIndexSpec {
        name: name.to_owned(),
        attribute: attribute.to_owned(),
        dimensions,
        metric,
        compression,
    })
}

pub(super) fn append_extended_indexes(desc: &mut Value, schema: &TableSchema) {
    if !schema.sparse_indexes.is_empty() {
        let sparse_json: Vec<Value> = schema
            .sparse_indexes
            .iter()
            .map(|s| {
                let mut item = serde_json::json!({
                    "IndexName": s.name,
                    "Attribute": s.attribute,
                    "Tokenizer": match s.tokenizer {
                        SparseTokenizerMode::UnicodeWordCjk2Gram => "UNICODE_WORD_CJK_2GRAM",
                        SparseTokenizerMode::PreTokenizedSparse => "PRE_TOKENIZED_SPARSE",
                    },
                });
                match s.metric {
                    SparseMetric::Bm25 {
                        k1_millis,
                        b_millis,
                    } => {
                        item["Metric"] = Value::String("BM25".into());
                        item["K1Millis"] = Value::from(k1_millis);
                        item["BMillis"] = Value::from(b_millis);
                    }
                    SparseMetric::DotProduct => {
                        item["Metric"] = Value::String("DOT_PRODUCT".into());
                    }
                }
                item
            })
            .collect();
        desc["SparseIndexes"] = Value::Array(sparse_json);
    }
    if !schema.payload_indexes.is_empty() {
        let payload_json: Vec<Value> = schema
            .payload_indexes
            .iter()
            .map(|p| {
                serde_json::json!({
                    "IndexName": p.name,
                    "Attribute": p.attribute,
                    "FieldType": match p.field_type {
                        PayloadFieldType::Keyword => "KEYWORD",
                        PayloadFieldType::Numeric => "NUMERIC",
                        PayloadFieldType::Bool => "BOOL",
                        PayloadFieldType::TagSet => "TAG_SET",
                    },
                })
            })
            .collect();
        desc["PayloadIndexes"] = Value::Array(payload_json);
    }
    if !schema.multi_vector_indexes.is_empty() {
        let mv_json: Vec<Value> = schema
            .multi_vector_indexes
            .iter()
            .map(|m| {
                serde_json::json!({
                    "IndexName": m.name,
                    "Attribute": m.attribute,
                    "Dimensions": m.dimensions,
                    "DistanceMetric": format!("{:?}", m.metric).to_ascii_uppercase(),
                    "Compression": format!("{:?}", m.compression),
                })
            })
            .collect();
        desc["MultiVectorIndexes"] = Value::Array(mv_json);
    }
}

/// Encode a `TableSchema` as a DynamoDB JSON 1.0 `TableDescription` payload.
pub fn encode_table_description(
    schema: &TableSchema,
    partition_count: usize,
    status: &str,
) -> Value {
    let mut defs: BTreeMap<&str, &'static str> = BTreeMap::new();
    defs.insert(
        schema.key_schema.partition_key.name.as_str(),
        attr_type_tag(schema.key_schema.partition_key.kind),
    );
    if let Some(sk) = &schema.key_schema.sort_key {
        defs.insert(sk.name.as_str(), attr_type_tag(sk.kind));
    }
    for lsi in &schema.lsis {
        defs.insert(lsi.sort_key.name.as_str(), attr_type_tag(lsi.sort_key.kind));
    }
    for gsi in &schema.gsis {
        defs.insert(
            gsi.key_schema.partition_key.name.as_str(),
            attr_type_tag(gsi.key_schema.partition_key.kind),
        );
        if let Some(sk) = &gsi.key_schema.sort_key {
            defs.insert(sk.name.as_str(), attr_type_tag(sk.kind));
        }
    }

    let attr_defs_json: Vec<Value> = defs
        .into_iter()
        .map(|(name, kind)| serde_json::json!({ "AttributeName": name, "AttributeType": kind }))
        .collect();

    let mut desc = serde_json::json!({
        "TableName": schema.name,
        "TableId": schema.id.get(),
        "TableStatus": status,
        "KeySchema": encode_key_schema(
            &schema.key_schema.partition_key.name,
            schema.key_schema.sort_key.as_ref().map(|s| s.name.as_str()),
        ),
        "AttributeDefinitions": attr_defs_json,
        "ProvisionedThroughput": {
            "ReadCapacityUnits": schema.throughput.read_capacity_units,
            "WriteCapacityUnits": schema.throughput.write_capacity_units,
        },
        "CreationDateTime": (schema.created_at_ms as f64) / 1000.0,
        "PartitionCount": partition_count,
    });
    if !schema.lsis.is_empty() {
        let lsi_json: Vec<Value> = schema
            .lsis
            .iter()
            .map(|l| {
                serde_json::json!({
                    "IndexName": l.name,
                    "KeySchema": encode_key_schema(
                        &schema.key_schema.partition_key.name,
                        Some(l.sort_key.name.as_str()),
                    ),
                    "Projection": encode_projection(&l.projection),
                })
            })
            .collect();
        desc["LocalSecondaryIndexes"] = Value::Array(lsi_json);
    }
    if !schema.gsis.is_empty() {
        let gsi_json: Vec<Value> = schema
            .gsis
            .iter()
            .map(|g| {
                serde_json::json!({
                    "IndexName": g.name,
                    "KeySchema": encode_key_schema(
                        &g.key_schema.partition_key.name,
                        g.key_schema.sort_key.as_ref().map(|s| s.name.as_str()),
                    ),
                    "Projection": encode_projection(&g.projection),
                })
            })
            .collect();
        desc["GlobalSecondaryIndexes"] = Value::Array(gsi_json);
    }
    if !schema.vector_indexes.is_empty() {
        let vec_json: Vec<Value> = schema
            .vector_indexes
            .iter()
            .map(|v| {
                serde_json::json!({
                    "IndexName": v.name,
                    "VectorAttribute": v.vector_attr,
                    "Dimension": v.dimension,
                    "DistanceMetric": format!("{:?}", v.metric).to_ascii_uppercase(),
                    "Quantization": format!("{:?}", v.quantization),
                    "Nlist": v.nlist,
                })
            })
            .collect();
        desc["VectorIndexes"] = Value::Array(vec_json);
    }
    append_extended_indexes(&mut desc, schema);
    if let Some(ttl) = &schema.ttl {
        desc["TimeToLiveDescription"] = serde_json::json!({
            "AttributeName": ttl.attr_name,
            "TimeToLiveStatus": if ttl.enabled { "ENABLED" } else { "DISABLED" },
        });
    }
    desc
}

fn encode_key_schema(pk_name: &str, sk_name: Option<&str>) -> Vec<Value> {
    let mut out = vec![serde_json::json!({
        "AttributeName": pk_name,
        "KeyType": "HASH",
    })];
    if let Some(sk) = sk_name {
        out.push(serde_json::json!({
            "AttributeName": sk,
            "KeyType": "RANGE",
        }));
    }
    out
}

fn encode_projection(proj: &Projection) -> Value {
    match proj {
        Projection::All => serde_json::json!({ "ProjectionType": "ALL" }),
        Projection::KeysOnly => serde_json::json!({ "ProjectionType": "KEYS_ONLY" }),
        Projection::Include(attrs) => serde_json::json!({
            "ProjectionType": "INCLUDE",
            "NonKeyAttributes": attrs,
        }),
    }
}

const fn attr_type_tag(kind: AttributeType) -> &'static str {
    match kind {
        AttributeType::String => "S",
        AttributeType::Number => "N",
        AttributeType::Binary => "B",
    }
}
