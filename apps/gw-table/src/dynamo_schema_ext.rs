//! Sparse, Payload, and Multi-Vector index DDL codecs for `CreateTable` and `TableDescription`.

use super::{first_str, parse_distance_metric, parse_quantization};
use crate::error::DynamoError;
use contracts::table::{
    MultiVectorIndexSpec, PayloadFieldType, PayloadIndexSpec, SparseIndexSpec, SparseMetric,
    SparseTokenizerMode, TableSchema,
};
use serde_json::{Map, Value};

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
    let metric = parse_distance_metric(first_str(obj, &["DistanceMetric", "metric"]))?;
    let compression = parse_quantization(first_str(
        obj,
        &["Compression", "Quantization", "compression"],
    ))?;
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
