//! DynamoDB JSON 1.0 codec for `AttributeValue`, `Item`, `TableKey`, and `TableSchema`.

#[path = "dynamo_schema.rs"]
mod dynamo_schema;

pub use dynamo_schema::{decode_create_table, deterministic_table_id, encode_table_description};

use crate::error::DynamoError;
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::table::{
    AttributeValue, Item, KeySchema, MAX_ATTRIBUTE_DEPTH, MAX_VECTOR_DIMENSION, ReturnValues,
    TableKey, validate_item,
};
use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;

/// Decode a DynamoDB JSON 1.0 `AttributeValue` object (`{"S": ...}`, `{"N": ...}`, `{"V": [...]}`, etc.).
pub fn decode_attr_value(val: &Value) -> Result<AttributeValue, DynamoError> {
    decode_attr_inner(val, 0)
}

fn decode_attr_inner(val: &Value, depth: usize) -> Result<AttributeValue, DynamoError> {
    if depth >= MAX_ATTRIBUTE_DEPTH {
        return Err(DynamoError::validation(
            "AttributeValue exceeds maximum nesting depth of 32",
        ));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("AttributeValue must be a JSON object"))?;
    if obj.len() != 1 {
        return Err(DynamoError::validation(
            "AttributeValue object must contain exactly one type tag",
        ));
    }
    let Some((tag, inner)) = obj.iter().next() else {
        return Err(DynamoError::validation(
            "AttributeValue object must contain exactly one type tag",
        ));
    };
    let decoded = match tag.as_str() {
        "S" => AttributeValue::S(
            inner
                .as_str()
                .ok_or_else(|| DynamoError::validation("AttributeValue S must be a string"))?
                .to_owned(),
        ),
        "N" => AttributeValue::N(
            inner
                .as_str()
                .ok_or_else(|| DynamoError::validation("AttributeValue N must be a string"))?
                .to_owned(),
        ),
        "B" => {
            let b64 = inner
                .as_str()
                .ok_or_else(|| DynamoError::validation("AttributeValue B must be base64 string"))?;
            let bytes = STANDARD
                .decode(b64)
                .map_err(|_| DynamoError::validation("invalid base64 in AttributeValue B"))?;
            AttributeValue::B(bytes)
        }
        "BOOL" => AttributeValue::Bool(
            inner
                .as_bool()
                .ok_or_else(|| DynamoError::validation("AttributeValue BOOL must be boolean"))?,
        ),
        "NULL" => {
            if inner.as_bool() != Some(true) {
                return Err(DynamoError::validation("AttributeValue NULL must be true"));
            }
            AttributeValue::Null
        }
        "L" => {
            let arr = inner
                .as_array()
                .ok_or_else(|| DynamoError::validation("AttributeValue L must be an array"))?;
            let mut out = Vec::with_capacity(arr.len());
            for elem in arr {
                out.push(decode_attr_inner(elem, depth + 1)?);
            }
            AttributeValue::L(out)
        }
        "M" => {
            let map = inner
                .as_object()
                .ok_or_else(|| DynamoError::validation("AttributeValue M must be an object"))?;
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), decode_attr_inner(v, depth + 1)?);
            }
            AttributeValue::M(out)
        }
        "SS" => AttributeValue::Ss(decode_string_array(inner, "SS")?),
        "NS" => AttributeValue::Ns(decode_string_array(inner, "NS")?),
        "BS" => {
            let arr = inner
                .as_array()
                .ok_or_else(|| DynamoError::validation("AttributeValue BS must be an array"))?;
            let mut out = Vec::with_capacity(arr.len());
            for elem in arr {
                let s = elem.as_str().ok_or_else(|| {
                    DynamoError::validation("AttributeValue BS elements must be base64 strings")
                })?;
                out.push(
                    STANDARD
                        .decode(s)
                        .map_err(|_| DynamoError::validation("invalid base64 in BS"))?,
                );
            }
            AttributeValue::Bs(out)
        }
        "V" => AttributeValue::V(decode_f32_vector(inner)?),
        other => {
            return Err(DynamoError::validation(format!(
                "unsupported AttributeValue type tag '{other}'"
            )));
        }
    };
    decoded
        .validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok(decoded)
}

fn decode_string_array(val: &Value, tag: &str) -> Result<Vec<String>, DynamoError> {
    let arr = val
        .as_array()
        .ok_or_else(|| DynamoError::validation(format!("AttributeValue {tag} must be an array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr {
        let s = elem.as_str().ok_or_else(|| {
            DynamoError::validation(format!("AttributeValue {tag} elements must be strings"))
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

pub fn decode_f32_vector(val: &Value) -> Result<Vec<f32>, DynamoError> {
    let arr = val
        .as_array()
        .ok_or_else(|| DynamoError::validation("vector must be a JSON array of numbers"))?;
    if arr.is_empty() || arr.len() > MAX_VECTOR_DIMENSION as usize {
        return Err(DynamoError::validation(
            "vector dimension must be within 1..=16384",
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr {
        let f = elem
            .as_f64()
            .ok_or_else(|| DynamoError::validation("vector elements must be numbers"))?
            as f32;
        if !f.is_finite() {
            return Err(DynamoError::validation("vector elements must be finite"));
        }
        out.push(f);
    }
    Ok(out)
}

/// Encode an `AttributeValue` to DynamoDB JSON 1.0.
pub fn encode_attr_value(val: &AttributeValue) -> Value {
    let mut obj = Map::with_capacity(1);
    match val {
        AttributeValue::S(s) => {
            obj.insert("S".into(), Value::String(s.clone()));
        }
        AttributeValue::N(n) => {
            obj.insert("N".into(), Value::String(n.clone()));
        }
        AttributeValue::B(b) => {
            obj.insert("B".into(), Value::String(STANDARD.encode(b)));
        }
        AttributeValue::Bool(b) => {
            obj.insert("BOOL".into(), Value::Bool(*b));
        }
        AttributeValue::Null => {
            obj.insert("NULL".into(), Value::Bool(true));
        }
        AttributeValue::L(list) => {
            obj.insert(
                "L".into(),
                Value::Array(list.iter().map(encode_attr_value).collect()),
            );
        }
        AttributeValue::M(map) => {
            obj.insert("M".into(), Value::Object(encode_item(map)));
        }
        AttributeValue::Ss(ss) => {
            obj.insert(
                "SS".into(),
                Value::Array(ss.iter().cloned().map(Value::String).collect()),
            );
        }
        AttributeValue::Ns(ns) => {
            obj.insert(
                "NS".into(),
                Value::Array(ns.iter().cloned().map(Value::String).collect()),
            );
        }
        AttributeValue::Bs(bs) => {
            obj.insert(
                "BS".into(),
                Value::Array(
                    bs.iter()
                        .map(|b| Value::String(STANDARD.encode(b)))
                        .collect(),
                ),
            );
        }
        AttributeValue::V(vec) => {
            let nums = vec
                .iter()
                .filter_map(|&f| Number::from_f64(f64::from(f)).map(Value::Number))
                .collect();
            obj.insert("V".into(), Value::Array(nums));
        }
    }
    Value::Object(obj)
}

pub fn decode_item(val: &Value) -> Result<Item, DynamoError> {
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("Item must be a JSON object"))?;
    let mut item = BTreeMap::new();
    for (k, v) in obj {
        item.insert(k.clone(), decode_attr_value(v)?);
    }
    validate_item(&item).map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok(item)
}

pub fn encode_item(item: &Item) -> Map<String, Value> {
    let mut out = Map::with_capacity(item.len());
    for (k, v) in item {
        out.insert(k.clone(), encode_attr_value(v));
    }
    out
}

pub fn decode_key(val: &Value, schema: &KeySchema) -> Result<TableKey, DynamoError> {
    let item = decode_item(val)?;
    let expected_len = if schema.sort_key.is_some() { 2 } else { 1 };
    if item.len() != expected_len {
        return Err(DynamoError::validation(
            "Key attributes must match table KeySchema",
        ));
    }
    TableKey::from_item(&item, schema).map_err(|e| DynamoError::validation(e.to_string()))
}

pub fn encode_key(key: &TableKey, schema: &KeySchema) -> Map<String, Value> {
    let mut map = Map::with_capacity(2);
    map.insert(
        schema.partition_key.name.clone(),
        encode_attr_value(&key.pk.to_attribute_value()),
    );
    if let (Some(sk_attr), Some(sk_val)) = (&schema.sort_key, &key.sk) {
        map.insert(
            sk_attr.name.clone(),
            encode_attr_value(&sk_val.to_attribute_value()),
        );
    }
    map
}

pub fn decode_attr_names(val: Option<&Value>) -> Result<BTreeMap<String, String>, DynamoError> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = v
        .as_object()
        .ok_or_else(|| DynamoError::validation("ExpressionAttributeNames must be an object"))?;
    let mut out = BTreeMap::new();
    for (k, raw) in obj {
        let s = raw.as_str().ok_or_else(|| {
            DynamoError::validation("ExpressionAttributeNames values must be strings")
        })?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

pub fn decode_attr_values(
    val: Option<&Value>,
) -> Result<BTreeMap<String, AttributeValue>, DynamoError> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = v
        .as_object()
        .ok_or_else(|| DynamoError::validation("ExpressionAttributeValues must be an object"))?;
    let mut out = BTreeMap::new();
    for (k, raw) in obj {
        out.insert(k.clone(), decode_attr_value(raw)?);
    }
    Ok(out)
}

pub fn decode_return_values(val: Option<&Value>) -> Result<ReturnValues, DynamoError> {
    let Some(v) = val else {
        return Ok(ReturnValues::None);
    };
    let s = v
        .as_str()
        .ok_or_else(|| DynamoError::validation("ReturnValues must be a string"))?;
    match s {
        "NONE" => Ok(ReturnValues::None),
        "ALL_OLD" => Ok(ReturnValues::AllOld),
        "ALL_NEW" => Ok(ReturnValues::AllNew),
        "UPDATED_OLD" => Ok(ReturnValues::UpdatedOld),
        "UPDATED_NEW" => Ok(ReturnValues::UpdatedNew),
        other => Err(DynamoError::validation(format!(
            "unsupported ReturnValues '{other}'"
        ))),
    }
}

/// Approximate logical byte footprint of an `Item` for WCU/RCU metering.
pub fn estimate_item_bytes(item: &Item) -> usize {
    item.iter()
        .map(|(k, v)| k.len() + estimate_attr_bytes(v))
        .sum()
}

fn estimate_attr_bytes(val: &AttributeValue) -> usize {
    match val {
        AttributeValue::S(s) | AttributeValue::N(s) => s.len(),
        AttributeValue::B(b) => b.len(),
        AttributeValue::Bool(_) | AttributeValue::Null => 1,
        AttributeValue::L(l) => l.iter().map(estimate_attr_bytes).sum(),
        AttributeValue::M(m) => m
            .iter()
            .map(|(k, v)| k.len() + estimate_attr_bytes(v))
            .sum(),
        AttributeValue::Ss(ss) | AttributeValue::Ns(ss) => ss.iter().map(String::len).sum(),
        AttributeValue::Bs(bs) => bs.iter().map(Vec::len).sum(),
        AttributeValue::V(v) => v.len().saturating_mul(4),
    }
}
