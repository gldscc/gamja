//! DynamoDB JSON 1.0 codec for `AttributeValue`, `Item`, and `TableKey`.

use crate::table::{
    AttributeValue, Item, KeySchema, MAX_ATTRIBUTE_DEPTH, MAX_MULTI_VECTOR_DIM,
    MAX_MULTI_VECTOR_TOKENS, MAX_SPARSE_TERMS, MAX_VECTOR_DIMENSION, ReturnValues, TableKey,
    validate_item,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use model::{Error, Result};
use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;

/// Decode a DynamoDB JSON 1.0 `AttributeValue` object (`{"S": ...}`, `{"N": ...}`, `{"V": [...]}`, etc.).
pub fn decode_attr_value(val: &Value) -> Result<AttributeValue> {
    decode_attr_inner(val, 0)
}

fn decode_attr_inner(val: &Value, depth: usize) -> Result<AttributeValue> {
    if depth >= MAX_ATTRIBUTE_DEPTH {
        return Err(Error::InvalidArgument(
            "AttributeValue exceeds maximum nesting depth of 32".into(),
        ));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| Error::InvalidArgument("AttributeValue must be a JSON object".into()))?;
    if obj.len() != 1 {
        return Err(Error::InvalidArgument(
            "AttributeValue object must contain exactly one type tag".into(),
        ));
    }
    let Some((tag, inner)) = obj.iter().next() else {
        return Err(Error::InvalidArgument(
            "AttributeValue object must contain exactly one type tag".into(),
        ));
    };
    let decoded = match tag.as_str() {
        "S" => AttributeValue::S(
            inner
                .as_str()
                .ok_or_else(|| Error::InvalidArgument("AttributeValue S must be a string".into()))?
                .to_owned(),
        ),
        "N" => AttributeValue::N(
            inner
                .as_str()
                .ok_or_else(|| Error::InvalidArgument("AttributeValue N must be a string".into()))?
                .to_owned(),
        ),
        "B" => {
            let b64 = inner.as_str().ok_or_else(|| {
                Error::InvalidArgument("AttributeValue B must be base64 string".into())
            })?;
            let bytes = STANDARD
                .decode(b64)
                .map_err(|_| Error::InvalidArgument("invalid base64 in AttributeValue B".into()))?;
            AttributeValue::B(bytes)
        }
        "BOOL" => {
            AttributeValue::Bool(inner.as_bool().ok_or_else(|| {
                Error::InvalidArgument("AttributeValue BOOL must be boolean".into())
            })?)
        }
        "NULL" => {
            if inner.as_bool() != Some(true) {
                return Err(Error::InvalidArgument(
                    "AttributeValue NULL must be true".into(),
                ));
            }
            AttributeValue::Null
        }
        "L" => {
            let arr = inner.as_array().ok_or_else(|| {
                Error::InvalidArgument("AttributeValue L must be an array".into())
            })?;
            let mut out = Vec::with_capacity(arr.len());
            for elem in arr {
                out.push(decode_attr_inner(elem, depth + 1)?);
            }
            AttributeValue::L(out)
        }
        "M" => {
            let map = inner.as_object().ok_or_else(|| {
                Error::InvalidArgument("AttributeValue M must be an object".into())
            })?;
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), decode_attr_inner(v, depth + 1)?);
            }
            AttributeValue::M(out)
        }
        "SS" => AttributeValue::Ss(decode_string_array(inner, "SS")?),
        "NS" => AttributeValue::Ns(decode_string_array(inner, "NS")?),
        "BS" => {
            let arr = inner.as_array().ok_or_else(|| {
                Error::InvalidArgument("AttributeValue BS must be an array".into())
            })?;
            let mut out = Vec::with_capacity(arr.len());
            for elem in arr {
                let s = elem.as_str().ok_or_else(|| {
                    Error::InvalidArgument(
                        "AttributeValue BS elements must be base64 strings".into(),
                    )
                })?;
                out.push(
                    STANDARD
                        .decode(s)
                        .map_err(|_| Error::InvalidArgument("invalid base64 in BS".into()))?,
                );
            }
            AttributeValue::Bs(out)
        }
        "V" => AttributeValue::V(decode_f32_vector(inner)?),
        "SV" => AttributeValue::SparseVector(decode_sparse_vector(inner)?),
        "MV" => AttributeValue::MultiVector(decode_multi_vector(inner)?),
        other => {
            return Err(Error::InvalidArgument(
                format!("unsupported AttributeValue type tag '{other}'").into(),
            ));
        }
    };
    decoded.validate()?;
    Ok(decoded)
}

fn decode_string_array(val: &Value, tag: &str) -> Result<Vec<String>> {
    let arr = val.as_array().ok_or_else(|| {
        Error::InvalidArgument(format!("AttributeValue {tag} must be an array").into())
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr {
        let s = elem.as_str().ok_or_else(|| {
            Error::InvalidArgument(format!("AttributeValue {tag} elements must be strings").into())
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

pub fn decode_f32_vector(val: &Value) -> Result<Vec<f32>> {
    decode_f32_slice_bounded(val, MAX_VECTOR_DIMENSION as usize, "vector")
}

fn decode_f32_slice_bounded(val: &Value, max_dim: usize, label: &str) -> Result<Vec<f32>> {
    let arr = val.as_array().ok_or_else(|| {
        Error::InvalidArgument(format!("{label} must be a JSON array of numbers").into())
    })?;
    if arr.is_empty() || arr.len() > max_dim {
        return Err(Error::InvalidArgument(
            format!("{label} dimension must be within 1..={max_dim}").into(),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr {
        let f = elem.as_f64().ok_or_else(|| {
            Error::InvalidArgument(format!("{label} elements must be numbers").into())
        })? as f32;
        if !f.is_finite() {
            return Err(Error::InvalidArgument(
                format!("{label} elements must be finite").into(),
            ));
        }
        out.push(f);
    }
    Ok(out)
}

/// Decode sparse vector from `[[term_id, weight], ...]` or `{"term_id": weight}`.
pub fn decode_sparse_vector(val: &Value) -> Result<Vec<(u32, f32)>> {
    if let Some(arr) = val.as_array() {
        if arr.len() > MAX_SPARSE_TERMS {
            return Err(Error::InvalidArgument(
                "sparse vector exceeds maximum of 16384 terms".into(),
            ));
        }
        let mut out = Vec::with_capacity(arr.len());
        for pair in arr {
            let elems = pair.as_array().ok_or_else(|| {
                Error::InvalidArgument("sparse vector entry must be [term_id, weight]".into())
            })?;
            if elems.len() != 2 {
                return Err(Error::InvalidArgument(
                    "sparse vector entry must have exactly 2 elements [term_id, weight]".into(),
                ));
            }
            let raw_id = elems[0].as_u64().ok_or_else(|| {
                Error::InvalidArgument("sparse vector term_id must be an unsigned integer".into())
            })?;
            let term_id = u32::try_from(raw_id)
                .map_err(|_| Error::InvalidArgument("sparse vector term_id exceeds u32".into()))?;
            let weight = elems[1].as_f64().ok_or_else(|| {
                Error::InvalidArgument("sparse vector weight must be a number".into())
            })? as f32;
            if !weight.is_finite() || weight <= 0.0 {
                return Err(Error::InvalidArgument(
                    "sparse vector weights must be finite and > 0.0".into(),
                ));
            }
            out.push((term_id, weight));
        }
        return Ok(out);
    }
    if let Some(obj) = val.as_object() {
        if obj.len() > MAX_SPARSE_TERMS {
            return Err(Error::InvalidArgument(
                "sparse vector exceeds maximum of 16384 terms".into(),
            ));
        }
        let mut out = Vec::with_capacity(obj.len());
        for (k, raw_w) in obj {
            let term_id: u32 = k.parse().map_err(|_| {
                Error::InvalidArgument("sparse vector object key must be a u32 term_id".into())
            })?;
            let weight = raw_w.as_f64().ok_or_else(|| {
                Error::InvalidArgument("sparse vector weight must be a number".into())
            })? as f32;
            if !weight.is_finite() || weight <= 0.0 {
                return Err(Error::InvalidArgument(
                    "sparse vector weights must be finite and > 0.0".into(),
                ));
            }
            out.push((term_id, weight));
        }
        out.sort_by_key(|&(id, _)| id);
        return Ok(out);
    }
    Err(Error::InvalidArgument(
        "sparse vector must be [[term_id, weight], ...] or {\"term_id\": weight}".into(),
    ))
}

/// Decode multi-vector token matrix `[[f32, ...], ...]`.
pub fn decode_multi_vector(val: &Value) -> Result<Vec<Vec<f32>>> {
    let arr = val.as_array().ok_or_else(|| {
        Error::InvalidArgument("multi-vector must be a JSON array of vectors".into())
    })?;
    if arr.is_empty() || arr.len() > MAX_MULTI_VECTOR_TOKENS {
        return Err(Error::InvalidArgument(
            "multi-vector token count must be within 1..=2048".into(),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for tok in arr {
        out.push(decode_f32_slice_bounded(
            tok,
            MAX_MULTI_VECTOR_DIM,
            "multi-vector token",
        )?);
    }
    Ok(out)
}

fn encode_f32_slice(vec: &[f32]) -> Value {
    let nums = vec.iter().map(|&f| Value::from(f64::from(f))).collect();
    Value::Array(nums)
}

/// Validate an `AttributeValue` and encode it to DynamoDB JSON 1.0.
pub fn encode_attr_value(val: &AttributeValue) -> Result<Value> {
    val.validate()?;
    Ok(encode_validated_attr(val))
}

// The public encoders validate the entire tree before building JSON, so
// converting a vector element to a JSON float always preserves its value.
fn encode_validated_attr(val: &AttributeValue) -> Value {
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
                Value::Array(list.iter().map(encode_validated_attr).collect()),
            );
        }
        AttributeValue::M(map) => {
            obj.insert("M".into(), Value::Object(encode_validated_item(map)));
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
            obj.insert("V".into(), encode_f32_slice(vec));
        }
        AttributeValue::SparseVector(terms) => {
            let pairs = terms
                .iter()
                .map(|&(id, w)| {
                    Value::Array(vec![
                        Value::Number(Number::from(id)),
                        Value::from(f64::from(w)),
                    ])
                })
                .collect();
            obj.insert("SV".into(), Value::Array(pairs));
        }
        AttributeValue::MultiVector(tokens) => {
            let rows = tokens.iter().map(|t| encode_f32_slice(t)).collect();
            obj.insert("MV".into(), Value::Array(rows));
        }
    }
    Value::Object(obj)
}

pub fn decode_item(val: &Value) -> Result<Item> {
    let obj = val
        .as_object()
        .ok_or_else(|| Error::InvalidArgument("Item must be a JSON object".into()))?;
    let mut item = BTreeMap::new();
    for (k, v) in obj {
        item.insert(k.clone(), decode_attr_value(v)?);
    }
    validate_item(&item)?;
    Ok(item)
}

/// Validate an item and encode it to a DynamoDB JSON 1.0 object.
pub fn encode_item(item: &Item) -> Result<Map<String, Value>> {
    validate_item(item)?;
    Ok(encode_validated_item(item))
}

fn encode_validated_item(item: &Item) -> Map<String, Value> {
    let mut out = Map::with_capacity(item.len());
    for (k, v) in item {
        out.insert(k.clone(), encode_validated_attr(v));
    }
    out
}

pub fn decode_key(val: &Value, schema: &KeySchema) -> Result<TableKey> {
    let item = decode_item(val)?;
    let expected_len = if schema.sort_key.is_some() { 2 } else { 1 };
    if item.len() != expected_len {
        return Err(Error::InvalidArgument(
            "Key attributes must match table KeySchema".into(),
        ));
    }
    TableKey::from_item(&item, schema)
}

pub fn encode_key(key: &TableKey, schema: &KeySchema) -> Map<String, Value> {
    let mut map = Map::with_capacity(2);
    map.insert(
        schema.partition_key.name.clone(),
        encode_validated_attr(&key.pk.to_attribute_value()),
    );
    if let (Some(sk_attr), Some(sk_val)) = (&schema.sort_key, &key.sk) {
        map.insert(
            sk_attr.name.clone(),
            encode_validated_attr(&sk_val.to_attribute_value()),
        );
    }
    map
}

pub fn decode_attr_names(val: Option<&Value>) -> Result<BTreeMap<String, String>> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = v.as_object().ok_or_else(|| {
        Error::InvalidArgument("ExpressionAttributeNames must be an object".into())
    })?;
    let mut out = BTreeMap::new();
    for (k, raw) in obj {
        let s = raw.as_str().ok_or_else(|| {
            Error::InvalidArgument("ExpressionAttributeNames values must be strings".into())
        })?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

pub fn decode_attr_values(val: Option<&Value>) -> Result<BTreeMap<String, AttributeValue>> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = v.as_object().ok_or_else(|| {
        Error::InvalidArgument("ExpressionAttributeValues must be an object".into())
    })?;
    let mut out = BTreeMap::new();
    for (k, raw) in obj {
        out.insert(k.clone(), decode_attr_value(raw)?);
    }
    Ok(out)
}

pub fn decode_return_values(val: Option<&Value>) -> Result<ReturnValues> {
    let Some(v) = val else {
        return Ok(ReturnValues::None);
    };
    let s = v
        .as_str()
        .ok_or_else(|| Error::InvalidArgument("ReturnValues must be a string".into()))?;
    match s {
        "NONE" => Ok(ReturnValues::None),
        "ALL_OLD" => Ok(ReturnValues::AllOld),
        "ALL_NEW" => Ok(ReturnValues::AllNew),
        "UPDATED_OLD" => Ok(ReturnValues::UpdatedOld),
        "UPDATED_NEW" => Ok(ReturnValues::UpdatedNew),
        other => Err(Error::InvalidArgument(
            format!("unsupported ReturnValues '{other}'").into(),
        )),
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
        AttributeValue::SparseVector(terms) => 4usize.saturating_add(terms.len().saturating_mul(8)),
        AttributeValue::MultiVector(tokens) => 4usize.saturating_add(
            tokens
                .iter()
                .map(|t| t.len().saturating_mul(4))
                .sum::<usize>(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_non_finite_vectors_in_attributes_and_nested_items() {
        for invalid in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let vectors = [
                AttributeValue::V(vec![1.0, invalid]),
                AttributeValue::SparseVector(vec![(0, 1.0), (4, invalid)]),
                AttributeValue::MultiVector(vec![vec![1.0, 2.0], vec![3.0, invalid]]),
            ];
            for vector in vectors {
                assert!(matches!(
                    encode_attr_value(&vector),
                    Err(Error::InvalidArgument(message)) if message.contains("finite")
                ));

                let item = Item::from([(
                    "outer".into(),
                    AttributeValue::L(vec![AttributeValue::M(Item::from([(
                        "vector".into(),
                        vector,
                    )]))]),
                )]);
                assert!(matches!(
                    encode_item(&item),
                    Err(Error::InvalidArgument(message)) if message.contains("finite")
                ));
            }
        }
    }

    #[test]
    fn preserves_finite_vector_elements_and_dimensions() -> Result<()> {
        let item = Item::from([
            (
                "dense".into(),
                AttributeValue::V(vec![f32::MIN, 0.0, f32::MAX]),
            ),
            (
                "sparse".into(),
                AttributeValue::SparseVector(vec![(0, 1.0), (4, f32::MAX)]),
            ),
            (
                "multi".into(),
                AttributeValue::MultiVector(vec![vec![1.0, f32::MIN], vec![f32::MAX, 2.0]]),
            ),
        ]);
        let min = f64::from(f32::MIN);
        let max = f64::from(f32::MAX);
        let encoded = Value::Object(encode_item(&item)?);
        assert_eq!(
            encoded,
            json!({
                "dense": {"V": [min, 0.0, max]},
                "sparse": {"SV": [[0, 1.0], [4, max]]},
                "multi": {"MV": [[1.0, min], [max, 2.0]]}
            })
        );
        assert_eq!(decode_item(&encoded)?, item);
        Ok(())
    }
}
