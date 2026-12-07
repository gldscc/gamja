//! Document JSON <-> `AttributeValue` / `TableKey` / `Item` codec for User Tables.

use crate::{
    table::{AttributeType, AttributeValue, Item, KeyScalar, KeySchema, TableKey, TableSchema},
    validation::parse_f32_json_array,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use model::{Error, Result};
use serde::Deserialize as _;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Parse a string-encoded partition/sort key scalar according to `kind`.
pub fn parse_key_scalar_str(raw: &str, kind: AttributeType) -> Result<KeyScalar> {
    let scalar = match kind {
        AttributeType::String => KeyScalar::String(raw.to_owned()),
        AttributeType::Number => KeyScalar::Number(raw.to_owned()),
        AttributeType::Binary => {
            let bytes = STANDARD
                .decode(raw)
                .map_err(|_| Error::InvalidArgument("invalid base64 binary key".into()))?;
            KeyScalar::Binary(bytes)
        }
    };
    scalar.validate()?;
    Ok(scalar)
}

/// Decode a document JSON object into a validated [`TableKey`].
pub fn document_json_to_table_key(raw: &Value, key_schema: &KeySchema) -> Result<TableKey> {
    let obj = raw.as_object().ok_or(Error::InvalidArgument(
        "table key must be a JSON object".into(),
    ))?;
    let pk_val = obj
        .get(&key_schema.partition_key.name)
        .ok_or(Error::InvalidArgument("key missing partition key".into()))?;
    let pk = document_json_to_attr(pk_val, Some(key_schema.partition_key.kind), false, false)?
        .as_key_scalar(key_schema.partition_key.kind)?;
    let sk = match &key_schema.sort_key {
        Some(sk_attr) => {
            let sk_val = obj
                .get(&sk_attr.name)
                .ok_or(Error::InvalidArgument("key missing sort key".into()))?;
            Some(
                document_json_to_attr(sk_val, Some(sk_attr.kind), false, false)?
                    .as_key_scalar(sk_attr.kind)?,
            )
        }
        None => None,
    };
    let key = TableKey { pk, sk };
    key.validate()?;
    Ok(key)
}

/// Decode a document JSON object into a table [`Item`] using `schema` for key/vector hints.
pub fn document_json_to_item(raw: &Value, schema: &TableSchema) -> Result<Item> {
    let obj = raw
        .as_object()
        .ok_or(Error::InvalidArgument("item must be a JSON object".into()))?;
    let mut item = BTreeMap::new();
    for (k, v) in obj {
        let key_kind = if *k == schema.key_schema.partition_key.name {
            Some(schema.key_schema.partition_key.kind)
        } else if schema
            .key_schema
            .sort_key
            .as_ref()
            .is_some_and(|sk| sk.name == *k)
        {
            schema.key_schema.sort_key.as_ref().map(|sk| sk.kind)
        } else {
            None
        };
        let is_vec = schema.vector_indexes.iter().any(|vi| vi.vector_attr == *k);
        let is_mv = schema
            .multi_vector_indexes
            .iter()
            .any(|mv| mv.attribute == *k);
        item.insert(
            k.clone(),
            document_json_to_attr(v, key_kind, is_vec, is_mv)?,
        );
    }
    Ok(item)
}

fn document_json_to_attr(
    val: &Value,
    key_kind: Option<AttributeType>,
    is_vector_attr: bool,
    is_mv_attr: bool,
) -> Result<AttributeValue> {
    if let Some(kind) = key_kind {
        if let Value::Object(map) = val
            && map.len() == 1
            && let Ok(typed) = AttributeValue::deserialize(val)
        {
            return Ok(typed);
        }
        return match (kind, val) {
            (AttributeType::String, Value::String(s)) => Ok(AttributeValue::S(s.clone())),
            (AttributeType::Number, Value::Number(n)) => Ok(AttributeValue::N(n.to_string())),
            (AttributeType::Number, Value::String(s)) => Ok(AttributeValue::N(s.clone())),
            (AttributeType::Binary, Value::String(s)) => {
                Ok(AttributeValue::B(STANDARD.decode(s).map_err(|_| {
                    Error::InvalidArgument("invalid base64 binary key".into())
                })?))
            }
            _ => Err(Error::InvalidArgument(
                "key attribute does not match table key schema type".into(),
            )),
        };
    }
    if let Value::Object(map) = val
        && map.len() == 1
        && let Some((tag, _)) = map.iter().next()
        && matches!(
            tag.as_str(),
            "S" | "N" | "B" | "Bool" | "Null" | "L" | "M" | "Ss" | "Ns" | "Bs" | "V" | "SV" | "MV"
        )
        && let Ok(typed) = AttributeValue::deserialize(val)
    {
        return Ok(typed);
    }
    match val {
        Value::Null => Ok(AttributeValue::Null),
        Value::Bool(b) => Ok(AttributeValue::Bool(*b)),
        Value::Number(n) => Ok(AttributeValue::N(n.to_string())),
        Value::String(s) => Ok(AttributeValue::S(s.clone())),
        Value::Array(arr) => json_array_to_attr(arr, is_vector_attr, is_mv_attr),
        Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), document_json_to_attr(v, None, false, false)?);
            }
            Ok(AttributeValue::M(out))
        }
    }
}

fn json_array_to_attr(
    arr: &[Value],
    is_vector_attr: bool,
    is_mv_attr: bool,
) -> Result<AttributeValue> {
    if is_mv_attr {
        let mut tokens = Vec::with_capacity(arr.len());
        for row in arr {
            let row_arr = row.as_array().ok_or(Error::InvalidArgument(
                "MV attribute must be 2D array".into(),
            ))?;
            tokens.push(parse_f32_json_array(row_arr)?);
        }
        return Ok(AttributeValue::MultiVector(tokens));
    }
    if is_vector_attr {
        return Ok(AttributeValue::V(parse_f32_json_array(arr)?));
    }
    let list = arr
        .iter()
        .map(|elem| document_json_to_attr(elem, None, false, false))
        .collect::<Result<Vec<_>>>()?;
    Ok(AttributeValue::L(list))
}

/// Encode a table [`Item`] as plain document JSON.
pub fn item_to_document_json(item: Item) -> Value {
    let mut map = Map::new();
    for (k, v) in item {
        map.insert(k, attr_to_document_json(v));
    }
    Value::Object(map)
}

/// Encode an [`AttributeValue`] as plain document JSON.
pub fn attr_to_document_json(attr: AttributeValue) -> Value {
    match attr {
        AttributeValue::S(s) => Value::String(s),
        AttributeValue::N(n) => n
            .parse::<i64>()
            .map(Value::from)
            .or_else(|_| {
                n.parse::<f64>()
                    .ok()
                    .and_then(serde_json::Number::from_f64)
                    .map(Value::Number)
                    .ok_or(())
            })
            .unwrap_or(Value::String(n)),
        AttributeValue::B(b) => Value::String(STANDARD.encode(b)),
        AttributeValue::Bool(b) => Value::Bool(b),
        AttributeValue::Null => Value::Null,
        AttributeValue::L(list) => {
            Value::Array(list.into_iter().map(attr_to_document_json).collect())
        }
        AttributeValue::M(m) => Value::Object(
            m.into_iter()
                .map(|(k, v)| (k, attr_to_document_json(v)))
                .collect(),
        ),
        AttributeValue::Ss(set) => Value::Array(set.into_iter().map(Value::String).collect()),
        AttributeValue::Ns(set) => Value::Array(
            set.into_iter()
                .map(|n| attr_to_document_json(AttributeValue::N(n)))
                .collect(),
        ),
        AttributeValue::Bs(set) => Value::Array(
            set.into_iter()
                .map(|b| Value::String(STANDARD.encode(b)))
                .collect(),
        ),
        AttributeValue::V(v) => serde_json::to_value(v).unwrap_or(Value::Null),
        AttributeValue::SparseVector(v) => serde_json::to_value(v).unwrap_or(Value::Null),
        AttributeValue::MultiVector(v) => serde_json::to_value(v).unwrap_or(Value::Null),
    }
}
