#![forbid(unsafe_code)]
//! Schema builder, JSON <-> AttributeValue conversion, and partition routing for User Tables.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use contracts::table::{
    AttributeType, AttributeValue, DistanceMetric, Item, KeyAttribute, KeyScalar, KeySchema,
    MAX_MULTI_VECTOR_DIMENSION, MAX_VECTOR_DIMENSION, MAX_VECTOR_NLIST, MultiVectorIndexSpec,
    PartitionDirectoryPort, PartitionDirectorySnapshot, PayloadFieldType, PayloadIndexSpec,
    ProvisionedThroughput, QuantizationKind, SparseIndexSpec, SparseMetric, SparseTokenizerMode,
    TableId, TableKey, TableName, TableSchema, VectorIndexSpec,
};
use model::{Error, Result};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};
use transport::{AgentPool, TableClient};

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
                "vector dimension must be within 1..=16384",
            ));
        }
        let nlist = v.nlist.unwrap_or(16);
        if nlist == 0 || nlist > MAX_VECTOR_NLIST {
            return Err(Error::InvalidArgument(
                "vector nlist must be within 1..=16384",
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
            _ => return Err(Error::InvalidArgument("unsupported sparse index metric")),
        };
        let tokenizer = match s.tokenizer.as_deref() {
            None | Some("standard") => SparseTokenizerMode::UnicodeWordCjk2Gram,
            Some("whitespace") => SparseTokenizerMode::PreTokenizedSparse,
            Some(_) => return Err(Error::InvalidArgument("unsupported sparse tokenizer")),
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
            _ => return Err(Error::InvalidArgument("unsupported payload field_type")),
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
                "multi-vector dimensions must be within 1..=4096",
            ));
        }
        let metric = match mv.metric.to_ascii_lowercase().as_str() {
            "maxsim_cosine" | "cosine" => DistanceMetric::Cosine,
            "maxsim_dot" | "dot" => DistanceMetric::Dot,
            _ => return Err(Error::InvalidArgument("unsupported multi-vector metric")),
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
            "provisioned capacity exceeds 1,000,000 units",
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
        created_at_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u64::MAX as u128) as u64,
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
            "key attribute kind must be 'S', 'N', or 'B'",
        )),
    }
}

fn parse_distance_metric(raw: &str) -> Result<DistanceMetric> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cosine" => Ok(DistanceMetric::Cosine),
        "l2" => Ok(DistanceMetric::L2),
        "dot" => Ok(DistanceMetric::Dot),
        _ => Err(Error::InvalidArgument("unsupported distance metric")),
    }
}

fn parse_quantization(raw: &str) -> Result<QuantizationKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rabitq4" => Ok(QuantizationKind::RaBitQ4),
        "f32" | "float32" => Ok(QuantizationKind::Float32),
        "f16" | "float16" => Ok(QuantizationKind::Float16),
        "int8" | "int8scalar" => Ok(QuantizationKind::Int8Scalar),
        _ => Err(Error::InvalidArgument("unsupported vector quantization")),
    }
}

pub(crate) fn primary_table_client(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
) -> Result<TableClient> {
    if let Some(d) = dir
        && let Some(first) = d.partitions.first()
        && let Ok(client) = pool.table_client_for_group(first.group_id)
    {
        return Ok(client);
    }
    pool.table_client()
}

pub(crate) fn client_for_key(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    table_id: TableId,
    key: &TableKey,
) -> Result<TableClient> {
    if let Some(d) = dir
        && d.partitions.len() > 1
    {
        let pk_bytes = key.encode_partition_key()?;
        if let Some(part) = d.partitions.iter().find(|p| {
            pk_bytes.as_slice() >= p.start_key.as_slice()
                && p.end_key
                    .as_deref()
                    .is_none_or(|end| pk_bytes.as_slice() < end)
        }) && let Ok(client) = pool.table_client_for_group(part.group_id)
        {
            return Ok(client);
        }
    }
    let client = primary_table_client(pool, dir)?;
    if dir.is_none()
        && let Ok(range) = client.route_key(table_id, &key.encode_partition_key()?)
        && let Ok(routed) = pool.table_client_for_group(range.group_id)
    {
        return Ok(routed);
    }
    Ok(client)
}

pub(crate) fn parse_key_scalar_str(raw: &str, kind: AttributeType) -> Result<KeyScalar> {
    let scalar = match kind {
        AttributeType::String => KeyScalar::String(raw.to_owned()),
        AttributeType::Number => KeyScalar::Number(raw.to_owned()),
        AttributeType::Binary => {
            let bytes = STANDARD
                .decode(raw)
                .map_err(|_| Error::InvalidArgument("invalid base64 binary key"))?;
            KeyScalar::Binary(bytes)
        }
    };
    scalar.validate()?;
    Ok(scalar)
}

pub(crate) fn json_to_table_key(raw: &Value, key_schema: &KeySchema) -> Result<TableKey> {
    let obj = raw
        .as_object()
        .ok_or(Error::InvalidArgument("table key must be a JSON object"))?;
    let pk_val = obj
        .get(&key_schema.partition_key.name)
        .ok_or(Error::InvalidArgument("key missing partition key"))?;
    let pk = json_to_attr(pk_val, Some(key_schema.partition_key.kind), false, false)?
        .as_key_scalar(key_schema.partition_key.kind)?;
    let sk = match &key_schema.sort_key {
        Some(sk_attr) => {
            let sk_val = obj
                .get(&sk_attr.name)
                .ok_or(Error::InvalidArgument("key missing sort key"))?;
            Some(
                json_to_attr(sk_val, Some(sk_attr.kind), false, false)?
                    .as_key_scalar(sk_attr.kind)?,
            )
        }
        None => None,
    };
    let key = TableKey { pk, sk };
    key.validate()?;
    Ok(key)
}

pub(crate) fn json_to_item(raw: &Value, schema: &TableSchema) -> Result<Item> {
    let obj = raw
        .as_object()
        .ok_or(Error::InvalidArgument("item must be a JSON object"))?;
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
        item.insert(k.clone(), json_to_attr(v, key_kind, is_vec, is_mv)?);
    }
    Ok(item)
}

fn json_to_attr(
    val: &Value,
    key_kind: Option<AttributeType>,
    is_vector_attr: bool,
    is_mv_attr: bool,
) -> Result<AttributeValue> {
    if let Some(kind) = key_kind {
        if let Value::Object(map) = val
            && map.len() == 1
            && let Ok(typed) = serde_json::from_value::<AttributeValue>(val.clone())
        {
            return Ok(typed);
        }
        return match (kind, val) {
            (AttributeType::String, Value::String(s)) => Ok(AttributeValue::S(s.clone())),
            (AttributeType::Number, Value::Number(n)) => Ok(AttributeValue::N(n.to_string())),
            (AttributeType::Number, Value::String(s)) => Ok(AttributeValue::N(s.clone())),
            (AttributeType::Binary, Value::String(s)) => {
                Ok(AttributeValue::B(STANDARD.decode(s).map_err(|_| {
                    Error::InvalidArgument("invalid base64 binary key")
                })?))
            }
            _ => Err(Error::InvalidArgument(
                "key attribute does not match table key schema type",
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
        && let Ok(typed) = serde_json::from_value::<AttributeValue>(val.clone())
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
                out.insert(k.clone(), json_to_attr(v, None, false, false)?);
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
            let row_arr = row
                .as_array()
                .ok_or(Error::InvalidArgument("MV attribute must be 2D array"))?;
            let vec = row_arr
                .iter()
                .map(|x| {
                    x.as_f64()
                        .map(|f| f as f32)
                        .ok_or(Error::InvalidArgument("vector elements must be numbers"))
                })
                .collect::<Result<Vec<f32>>>()?;
            tokens.push(vec);
        }
        return Ok(AttributeValue::MultiVector(tokens));
    }
    if is_vector_attr {
        let vec = arr
            .iter()
            .map(|x| {
                x.as_f64()
                    .map(|f| f as f32)
                    .ok_or(Error::InvalidArgument("vector elements must be numbers"))
            })
            .collect::<Result<Vec<f32>>>()?;
        return Ok(AttributeValue::V(vec));
    }
    let list = arr
        .iter()
        .map(|elem| json_to_attr(elem, None, false, false))
        .collect::<Result<Vec<_>>>()?;
    Ok(AttributeValue::L(list))
}

pub(crate) fn item_to_json(item: Item) -> Value {
    let mut map = Map::new();
    for (k, v) in item {
        map.insert(k, attr_to_json(v));
    }
    Value::Object(map)
}

fn attr_to_json(attr: AttributeValue) -> Value {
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
        AttributeValue::L(list) => Value::Array(list.into_iter().map(attr_to_json).collect()),
        AttributeValue::M(m) => {
            Value::Object(m.into_iter().map(|(k, v)| (k, attr_to_json(v))).collect())
        }
        AttributeValue::Ss(set) => Value::Array(set.into_iter().map(Value::String).collect()),
        AttributeValue::Ns(set) => Value::Array(
            set.into_iter()
                .map(|n| attr_to_json(AttributeValue::N(n)))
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

pub(crate) fn encode_cursor(key: &TableKey) -> Result<String> {
    let bytes = serde_json::to_vec(key).map_err(|e| Error::Backend(Box::new(e)))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) fn decode_cursor(raw: &str) -> Result<TableKey> {
    if raw.len() > 8192 {
        return Err(Error::InvalidArgument("cursor exceeds max length"));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| Error::InvalidArgument("invalid table cursor"))?;
    let key: TableKey = serde_json::from_slice(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid table cursor"))?;
    key.validate()?;
    Ok(key)
}
