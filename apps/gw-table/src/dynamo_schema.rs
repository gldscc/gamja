//! DynamoDB JSON 1.0 schema codec (`CreateTable` and `TableDescription`).

#[path = "dynamo_schema_ext.rs"]
mod dynamo_schema_ext;

use crate::error::DynamoError;
use contracts::table::{
    AttributeType, DistanceMetric, GlobalSecondaryIndex, KeyAttribute, KeySchema,
    LocalSecondaryIndex, Projection, ProvisionedThroughput, QuantizationKind, TableId, TableName,
    TableSchema, TtlSpec, VectorIndexSpec,
};
use dynamo_schema_ext::{
    append_extended_indexes, decode_multi_vector_index, decode_payload_index, decode_sparse_index,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Deterministic nonzero `TableId` derived from `table_name` via SHA-256.
pub fn deterministic_table_id(table_name: &str) -> TableId {
    let digest = Sha256::digest(table_name.as_bytes());
    let raw = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    TableId(if raw == 0 { 1 } else { raw })
}

/// Parse DynamoDB JSON 1.0 `CreateTable` payload into `(TableSchema, initial_partitions)`.
pub fn decode_create_table(val: &Value, now_ms: u64) -> Result<(TableSchema, usize), DynamoError> {
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("CreateTable request must be a JSON object"))?;
    let table_name = obj
        .get("TableName")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("CreateTable requires TableName"))?;
    TableName::validate_str(table_name).map_err(|e| DynamoError::validation(e.to_string()))?;

    let id = match obj.get("TableId") {
        Some(v) => TableId(
            v.as_u64()
                .ok_or_else(|| DynamoError::validation("TableId must be a positive integer"))?,
        ),
        None => deterministic_table_id(table_name),
    };

    let attr_defs = decode_attr_definitions(obj.get("AttributeDefinitions"))?;
    let key_schema = decode_key_schema(
        obj.get("KeySchema")
            .ok_or_else(|| DynamoError::validation("CreateTable requires KeySchema"))?,
        &attr_defs,
    )?;

    let mut lsis = Vec::new();
    if let Some(raw_lsis) = obj.get("LocalSecondaryIndexes") {
        let arr = raw_lsis
            .as_array()
            .ok_or_else(|| DynamoError::validation("LocalSecondaryIndexes must be an array"))?;
        for entry in arr {
            let e = entry
                .as_object()
                .ok_or_else(|| DynamoError::validation("LSI entry must be an object"))?;
            let name = e
                .get("IndexName")
                .and_then(Value::as_str)
                .ok_or_else(|| DynamoError::validation("LSI requires IndexName"))?;
            let lsi_ks = decode_key_schema(
                e.get("KeySchema")
                    .ok_or_else(|| DynamoError::validation("LSI requires KeySchema"))?,
                &attr_defs,
            )?;
            let sort_key = lsi_ks
                .sort_key
                .ok_or_else(|| DynamoError::validation("LSI KeySchema requires RANGE sort key"))?;
            lsis.push(LocalSecondaryIndex {
                name: name.to_owned(),
                sort_key,
                projection: decode_projection(e.get("Projection"))?,
            });
        }
    }

    let mut gsis = Vec::new();
    if let Some(raw_gsis) = obj.get("GlobalSecondaryIndexes") {
        let arr = raw_gsis
            .as_array()
            .ok_or_else(|| DynamoError::validation("GlobalSecondaryIndexes must be an array"))?;
        for entry in arr {
            let e = entry
                .as_object()
                .ok_or_else(|| DynamoError::validation("GSI entry must be an object"))?;
            let name = e
                .get("IndexName")
                .and_then(Value::as_str)
                .ok_or_else(|| DynamoError::validation("GSI requires IndexName"))?;
            let ks = decode_key_schema(
                e.get("KeySchema")
                    .ok_or_else(|| DynamoError::validation("GSI requires KeySchema"))?,
                &attr_defs,
            )?;
            gsis.push(GlobalSecondaryIndex {
                name: name.to_owned(),
                key_schema: ks,
                projection: decode_projection(e.get("Projection"))?,
            });
        }
    }

    let vector_indexes = decode_index_array(
        obj.get("VectorIndexes"),
        "VectorIndexes",
        decode_vector_index,
    )?;
    let sparse_indexes = decode_index_array(
        obj.get("SparseIndexes"),
        "SparseIndexes",
        decode_sparse_index,
    )?;
    let payload_indexes = decode_index_array(
        obj.get("PayloadIndexes"),
        "PayloadIndexes",
        decode_payload_index,
    )?;
    let multi_vector_indexes = decode_index_array(
        obj.get("MultiVectorIndexes"),
        "MultiVectorIndexes",
        decode_multi_vector_index,
    )?;

    let ttl = match obj.get("TimeToLiveSpecification") {
        Some(raw) => {
            let t = raw.as_object().ok_or_else(|| {
                DynamoError::validation("TimeToLiveSpecification must be an object")
            })?;
            let attr_name = t
                .get("AttributeName")
                .and_then(Value::as_str)
                .ok_or_else(|| DynamoError::validation("TTL requires AttributeName"))?;
            let enabled = t.get("Enabled").and_then(Value::as_bool).unwrap_or(true);
            Some(TtlSpec {
                attr_name: attr_name.to_owned(),
                enabled,
            })
        }
        None => None,
    };

    let throughput = match obj.get("ProvisionedThroughput") {
        Some(raw) => {
            let p = raw.as_object().ok_or_else(|| {
                DynamoError::validation("ProvisionedThroughput must be an object")
            })?;
            ProvisionedThroughput {
                read_capacity_units: p
                    .get("ReadCapacityUnits")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                write_capacity_units: p
                    .get("WriteCapacityUnits")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            }
        }
        None => ProvisionedThroughput::default(),
    };

    let initial_partitions = obj
        .get("InitialPartitions")
        .and_then(Value::as_u64)
        .unwrap_or(1) as usize;

    let schema = TableSchema {
        id,
        name: table_name.to_owned(),
        key_schema,
        lsis,
        gsis,
        vector_indexes,
        sparse_indexes,
        payload_indexes,
        multi_vector_indexes,
        ttl,
        throughput,
        created_at_ms: now_ms,
    };
    schema
        .validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok((schema, initial_partitions))
}

fn decode_attr_definitions(
    val: Option<&Value>,
) -> Result<BTreeMap<String, AttributeType>, DynamoError> {
    let mut defs = BTreeMap::new();
    let Some(raw) = val else {
        return Ok(defs);
    };
    let arr = raw
        .as_array()
        .ok_or_else(|| DynamoError::validation("AttributeDefinitions must be an array"))?;
    for entry in arr {
        let obj = entry
            .as_object()
            .ok_or_else(|| DynamoError::validation("AttributeDefinition must be an object"))?;
        let name = obj
            .get("AttributeName")
            .and_then(Value::as_str)
            .ok_or_else(|| DynamoError::validation("AttributeDefinition requires AttributeName"))?;
        let kind_str = obj
            .get("AttributeType")
            .and_then(Value::as_str)
            .ok_or_else(|| DynamoError::validation("AttributeDefinition requires AttributeType"))?;
        let kind = match kind_str {
            "S" => AttributeType::String,
            "N" => AttributeType::Number,
            "B" => AttributeType::Binary,
            other => {
                return Err(DynamoError::validation(format!(
                    "unsupported key AttributeType '{other}'"
                )));
            }
        };
        defs.insert(name.to_owned(), kind);
    }
    Ok(defs)
}

fn decode_key_schema(
    val: &Value,
    defs: &BTreeMap<String, AttributeType>,
) -> Result<KeySchema, DynamoError> {
    let arr = val
        .as_array()
        .ok_or_else(|| DynamoError::validation("KeySchema must be an array"))?;
    let mut hash_attr = None;
    let mut range_attr = None;
    for entry in arr {
        let obj = entry
            .as_object()
            .ok_or_else(|| DynamoError::validation("KeySchemaElement must be an object"))?;
        let name = obj
            .get("AttributeName")
            .and_then(Value::as_str)
            .ok_or_else(|| DynamoError::validation("KeySchemaElement requires AttributeName"))?;
        let key_type = obj
            .get("KeyType")
            .and_then(Value::as_str)
            .ok_or_else(|| DynamoError::validation("KeySchemaElement requires KeyType"))?;
        let kind = defs.get(name).copied().unwrap_or(AttributeType::String);
        let attr = KeyAttribute {
            name: name.to_owned(),
            kind,
        };
        match key_type {
            "HASH" => hash_attr = Some(attr),
            "RANGE" => range_attr = Some(attr),
            other => {
                return Err(DynamoError::validation(format!(
                    "unsupported KeyType '{other}'"
                )));
            }
        }
    }
    let partition_key =
        hash_attr.ok_or_else(|| DynamoError::validation("KeySchema requires a HASH key"))?;
    Ok(KeySchema {
        partition_key,
        sort_key: range_attr,
    })
}

fn decode_projection(val: Option<&Value>) -> Result<Projection, DynamoError> {
    let Some(raw) = val else {
        return Ok(Projection::All);
    };
    let obj = raw
        .as_object()
        .ok_or_else(|| DynamoError::validation("Projection must be an object"))?;
    match obj
        .get("ProjectionType")
        .and_then(Value::as_str)
        .unwrap_or("ALL")
    {
        "ALL" => Ok(Projection::All),
        "KEYS_ONLY" => Ok(Projection::KeysOnly),
        "INCLUDE" => {
            let attrs = obj
                .get("NonKeyAttributes")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    DynamoError::validation("INCLUDE projection requires NonKeyAttributes")
                })?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| DynamoError::validation("NonKeyAttributes must be strings"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Projection::Include(attrs))
        }
        other => Err(DynamoError::validation(format!(
            "unsupported ProjectionType '{other}'"
        ))),
    }
}

fn decode_index_array<T>(
    raw: Option<&Value>,
    field: &str,
    decode: fn(&Value) -> Result<T, DynamoError>,
) -> Result<Vec<T>, DynamoError> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| DynamoError::validation(format!("{field} must be an array")))?;
    arr.iter().map(decode).collect()
}

fn first_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
}

fn parse_distance_metric(raw: Option<&str>) -> Result<DistanceMetric, DynamoError> {
    match raw.unwrap_or("COSINE").to_ascii_uppercase().as_str() {
        "COSINE" => Ok(DistanceMetric::Cosine),
        "DOT" => Ok(DistanceMetric::Dot),
        "L2" | "EUCLIDEAN" => Ok(DistanceMetric::L2),
        other => Err(DynamoError::validation(format!(
            "unsupported DistanceMetric '{other}'"
        ))),
    }
}

fn parse_quantization(raw: Option<&str>) -> Result<QuantizationKind, DynamoError> {
    match raw.unwrap_or("FLOAT32").to_ascii_uppercase().as_str() {
        "FLOAT32" | "F32" => Ok(QuantizationKind::Float32),
        "FLOAT16" | "F16" => Ok(QuantizationKind::Float16),
        "INT8" | "INT8SCALAR" | "INT8_SCALAR" => Ok(QuantizationKind::Int8Scalar),
        "RABITQ4" | "RABITQ" => Ok(QuantizationKind::RaBitQ4),
        other => Err(DynamoError::validation(format!(
            "unsupported Quantization '{other}'"
        ))),
    }
}

fn decode_vector_index(val: &Value) -> Result<VectorIndexSpec, DynamoError> {
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("VectorIndex must be an object"))?;
    let name = obj
        .get("IndexName")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("VectorIndex requires IndexName"))?;
    let vector_attr = obj
        .get("VectorAttribute")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("VectorIndex requires VectorAttribute"))?;
    let dim_u64 = obj
        .get("Dimension")
        .and_then(Value::as_u64)
        .ok_or_else(|| DynamoError::validation("VectorIndex requires Dimension"))?;
    let dimension = u16::try_from(dim_u64)
        .map_err(|_| DynamoError::validation("VectorIndex Dimension exceeds u16"))?;
    let metric = parse_distance_metric(obj.get("DistanceMetric").and_then(Value::as_str))?;
    let quantization = parse_quantization(obj.get("Quantization").and_then(Value::as_str))?;
    let nlist_u64 = obj.get("Nlist").and_then(Value::as_u64).unwrap_or(16);
    let nlist = u16::try_from(nlist_u64)
        .map_err(|_| DynamoError::validation("VectorIndex Nlist exceeds u16"))?;
    Ok(VectorIndexSpec {
        name: name.to_owned(),
        vector_attr: vector_attr.to_owned(),
        dimension,
        metric,
        quantization,
        nlist,
    })
}

/// Encode a `TableSchema` as a DynamoDB JSON 1.0 `TableDescription` payload.
pub fn encode_table_description(
    schema: &TableSchema,
    partition_count: usize,
    status: &str,
) -> Value {
    let mut defs = BTreeMap::new();
    defs.insert(
        schema.key_schema.partition_key.name.clone(),
        attr_type_tag(schema.key_schema.partition_key.kind),
    );
    if let Some(sk) = &schema.key_schema.sort_key {
        defs.insert(sk.name.clone(), attr_type_tag(sk.kind));
    }
    for lsi in &schema.lsis {
        defs.insert(lsi.sort_key.name.clone(), attr_type_tag(lsi.sort_key.kind));
    }
    for gsi in &schema.gsis {
        defs.insert(
            gsi.key_schema.partition_key.name.clone(),
            attr_type_tag(gsi.key_schema.partition_key.kind),
        );
        if let Some(sk) = &gsi.key_schema.sort_key {
            defs.insert(sk.name.clone(), attr_type_tag(sk.kind));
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
        "KeySchema": encode_key_schema(&schema.key_schema),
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
                    "KeySchema": encode_key_schema(&KeySchema {
                        partition_key: schema.key_schema.partition_key.clone(),
                        sort_key: Some(l.sort_key.clone()),
                    }),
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
                    "KeySchema": encode_key_schema(&g.key_schema),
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

fn encode_key_schema(ks: &KeySchema) -> Vec<Value> {
    let mut out = vec![serde_json::json!({
        "AttributeName": ks.partition_key.name,
        "KeyType": "HASH",
    })];
    if let Some(sk) = &ks.sort_key {
        out.push(serde_json::json!({
            "AttributeName": sk.name,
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
