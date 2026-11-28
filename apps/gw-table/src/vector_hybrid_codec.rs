//! JSON request decoders and response encoders for Hybrid and Multi-Vector search.

use crate::{
    dynamo_json::{
        decode_f32_vector, decode_multi_vector, decode_sparse_vector, encode_item, encode_key,
    },
    error::DynamoError,
    vector_http::{
        decode_partition_key_flex, encode_vector_hit, get_str, vector_pushdown::PushdownStats,
    },
};
use contracts::table::{
    AttributeValue, ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp,
    MultiVectorQueryReq, MultiVectorQueryResp, PayloadPredicate, PayloadValue, QueryPlanInfo,
    TableSchema,
};
use serde_json::{Map, Value};

pub(super) fn decode_hybrid_query_req(
    body: &Value,
    schema: &TableSchema,
) -> Result<(HybridQueryReq, Option<AttributeValue>), DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("hybrid query body must be a JSON object"))?;
    let dense_index = get_str(obj, &["DenseIndex", "dense_index"]).map(str::to_owned);
    let dense_vector = match obj.get("DenseVector").or_else(|| obj.get("dense_vector")) {
        Some(Value::Null) | None => None,
        Some(v) => Some(decode_f32_vector(v)?),
    };
    let sparse_index = get_str(obj, &["SparseIndex", "sparse_index"]).map(str::to_owned);
    let sparse_vector = match obj.get("SparseVector").or_else(|| obj.get("sparse_vector")) {
        Some(Value::Null) | None => None,
        Some(v) => Some(decode_sparse_vector(v)?),
    };
    let text_query = get_str(obj, &["TextQuery", "text_query"]).map(str::to_owned);
    let fusion = match obj.get("Fusion").or_else(|| obj.get("fusion")) {
        Some(Value::Null) | None => FusionStrategy::Rrf { k: 60 },
        Some(v) => decode_fusion_strategy(v)?,
    };
    let payload_filter = match obj
        .get("PayloadFilter")
        .or_else(|| obj.get("payload_filter"))
    {
        Some(Value::Null) | None => None,
        Some(v) => Some(decode_payload_predicate(v, 0)?),
    };
    let top_k = obj
        .get("TopK")
        .or_else(|| obj.get("top_k"))
        .and_then(Value::as_u64)
        .unwrap_or(10) as usize;
    let nprobe = obj
        .get("Nprobe")
        .or_else(|| obj.get("nprobe"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let ef_search = obj
        .get("EfSearch")
        .or_else(|| obj.get("ef_search"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let consistent_read = bool_field(obj, &["ConsistentRead", "consistent_read"], false);
    let include_item = bool_field(obj, &["IncludeItem", "include_item"], true);
    let explain = bool_field(obj, &["Explain", "explain"], false);
    let pk_hint = decode_opt_pk_hint(obj, schema)?;

    let req = HybridQueryReq {
        table_id: schema.id,
        dense_index,
        dense_vector,
        sparse_index,
        sparse_vector,
        text_query,
        fusion,
        payload_filter,
        top_k,
        nprobe,
        ef_search,
        consistent_read,
        include_item,
        explain,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok((req, pk_hint))
}

pub(super) fn decode_multivec_query_req(
    body: &Value,
    schema: &TableSchema,
) -> Result<(MultiVectorQueryReq, Option<AttributeValue>), DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("multi-vector query body must be a JSON object"))?;
    let index_name = get_str(obj, &["IndexName", "index_name"])
        .ok_or_else(|| DynamoError::validation("multi-vector query requires IndexName"))?;
    let vec_val = obj
        .get("QueryVectors")
        .or_else(|| obj.get("query_vectors"))
        .ok_or_else(|| DynamoError::validation("multi-vector query requires QueryVectors"))?;
    let query_vectors = decode_multi_vector(vec_val)?;
    let payload_filter = match obj
        .get("PayloadFilter")
        .or_else(|| obj.get("payload_filter"))
    {
        Some(Value::Null) | None => None,
        Some(v) => Some(decode_payload_predicate(v, 0)?),
    };
    let top_k = obj
        .get("TopK")
        .or_else(|| obj.get("top_k"))
        .and_then(Value::as_u64)
        .unwrap_or(10) as usize;
    let consistent_read = bool_field(obj, &["ConsistentRead", "consistent_read"], false);
    let include_item = bool_field(obj, &["IncludeItem", "include_item"], true);
    let explain = bool_field(obj, &["Explain", "explain"], false);
    let pk_hint = decode_opt_pk_hint(obj, schema)?;

    let req = MultiVectorQueryReq {
        table_id: schema.id,
        index_name: index_name.to_owned(),
        query_vectors,
        payload_filter,
        top_k,
        consistent_read,
        include_item,
        explain,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok((req, pk_hint))
}

fn decode_opt_pk_hint(
    obj: &Map<String, Value>,
    schema: &TableSchema,
) -> Result<Option<AttributeValue>, DynamoError> {
    match obj.get("PartitionKey").or_else(|| obj.get("partition_key")) {
        Some(Value::Null) | None => Ok(None),
        Some(v) => Ok(Some(decode_partition_key_flex(
            v,
            schema.key_schema.partition_key.kind,
        )?)),
    }
}

fn bool_field(obj: &Map<String, Value>, keys: &[&str], default: bool) -> bool {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_bool))
        .unwrap_or(default)
}

fn decode_fusion_strategy(val: &Value) -> Result<FusionStrategy, DynamoError> {
    if let Some(s) = val.as_str() {
        return match s.to_ascii_uppercase().as_str() {
            "RRF" => Ok(FusionStrategy::Rrf { k: 60 }),
            _ => Err(DynamoError::validation(format!(
                "unsupported FusionStrategy '{s}'"
            ))),
        };
    }
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("Fusion must be an object or string"))?;
    if let Some(inner) = obj.get("Rrf").or_else(|| obj.get("rrf")) {
        let k = inner
            .as_object()
            .and_then(|m| m.get("k").or_else(|| m.get("K")))
            .and_then(Value::as_u64)
            .unwrap_or(60);
        let k_u32 = u32::try_from(k).map_err(|_| DynamoError::validation("RRF k exceeds u32"))?;
        return Ok(FusionStrategy::Rrf { k: k_u32 });
    }
    if let Some(inner) = obj
        .get("WeightedLinear")
        .or_else(|| obj.get("weighted_linear"))
        .and_then(Value::as_object)
    {
        return parse_weighted_linear(inner);
    }
    if let Some(kind) = get_str(obj, &["type", "Type", "strategy", "Strategy"]) {
        return match kind.to_ascii_uppercase().as_str() {
            "RRF" => {
                let k = obj
                    .get("k")
                    .or_else(|| obj.get("K"))
                    .and_then(Value::as_u64)
                    .unwrap_or(60);
                let k_u32 =
                    u32::try_from(k).map_err(|_| DynamoError::validation("RRF k exceeds u32"))?;
                Ok(FusionStrategy::Rrf { k: k_u32 })
            }
            "WEIGHTED_LINEAR" | "WEIGHTEDLINEAR" => parse_weighted_linear(obj),
            other => Err(DynamoError::validation(format!(
                "unsupported FusionStrategy '{other}'"
            ))),
        };
    }
    Err(DynamoError::validation("invalid Fusion specification"))
}

fn parse_weighted_linear(obj: &Map<String, Value>) -> Result<FusionStrategy, DynamoError> {
    let dense_weight = obj
        .get("dense_weight")
        .or_else(|| obj.get("DenseWeight"))
        .and_then(Value::as_f64)
        .ok_or_else(|| DynamoError::validation("WeightedLinear requires dense_weight"))?
        as f32;
    let sparse_weight = obj
        .get("sparse_weight")
        .or_else(|| obj.get("SparseWeight"))
        .and_then(Value::as_f64)
        .ok_or_else(|| DynamoError::validation("WeightedLinear requires sparse_weight"))?
        as f32;
    Ok(FusionStrategy::WeightedLinear {
        dense_weight,
        sparse_weight,
    })
}

fn decode_payload_predicate(val: &Value, depth: usize) -> Result<PayloadPredicate, DynamoError> {
    if depth >= contracts::table::MAX_PAYLOAD_PREDICATE_DEPTH {
        return Err(DynamoError::validation(
            "payload predicate exceeds max nesting depth of 16",
        ));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("PayloadFilter must be a JSON object"))?;
    if obj.len() != 1 {
        return Err(DynamoError::validation(
            "PayloadFilter object must contain exactly one operator tag",
        ));
    }
    let Some((tag, inner)) = obj.iter().next() else {
        return Err(DynamoError::validation("PayloadFilter must not be empty"));
    };
    match tag.to_ascii_lowercase().as_str() {
        "eq" => {
            let m = as_filter_obj(inner, "Eq")?;
            let attribute = req_filter_str(m, &["attribute", "Attribute"], "Eq")?.to_owned();
            let v = m
                .get("value")
                .or_else(|| m.get("Value"))
                .ok_or_else(|| DynamoError::validation("Payload Eq requires value"))?;
            Ok(PayloadPredicate::Eq {
                attribute,
                value: decode_payload_value(v)?,
            })
        }
        "in" => {
            let m = as_filter_obj(inner, "In")?;
            let attribute = req_filter_str(m, &["attribute", "Attribute"], "In")?.to_owned();
            let arr = m
                .get("values")
                .or_else(|| m.get("Values"))
                .and_then(Value::as_array)
                .ok_or_else(|| DynamoError::validation("Payload In requires values array"))?;
            let values = arr
                .iter()
                .map(decode_payload_value)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(PayloadPredicate::In { attribute, values })
        }
        "range" => {
            let m = as_filter_obj(inner, "Range")?;
            let attribute = req_filter_str(m, &["attribute", "Attribute"], "Range")?.to_owned();
            let min = opt_f64(m, &["min", "Min"])?;
            let max = opt_f64(m, &["max", "Max"])?;
            Ok(PayloadPredicate::Range {
                attribute,
                min,
                max,
            })
        }
        "booleq" | "bool_eq" => {
            let m = as_filter_obj(inner, "BoolEq")?;
            let attribute = req_filter_str(m, &["attribute", "Attribute"], "BoolEq")?.to_owned();
            let value = m
                .get("value")
                .or_else(|| m.get("Value"))
                .and_then(Value::as_bool)
                .ok_or_else(|| DynamoError::validation("Payload BoolEq requires boolean value"))?;
            Ok(PayloadPredicate::BoolEq { attribute, value })
        }
        "tagcontainsany" | "tag_contains_any" => {
            let m = as_filter_obj(inner, "TagContainsAny")?;
            let attribute =
                req_filter_str(m, &["attribute", "Attribute"], "TagContainsAny")?.to_owned();
            let arr = m
                .get("tags")
                .or_else(|| m.get("Tags"))
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    DynamoError::validation("Payload TagContainsAny requires tags array")
                })?;
            let tags = arr
                .iter()
                .map(|t| {
                    t.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| DynamoError::validation("payload tags must be strings"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(PayloadPredicate::TagContainsAny { attribute, tags })
        }
        "and" => {
            let arr = inner
                .as_array()
                .ok_or_else(|| DynamoError::validation("Payload And must be an array"))?;
            let preds = arr
                .iter()
                .map(|p| decode_payload_predicate(p, depth + 1))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(PayloadPredicate::And(preds))
        }
        "or" => {
            let arr = inner
                .as_array()
                .ok_or_else(|| DynamoError::validation("Payload Or must be an array"))?;
            let preds = arr
                .iter()
                .map(|p| decode_payload_predicate(p, depth + 1))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(PayloadPredicate::Or(preds))
        }
        other => Err(DynamoError::validation(format!(
            "unsupported PayloadFilter operator '{other}'"
        ))),
    }
}

fn as_filter_obj<'a>(val: &'a Value, op: &str) -> Result<&'a Map<String, Value>, DynamoError> {
    val.as_object()
        .ok_or_else(|| DynamoError::validation(format!("Payload {op} body must be an object")))
}

fn req_filter_str<'a>(
    obj: &'a Map<String, Value>,
    keys: &[&str],
    op: &str,
) -> Result<&'a str, DynamoError> {
    get_str(obj, keys)
        .ok_or_else(|| DynamoError::validation(format!("Payload {op} requires attribute")))
}

fn opt_f64(obj: &Map<String, Value>, keys: &[&str]) -> Result<Option<f64>, DynamoError> {
    for k in keys {
        if let Some(v) = obj.get(*k)
            && !v.is_null()
        {
            return v
                .as_f64()
                .map(Some)
                .ok_or_else(|| DynamoError::validation("payload range bound must be a number"));
        }
    }
    Ok(None)
}

fn decode_payload_value(val: &Value) -> Result<PayloadValue, DynamoError> {
    if let Some(s) = val.as_str() {
        return Ok(PayloadValue::Keyword(s.to_owned()));
    }
    if let Some(b) = val.as_bool() {
        return Ok(PayloadValue::Bool(b));
    }
    if let Some(i) = val.as_i64() {
        return Ok(PayloadValue::Int(i));
    }
    if let Some(f) = val.as_f64() {
        return Ok(PayloadValue::Float(f));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("invalid PayloadValue"))?;
    if let Some(v) = obj
        .get("Keyword")
        .or_else(|| obj.get("keyword"))
        .and_then(Value::as_str)
    {
        return Ok(PayloadValue::Keyword(v.to_owned()));
    }
    if let Some(v) = obj
        .get("Int")
        .or_else(|| obj.get("int"))
        .and_then(Value::as_i64)
    {
        return Ok(PayloadValue::Int(v));
    }
    if let Some(v) = obj
        .get("Float")
        .or_else(|| obj.get("float"))
        .and_then(Value::as_f64)
    {
        return Ok(PayloadValue::Float(v));
    }
    if let Some(v) = obj
        .get("Bool")
        .or_else(|| obj.get("bool"))
        .and_then(Value::as_bool)
    {
        return Ok(PayloadValue::Bool(v));
    }
    Err(DynamoError::validation("unsupported PayloadValue"))
}

pub(super) fn encode_hybrid_resp_with_pushdown(
    resp: &HybridQueryResp,
    schema: &TableSchema,
    pascal_case: bool,
    pushdown: Option<&PushdownStats>,
) -> Value {
    let (k_key, k_item, k_score, k_dr, k_sr) = if pascal_case {
        ("Key", "Item", "Score", "DenseRank", "SparseRank")
    } else {
        ("key", "item", "score", "dense_rank", "sparse_rank")
    };
    let items: Vec<Value> = resp
        .items
        .iter()
        .map(|h| {
            let mut m = Map::new();
            m.insert(
                k_key.into(),
                Value::Object(encode_key(&h.key, &schema.key_schema)),
            );
            if let Some(it) = &h.item {
                m.insert(k_item.into(), Value::Object(encode_item(it)));
            }
            m.insert(k_score.into(), serde_json::json!(h.score));
            if let Some(dr) = h.dense_rank {
                m.insert(k_dr.into(), serde_json::json!(dr));
            }
            if let Some(sr) = h.sparse_rank {
                m.insert(k_sr.into(), serde_json::json!(sr));
            }
            Value::Object(m)
        })
        .collect();
    finish_search_resp(items, resp.plan.as_ref(), pushdown, pascal_case)
}

pub(super) fn encode_multivec_resp_with_pushdown(
    resp: &MultiVectorQueryResp,
    schema: &TableSchema,
    pascal_case: bool,
    pushdown: Option<&PushdownStats>,
) -> Value {
    let items: Vec<Value> = resp
        .items
        .iter()
        .map(|h| encode_vector_hit(h, schema, pascal_case))
        .collect();
    finish_search_resp(items, resp.plan.as_ref(), pushdown, pascal_case)
}

fn finish_search_resp(
    items: Vec<Value>,
    plan: Option<&QueryPlanInfo>,
    pushdown: Option<&PushdownStats>,
    pascal_case: bool,
) -> Value {
    let (k_items, k_plan) = if pascal_case {
        ("Items", "Plan")
    } else {
        ("items", "plan")
    };
    let mut out = Map::new();
    out.insert(k_items.into(), Value::Array(items));
    if let Some(plan) = plan {
        out.insert(
            k_plan.into(),
            encode_query_plan(plan, pushdown, pascal_case),
        );
    }
    Value::Object(out)
}

fn encode_query_plan(
    plan: &QueryPlanInfo,
    pushdown: Option<&PushdownStats>,
    pascal_case: bool,
) -> Value {
    let path_str = match plan.execution_path {
        ExecutionPath::DenseOnly => "DenseOnly",
        ExecutionPath::SparseWand => "SparseWand",
        ExecutionPath::HybridRrf => "HybridRrf",
        ExecutionPath::HybridLinear => "HybridLinear",
        ExecutionPath::PayloadPreFilterExact => "PayloadPreFilterExact",
        ExecutionPath::PostFilterIvfBitmap => "PostFilterIvfBitmap",
        ExecutionPath::MultiVectorMaxSim => "MultiVectorMaxSim",
    };
    let mut m = Map::new();
    if pascal_case {
        m.insert("ExecutionPath".into(), serde_json::json!(path_str));
        m.insert(
            "EstimatedCandidates".into(),
            serde_json::json!(plan.estimated_candidates),
        );
        m.insert(
            "SelectivityBps".into(),
            serde_json::json!(plan.selectivity_bps),
        );
        if let Some(pd) = pushdown {
            m.insert(
                "PushdownPartitions".into(),
                serde_json::json!(pd.pushdown_partitions),
            );
            m.insert(
                "LocalTopkMerged".into(),
                serde_json::json!(pd.local_topk_merged),
            );
            m.insert("HydratedItems".into(), serde_json::json!(pd.hydrated_items));
        }
    } else {
        m.insert("execution_path".into(), serde_json::json!(path_str));
        m.insert(
            "estimated_candidates".into(),
            serde_json::json!(plan.estimated_candidates),
        );
        m.insert(
            "selectivity_bps".into(),
            serde_json::json!(plan.selectivity_bps),
        );
        if let Some(pd) = pushdown {
            m.insert(
                "pushdown_partitions".into(),
                serde_json::json!(pd.pushdown_partitions),
            );
            m.insert(
                "local_topk_merged".into(),
                serde_json::json!(pd.local_topk_merged),
            );
            m.insert(
                "hydrated_items".into(),
                serde_json::json!(pd.hydrated_items),
            );
        }
    }
    Value::Object(m)
}
