//! Filter, fusion, and search request builders for Console Hybrid and Multi-Vector queries.

use contracts::table::{
    FusionStrategy, HybridQueryReq, HybridScoredItem, MAX_PAYLOAD_PREDICATE_DEPTH,
    MultiVectorQueryReq, PayloadPredicate, PayloadValue, QueryPlanInfo, ScoredTableItem, TableId,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const fn default_top_k() -> usize {
    10
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
pub struct ConsoleHybridSearchRequest {
    #[serde(default)]
    pub dense_index: Option<String>,
    #[serde(default)]
    pub dense_vector: Option<Vec<f32>>,
    #[serde(default)]
    pub sparse_index: Option<String>,
    #[serde(default)]
    pub sparse_vector: Option<Vec<(u32, f32)>>,
    #[serde(default)]
    pub text_query: Option<String>,
    #[serde(default)]
    pub fusion: Option<Value>,
    #[serde(default)]
    pub payload_filter: Option<Value>,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
    #[serde(default)]
    pub nprobe: Option<usize>,
    #[serde(default)]
    pub ef_search: Option<usize>,
    #[serde(default)]
    pub consistent_read: bool,
    #[serde(default = "default_true")]
    pub include_item: bool,
    #[serde(default = "default_true")]
    pub explain: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ConsoleMultiVecSearchRequest {
    pub index_name: String,
    pub query_vectors: Vec<Vec<f32>>,
    #[serde(default)]
    pub payload_filter: Option<Value>,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
    #[serde(default)]
    pub consistent_read: bool,
    #[serde(default = "default_true")]
    pub include_item: bool,
    #[serde(default = "default_true")]
    pub explain: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConsoleHybridSearchResponse {
    pub table: String,
    pub table_id: u64,
    pub items: Vec<HybridScoredItem>,
    pub plan: Option<QueryPlanInfo>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConsoleMultiVecSearchResponse {
    pub table: String,
    pub table_id: u64,
    pub items: Vec<ScoredTableItem>,
    pub plan: Option<QueryPlanInfo>,
}

pub(super) fn build_hybrid_query_req(
    table_id: TableId,
    input: ConsoleHybridSearchRequest,
) -> Result<HybridQueryReq> {
    let fusion = match &input.fusion {
        Some(v) if !v.is_null() => parse_fusion_value(v)?,
        _ => FusionStrategy::Rrf { k: 60 },
    };
    let payload_filter = parse_optional_filter(input.payload_filter.as_ref())?;
    Ok(HybridQueryReq {
        table_id,
        dense_index: input.dense_index.filter(|s| !s.trim().is_empty()),
        dense_vector: input.dense_vector,
        sparse_index: input.sparse_index.filter(|s| !s.trim().is_empty()),
        sparse_vector: input.sparse_vector,
        text_query: input.text_query.filter(|s| !s.trim().is_empty()),
        fusion,
        payload_filter,
        top_k: input.top_k,
        nprobe: input.nprobe,
        ef_search: input.ef_search,
        consistent_read: input.consistent_read,
        include_item: input.include_item,
        explain: input.explain,
    })
}

pub(super) fn build_multivec_query_req(
    table_id: TableId,
    input: ConsoleMultiVecSearchRequest,
) -> Result<MultiVectorQueryReq> {
    let payload_filter = parse_optional_filter(input.payload_filter.as_ref())?;
    Ok(MultiVectorQueryReq {
        table_id,
        index_name: input.index_name,
        query_vectors: input.query_vectors,
        payload_filter,
        top_k: input.top_k,
        consistent_read: input.consistent_read,
        include_item: input.include_item,
        explain: input.explain,
    })
}

fn parse_optional_filter(val: Option<&Value>) -> Result<Option<PayloadPredicate>> {
    match val {
        Some(v) if !v.is_null() => Ok(Some(parse_payload_predicate(v, 0)?)),
        _ => Ok(None),
    }
}

pub fn parse_fusion_value(val: &Value) -> Result<FusionStrategy> {
    if let Ok(native) = FusionStrategy::deserialize(val) {
        native.validate()?;
        return Ok(native);
    }
    if let Some(s) = val.as_str() {
        return match s.to_ascii_lowercase().as_str() {
            "rrf" => Ok(FusionStrategy::Rrf { k: 60 }),
            _ => Err(Error::InvalidArgument("unsupported fusion strategy")),
        };
    }
    let obj = val
        .as_object()
        .ok_or(Error::InvalidArgument("fusion must be an object or string"))?;
    if let Some(inner) = obj
        .get("rrf")
        .or_else(|| obj.get("Rrf"))
        .and_then(Value::as_object)
    {
        return parse_rrf_k(inner);
    }
    if let Some(inner) = obj
        .get("weighted_linear")
        .or_else(|| obj.get("WeightedLinear"))
        .and_then(Value::as_object)
    {
        return parse_linear_fields(inner);
    }
    if let Some(kind) = obj
        .get("type")
        .or_else(|| obj.get("strategy"))
        .and_then(Value::as_str)
    {
        return match kind.to_ascii_lowercase().as_str() {
            "rrf" => parse_rrf_k(obj),
            "weighted_linear" | "weightedlinear" | "linear" => parse_linear_fields(obj),
            _ => Err(Error::InvalidArgument("unsupported fusion strategy")),
        };
    }
    Err(Error::InvalidArgument("invalid fusion specification"))
}

fn parse_rrf_k(obj: &Map<String, Value>) -> Result<FusionStrategy> {
    let k = obj.get("k").and_then(Value::as_u64).unwrap_or(60);
    let k_u32 = u32::try_from(k).map_err(|_| Error::InvalidArgument("RRF k exceeds u32"))?;
    Ok(FusionStrategy::Rrf { k: k_u32 })
}

fn parse_linear_fields(obj: &Map<String, Value>) -> Result<FusionStrategy> {
    let dense_weight =
        obj.get("dense_weight")
            .and_then(Value::as_f64)
            .ok_or(Error::InvalidArgument(
                "weighted_linear requires dense_weight",
            ))? as f32;
    let sparse_weight =
        obj.get("sparse_weight")
            .and_then(Value::as_f64)
            .ok_or(Error::InvalidArgument(
                "weighted_linear requires sparse_weight",
            ))? as f32;
    let strategy = FusionStrategy::WeightedLinear {
        dense_weight,
        sparse_weight,
    };
    strategy.validate()?;
    Ok(strategy)
}

pub fn parse_payload_predicate(val: &Value, depth: usize) -> Result<PayloadPredicate> {
    if depth >= MAX_PAYLOAD_PREDICATE_DEPTH {
        return Err(Error::InvalidArgument(
            "payload predicate exceeds max nesting depth of 16",
        ));
    }
    if depth == 0
        && let Ok(native) = PayloadPredicate::deserialize(val)
    {
        native.validate()?;
        return Ok(native);
    }
    let obj = val
        .as_object()
        .ok_or(Error::InvalidArgument("payload_filter must be an object"))?;
    if obj.len() != 1 {
        return Err(Error::InvalidArgument(
            "payload_filter must contain exactly one operator tag",
        ));
    }
    let Some((tag, inner)) = obj.iter().next() else {
        return Err(Error::InvalidArgument("payload_filter must not be empty"));
    };
    match tag.to_ascii_lowercase().as_str() {
        "eq" => {
            let m = as_obj(inner)?;
            let attribute = req_str(m, "attribute")?.to_owned();
            let v = m
                .get("value")
                .ok_or(Error::InvalidArgument("payload Eq requires value"))?;
            Ok(PayloadPredicate::Eq {
                attribute,
                value: parse_payload_value(v)?,
            })
        }
        "in" => {
            let m = as_obj(inner)?;
            let attribute = req_str(m, "attribute")?.to_owned();
            let arr = m
                .get("values")
                .and_then(Value::as_array)
                .ok_or(Error::InvalidArgument("payload In requires values array"))?;
            let values = arr
                .iter()
                .map(parse_payload_value)
                .collect::<Result<Vec<_>>>()?;
            Ok(PayloadPredicate::In { attribute, values })
        }
        "range" => {
            let m = as_obj(inner)?;
            let attribute = req_str(m, "attribute")?.to_owned();
            Ok(PayloadPredicate::Range {
                attribute,
                min: opt_f64(m, "min")?,
                max: opt_f64(m, "max")?,
            })
        }
        "booleq" | "bool_eq" => {
            let m = as_obj(inner)?;
            let attribute = req_str(m, "attribute")?.to_owned();
            let value = m
                .get("value")
                .and_then(Value::as_bool)
                .ok_or(Error::InvalidArgument("payload BoolEq requires boolean"))?;
            Ok(PayloadPredicate::BoolEq { attribute, value })
        }
        "tagcontainsany" | "tag_contains_any" => {
            let m = as_obj(inner)?;
            let attribute = req_str(m, "attribute")?.to_owned();
            let arr = m
                .get("tags")
                .and_then(Value::as_array)
                .ok_or(Error::InvalidArgument(
                    "payload TagContainsAny requires tags array",
                ))?;
            let tags = arr
                .iter()
                .map(|t| {
                    t.as_str()
                        .map(str::to_owned)
                        .ok_or(Error::InvalidArgument("payload tags must be strings"))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(PayloadPredicate::TagContainsAny { attribute, tags })
        }
        "and" => Ok(PayloadPredicate::And(parse_predicate_list(
            inner,
            depth,
            "payload And must be an array",
        )?)),
        "or" => Ok(PayloadPredicate::Or(parse_predicate_list(
            inner,
            depth,
            "payload Or must be an array",
        )?)),
        _ => Err(Error::InvalidArgument(
            "unsupported payload_filter operator",
        )),
    }
}

fn parse_predicate_list(
    inner: &Value,
    depth: usize,
    err_msg: &'static str,
) -> Result<Vec<PayloadPredicate>> {
    let arr = inner.as_array().ok_or(Error::InvalidArgument(err_msg))?;
    arr.iter()
        .map(|p| parse_payload_predicate(p, depth + 1))
        .collect()
}

fn as_obj(val: &Value) -> Result<&Map<String, Value>> {
    val.as_object().ok_or(Error::InvalidArgument(
        "payload operator body must be object",
    ))
}

fn req_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or(Error::InvalidArgument("payload operator missing attribute"))
}

fn opt_f64(obj: &Map<String, Value>, key: &str) -> Result<Option<f64>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_f64()
            .map(Some)
            .ok_or(Error::InvalidArgument("payload range bound must be number")),
    }
}

fn parse_payload_value(val: &Value) -> Result<PayloadValue> {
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
    PayloadValue::deserialize(val).map_err(|_| Error::InvalidArgument("unsupported payload value"))
}
