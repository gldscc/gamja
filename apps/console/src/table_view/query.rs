//! Console API execution & scatter-gather merge for Hybrid and Multi-Vector table search.

use contracts::table::{
    ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp, HybridScoredItem,
    MAX_PAYLOAD_PREDICATE_DEPTH, MultiVectorQueryReq, MultiVectorQueryResp, PartitionDirectoryPort,
    PartitionDirectorySnapshot, PayloadPredicate, PayloadValue, QueryPlanInfo, ScoredTableItem,
    TableName, TableSchema, VectorSearchPort,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{cmp::Ordering, collections::HashMap};
use transport::{AgentPool, ControllerClient, DescribeTableRequest};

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

pub fn execute_hybrid_search(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    input: ConsoleHybridSearchRequest,
) -> Result<ConsoleHybridSearchResponse> {
    let (schema, dir) = resolve_table_target(pool, controller, table_name)?;
    let fusion = match &input.fusion {
        Some(v) if !v.is_null() => parse_fusion_value(v)?,
        _ => FusionStrategy::Rrf { k: 60 },
    };
    let payload_filter = match &input.payload_filter {
        Some(v) if !v.is_null() => Some(parse_payload_predicate(v, 0)?),
        _ => None,
    };
    let req = HybridQueryReq {
        table_id: schema.id,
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
    };
    req.validate()?;

    let resp = dispatch_hybrid(pool, dir.as_ref(), &req)?;
    Ok(ConsoleHybridSearchResponse {
        table: schema.name,
        table_id: schema.id.get(),
        items: resp.items,
        plan: resp.plan,
    })
}

pub fn execute_multivec_search(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    input: ConsoleMultiVecSearchRequest,
) -> Result<ConsoleMultiVecSearchResponse> {
    let (schema, dir) = resolve_table_target(pool, controller, table_name)?;
    let payload_filter = match &input.payload_filter {
        Some(v) if !v.is_null() => Some(parse_payload_predicate(v, 0)?),
        _ => None,
    };
    let req = MultiVectorQueryReq {
        table_id: schema.id,
        index_name: input.index_name,
        query_vectors: input.query_vectors,
        payload_filter,
        top_k: input.top_k,
        consistent_read: input.consistent_read,
        include_item: input.include_item,
        explain: input.explain,
    };
    req.validate()?;

    let resp = dispatch_multivec(pool, dir.as_ref(), &req)?;
    Ok(ConsoleMultiVecSearchResponse {
        table: schema.name,
        table_id: schema.id.get(),
        items: resp.items,
        plan: resp.plan,
    })
}

fn resolve_table_target(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
) -> Result<(TableSchema, Option<PartitionDirectorySnapshot>)> {
    let parsed = TableName::parse(table_name)?;
    if let Some(ctrl) = controller {
        let reply = ctrl.describe_table(&DescribeTableRequest::by_name(parsed.as_str()))?;
        return Ok((reply.schema, Some(reply.directory)));
    }
    let client = pool.table_client()?;
    let schema = client.get_table_schema_by_name(&parsed)?;
    let dir = client.get_directory(schema.id).ok();
    Ok((schema, dir))
}

fn dispatch_hybrid(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    req: &HybridQueryReq,
) -> Result<HybridQueryResp> {
    let Some(snapshot) = dir.filter(|d| !d.partitions.is_empty()) else {
        return pool.table_client()?.hybrid_query(req);
    };
    if snapshot.partitions.len() == 1 {
        let client = pool
            .table_client_for_group(snapshot.partitions[0].group_id)
            .or_else(|_| pool.table_client())?;
        return client.hybrid_query(req);
    }
    let mut responses = Vec::with_capacity(snapshot.partitions.len());
    for part in &snapshot.partitions {
        let client = pool
            .table_client_for_group(part.group_id)
            .or_else(|_| pool.table_client())?;
        responses.push(client.hybrid_query(req)?);
    }
    merge_hybrid_responses(responses, req.fusion, req.top_k)
}

fn dispatch_multivec(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    req: &MultiVectorQueryReq,
) -> Result<MultiVectorQueryResp> {
    let Some(snapshot) = dir.filter(|d| !d.partitions.is_empty()) else {
        return pool.table_client()?.multi_vector_query(req);
    };
    if snapshot.partitions.len() == 1 {
        let client = pool
            .table_client_for_group(snapshot.partitions[0].group_id)
            .or_else(|_| pool.table_client())?;
        return client.multi_vector_query(req);
    }
    let mut responses = Vec::with_capacity(snapshot.partitions.len());
    for part in &snapshot.partitions {
        let client = pool
            .table_client_for_group(part.group_id)
            .or_else(|_| pool.table_client())?;
        responses.push(client.multi_vector_query(req)?);
    }
    merge_multivec_responses(responses, req.top_k)
}

fn merge_hybrid_responses(
    responses: Vec<HybridQueryResp>,
    fusion: FusionStrategy,
    top_k: usize,
) -> Result<HybridQueryResp> {
    let mut plans = Vec::with_capacity(responses.len());
    let mut dedup: HashMap<Vec<u8>, (HybridScoredItem, Vec<u8>)> = HashMap::new();
    for resp in responses {
        if let Some(plan) = resp.plan {
            plans.push(plan);
        }
        for hit in resp.items {
            let key_bytes = hit.key.encode_composite_key()?;
            if let Some((existing, _)) = dedup.get_mut(&key_bytes) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                }
                if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
                existing.dense_rank = min_opt_rank(existing.dense_rank, hit.dense_rank);
                existing.sparse_rank = min_opt_rank(existing.sparse_rank, hit.sparse_rank);
            } else {
                dedup.insert(key_bytes.clone(), (hit, key_bytes));
            }
        }
    }

    let mut entries: Vec<(HybridScoredItem, Vec<u8>)> = dedup.into_values().collect();
    if let FusionStrategy::Rrf { k } = fusion {
        apply_global_rrf(&mut entries, k);
    }
    entries.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
    entries.truncate(top_k);
    Ok(HybridQueryResp {
        items: entries.into_iter().map(|(h, _)| h).collect(),
        plan: aggregate_plans(&plans),
    })
}

fn apply_global_rrf(entries: &mut [(HybridScoredItem, Vec<u8>)], k: u32) {
    let mut dense_order: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, (h, _))| h.dense_rank.map(|_| i))
        .collect();
    dense_order.sort_by(|&ia, &ib| {
        let (a, ak) = &entries[ia];
        let (b, bk) = &entries[ib];
        a.dense_rank
            .cmp(&b.dense_rank)
            .then_with(|| b.score.total_cmp(&a.score))
            .then_with(|| ak.cmp(bk))
    });
    for (pos, idx) in dense_order.into_iter().enumerate() {
        entries[idx].0.dense_rank = Some((pos as u32).saturating_add(1));
    }

    let mut sparse_order: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, (h, _))| h.sparse_rank.map(|_| i))
        .collect();
    sparse_order.sort_by(|&ia, &ib| {
        let (a, ak) = &entries[ia];
        let (b, bk) = &entries[ib];
        a.sparse_rank
            .cmp(&b.sparse_rank)
            .then_with(|| b.score.total_cmp(&a.score))
            .then_with(|| ak.cmp(bk))
    });
    for (pos, idx) in sparse_order.into_iter().enumerate() {
        entries[idx].0.sparse_rank = Some((pos as u32).saturating_add(1));
    }

    let k_f64 = f64::from(k);
    for (item, _) in entries.iter_mut() {
        if item.dense_rank.is_some() || item.sparse_rank.is_some() {
            let mut score = 0.0_f64;
            if let Some(dr) = item.dense_rank {
                score += 1.0 / (k_f64 + f64::from(dr));
            }
            if let Some(sr) = item.sparse_rank {
                score += 1.0 / (k_f64 + f64::from(sr));
            }
            item.score = score as f32;
        }
    }
}

fn merge_multivec_responses(
    responses: Vec<MultiVectorQueryResp>,
    top_k: usize,
) -> Result<MultiVectorQueryResp> {
    let mut plans = Vec::with_capacity(responses.len());
    let mut dedup: HashMap<Vec<u8>, (ScoredTableItem, Vec<u8>)> = HashMap::new();
    for resp in responses {
        if let Some(plan) = resp.plan {
            plans.push(plan);
        }
        for hit in resp.items {
            let key_bytes = hit.key.encode_composite_key()?;
            if let Some((existing, _)) = dedup.get_mut(&key_bytes) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                    if hit.item.is_some() {
                        existing.item = hit.item;
                    }
                } else if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
            } else {
                dedup.insert(key_bytes.clone(), (hit, key_bytes));
            }
        }
    }
    let mut entries: Vec<(ScoredTableItem, Vec<u8>)> = dedup.into_values().collect();
    entries.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
    entries.truncate(top_k);
    Ok(MultiVectorQueryResp {
        items: entries.into_iter().map(|(h, _)| h).collect(),
        plan: aggregate_plans(&plans),
    })
}

fn min_opt_rank(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn aggregate_plans(plans: &[QueryPlanInfo]) -> Option<QueryPlanInfo> {
    let first = plans.first().copied()?;
    let mut total_candidates = 0u64;
    let mut max_bps = 0u16;
    let mut execution_path = first.execution_path;
    for plan in plans {
        total_candidates = total_candidates.saturating_add(plan.estimated_candidates);
        max_bps = max_bps.max(plan.selectivity_bps);
        if matches!(
            plan.execution_path,
            ExecutionPath::PayloadPreFilterExact | ExecutionPath::PostFilterIvfBitmap
        ) {
            execution_path = plan.execution_path;
        }
    }
    Some(QueryPlanInfo {
        execution_path,
        estimated_candidates: total_candidates,
        selectivity_bps: max_bps,
    })
}

pub(crate) fn parse_fusion_value(val: &Value) -> Result<FusionStrategy> {
    if let Ok(native) = serde_json::from_value::<FusionStrategy>(val.clone()) {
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
        let k = inner.get("k").and_then(Value::as_u64).unwrap_or(60);
        let k_u32 = u32::try_from(k).map_err(|_| Error::InvalidArgument("RRF k exceeds u32"))?;
        return Ok(FusionStrategy::Rrf { k: k_u32 });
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
            "rrf" => {
                let k = obj.get("k").and_then(Value::as_u64).unwrap_or(60);
                let k_u32 =
                    u32::try_from(k).map_err(|_| Error::InvalidArgument("RRF k exceeds u32"))?;
                Ok(FusionStrategy::Rrf { k: k_u32 })
            }
            "weighted_linear" | "weightedlinear" | "linear" => parse_linear_fields(obj),
            _ => Err(Error::InvalidArgument("unsupported fusion strategy")),
        };
    }
    Err(Error::InvalidArgument("invalid fusion specification"))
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

pub(crate) fn parse_payload_predicate(val: &Value, depth: usize) -> Result<PayloadPredicate> {
    if depth >= MAX_PAYLOAD_PREDICATE_DEPTH {
        return Err(Error::InvalidArgument(
            "payload predicate exceeds max nesting depth of 16",
        ));
    }
    if depth == 0
        && let Ok(native) = serde_json::from_value::<PayloadPredicate>(val.clone())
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
            let min = opt_f64(m, "min")?;
            let max = opt_f64(m, "max")?;
            Ok(PayloadPredicate::Range {
                attribute,
                min,
                max,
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
        "and" => {
            let arr = inner
                .as_array()
                .ok_or(Error::InvalidArgument("payload And must be an array"))?;
            let preds = arr
                .iter()
                .map(|p| parse_payload_predicate(p, depth + 1))
                .collect::<Result<Vec<_>>>()?;
            Ok(PayloadPredicate::And(preds))
        }
        "or" => {
            let arr = inner
                .as_array()
                .ok_or(Error::InvalidArgument("payload Or must be an array"))?;
            let preds = arr
                .iter()
                .map(|p| parse_payload_predicate(p, depth + 1))
                .collect::<Result<Vec<_>>>()?;
            Ok(PayloadPredicate::Or(preds))
        }
        _ => Err(Error::InvalidArgument(
            "unsupported payload_filter operator",
        )),
    }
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
    serde_json::from_value::<PayloadValue>(val.clone())
        .map_err(|_| Error::InvalidArgument("unsupported payload value"))
}
