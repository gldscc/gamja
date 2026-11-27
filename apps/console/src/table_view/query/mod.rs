//! Console API execution & scatter-gather merge for Hybrid and Multi-Vector table search.

mod builder;

pub use builder::{
    ConsoleHybridSearchRequest, ConsoleHybridSearchResponse, ConsoleMultiVecSearchRequest,
    ConsoleMultiVecSearchResponse, parse_fusion_value, parse_payload_predicate,
};

use builder::{build_hybrid_query_req, build_multivec_query_req};
use contracts::table::{
    ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp, HybridScoredItem,
    MultiVectorQueryReq, MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot,
    QueryPlanInfo, ScoredTableItem, TableName, TableSchema, VectorSearchPort,
};
use model::Result;
use std::{cmp::Ordering, collections::HashMap};
use transport::{AgentPool, ControllerClient, DescribeTableRequest, TableClient};

pub fn execute_hybrid_search(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    input: ConsoleHybridSearchRequest,
) -> Result<ConsoleHybridSearchResponse> {
    let (schema, dir) = resolve_table_target(pool, controller, table_name)?;
    let req = build_hybrid_query_req(schema.id, input)?;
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
    let req = build_multivec_query_req(schema.id, input)?;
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

fn scatter_query<Resp>(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    mut call: impl FnMut(TableClient) -> Result<Resp>,
    merge: impl FnOnce(Vec<Resp>) -> Result<Resp>,
) -> Result<Resp> {
    let Some(snapshot) = dir.filter(|d| !d.partitions.is_empty()) else {
        return call(pool.table_client()?);
    };
    if snapshot.partitions.len() == 1 {
        let client = pool
            .table_client_for_group(snapshot.partitions[0].group_id)
            .or_else(|_| pool.table_client())?;
        return call(client);
    }
    let mut responses = Vec::with_capacity(snapshot.partitions.len());
    for part in &snapshot.partitions {
        let client = pool
            .table_client_for_group(part.group_id)
            .or_else(|_| pool.table_client())?;
        responses.push(call(client)?);
    }
    merge(responses)
}

fn dispatch_hybrid(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    req: &HybridQueryReq,
) -> Result<HybridQueryResp> {
    scatter_query(
        pool,
        dir,
        |client| client.hybrid_query(req),
        |responses| merge_hybrid_responses(responses, req.fusion, req.top_k),
    )
}

fn dispatch_multivec(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    req: &MultiVectorQueryReq,
) -> Result<MultiVectorQueryResp> {
    scatter_query(
        pool,
        dir,
        |client| client.multi_vector_query(req),
        |responses| merge_multivec_responses(responses, req.top_k),
    )
}

fn merge_hybrid_responses(
    responses: Vec<HybridQueryResp>,
    fusion: FusionStrategy,
    top_k: usize,
) -> Result<HybridQueryResp> {
    let mut plans = Vec::with_capacity(responses.len());
    let mut dedup: HashMap<Vec<u8>, HybridScoredItem> = HashMap::new();
    for resp in responses {
        if let Some(plan) = resp.plan {
            plans.push(plan);
        }
        for hit in resp.items {
            let key_bytes = hit.key.encode_composite_key()?;
            if let Some(existing) = dedup.get_mut(&key_bytes) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                }
                if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
                existing.dense_rank = min_opt_rank(existing.dense_rank, hit.dense_rank);
                existing.sparse_rank = min_opt_rank(existing.sparse_rank, hit.sparse_rank);
            } else {
                dedup.insert(key_bytes, hit);
            }
        }
    }

    let mut entries: Vec<(HybridScoredItem, Vec<u8>)> =
        dedup.into_iter().map(|(k, h)| (h, k)).collect();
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

fn rerank_modality(
    entries: &mut [(HybridScoredItem, Vec<u8>)],
    get_rank: impl Fn(&HybridScoredItem) -> Option<u32>,
    set_rank: impl Fn(&mut HybridScoredItem, u32),
) {
    let mut order: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, (h, _))| get_rank(h).map(|_| i))
        .collect();
    order.sort_by(|&ia, &ib| {
        let (a, ak) = &entries[ia];
        let (b, bk) = &entries[ib];
        get_rank(a)
            .cmp(&get_rank(b))
            .then_with(|| b.score.total_cmp(&a.score))
            .then_with(|| ak.cmp(bk))
    });
    for (pos, idx) in order.into_iter().enumerate() {
        set_rank(&mut entries[idx].0, (pos as u32).saturating_add(1));
    }
}

fn apply_global_rrf(entries: &mut [(HybridScoredItem, Vec<u8>)], k: u32) {
    rerank_modality(entries, |h| h.dense_rank, |h, r| h.dense_rank = Some(r));
    rerank_modality(entries, |h| h.sparse_rank, |h, r| h.sparse_rank = Some(r));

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
    let mut dedup: HashMap<Vec<u8>, ScoredTableItem> = HashMap::new();
    for resp in responses {
        if let Some(plan) = resp.plan {
            plans.push(plan);
        }
        for hit in resp.items {
            let key_bytes = hit.key.encode_composite_key()?;
            if let Some(existing) = dedup.get_mut(&key_bytes) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                    if hit.item.is_some() {
                        existing.item = hit.item;
                    }
                } else if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
            } else {
                dedup.insert(key_bytes, hit);
            }
        }
    }
    let mut entries: Vec<(ScoredTableItem, Vec<u8>)> =
        dedup.into_iter().map(|(k, h)| (h, k)).collect();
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
