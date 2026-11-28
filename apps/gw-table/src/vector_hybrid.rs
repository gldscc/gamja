//! Hybrid (Dense + Sparse + Payload) and Multi-Vector (`MaxSim`) HTTP adapters
//! with partition routing, stateless global RRF/score-ordered scatter-gather merge,
//! and `QueryPlanInfo` aggregation.

#[path = "vector_hybrid_codec.rs"]
mod vector_hybrid_codec;

use crate::{
    admission::{TableAdmissionController, read_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorMapper},
    gateway::gateway_backend::is_partition_retryable_error,
    vector_http::{
        VectorGatewayBackend, extract_table_name_field,
        vector_pushdown::{PushdownStats, hydrate_missing_items, scatter_gather_partitions},
    },
};
use contracts::table::{
    AttributeValue, FusionStrategy, HybridQueryReq, HybridQueryResp, HybridScoredItem,
    MultiVectorQueryReq, MultiVectorQueryResp, QueryPlanInfo, ScoredTableItem, TableKey,
    TableSchema,
};
use serde_json::Value;
use std::{cmp::Ordering, collections::HashMap};
use vector_hybrid_codec::{
    decode_hybrid_query_req, decode_multivec_query_req, encode_hybrid_resp_with_pushdown,
    encode_multivec_resp_with_pushdown,
};

/// Handle REST `POST /v1/vector/hybrid` or `POST /v1/tables/{table}/vectors/hybrid`.
pub fn handle_rest_hybrid_search(
    table_override: Option<&str>,
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    dispatch_hybrid_search(
        table_override,
        body,
        executor,
        vector_backend,
        admission,
        false,
    )
}

/// Handle `X-Amz-Target: GamjaVector_20260101.HybridSearch` / `GamjaVector_20250101.HybridSearch`.
pub fn handle_target_hybrid_search(
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    dispatch_hybrid_search(None, body, executor, vector_backend, admission, true)
}

/// Handle REST `POST /v1/vector/multivec` or `POST /v1/tables/{table}/vectors/multivec`.
pub fn handle_rest_multivec_search(
    table_override: Option<&str>,
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    dispatch_multivec_search(
        table_override,
        body,
        executor,
        vector_backend,
        admission,
        false,
    )
}

/// Handle `X-Amz-Target: GamjaVector_20260101.MultiVectorSearch` / `GamjaVector_20250101.MultiVectorSearch`.
pub fn handle_target_multivec_search(
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    dispatch_multivec_search(None, body, executor, vector_backend, admission, true)
}

fn dispatch_hybrid_search(
    table_override: Option<&str>,
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
    pascal_case: bool,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
    let table_name = match table_override {
        Some(t) => t,
        None => extract_table_name_field(body)?,
    };
    let schema = executor.resolve_schema(table_name)?;
    let (req, pk_hint) = decode_hybrid_query_req(body, &schema)?;
    let rcu = read_cost_rcu(req.consistent_read, 4096 * req.top_k.max(1));
    admission.admit_read(schema.id, schema.throughput, rcu)?;
    let (resp, pushdown) = match &branch_ctx {
        Some(ctx) => {
            let r = crate::branch::ensure_branch_port(vector_backend.branch_vector_port())?
                .hybrid_query_branch(&req, ctx)?;
            let stats = PushdownStats {
                pushdown_partitions: 1,
                local_topk_merged: r.items.len(),
                hydrated_items: r.items.iter().filter(|h| h.item.is_some()).count(),
            };
            (r, stats)
        }
        None => execute_hybrid_query_with_stats(
            &req,
            pk_hint.as_ref(),
            &schema,
            executor,
            vector_backend,
        )?,
    };
    Ok(encode_hybrid_resp_with_pushdown(
        &resp,
        &schema,
        pascal_case,
        Some(&pushdown),
    ))
}

fn dispatch_multivec_search(
    table_override: Option<&str>,
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
    pascal_case: bool,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
    let table_name = match table_override {
        Some(t) => t,
        None => extract_table_name_field(body)?,
    };
    let schema = executor.resolve_schema(table_name)?;
    let (req, pk_hint) = decode_multivec_query_req(body, &schema)?;
    let rcu = read_cost_rcu(req.consistent_read, 4096 * req.top_k.max(1));
    admission.admit_read(schema.id, schema.throughput, rcu)?;
    let (resp, pushdown) = match &branch_ctx {
        Some(ctx) => {
            let r = crate::branch::ensure_branch_port(vector_backend.branch_vector_port())?
                .multi_vector_query_branch(&req, ctx)?;
            let stats = PushdownStats {
                pushdown_partitions: 1,
                local_topk_merged: r.items.len(),
                hydrated_items: r.items.iter().filter(|h| h.item.is_some()).count(),
            };
            (r, stats)
        }
        None => execute_multivec_query_with_stats(
            &req,
            pk_hint.as_ref(),
            &schema,
            executor,
            vector_backend,
        )?,
    };
    Ok(encode_multivec_resp_with_pushdown(
        &resp,
        &schema,
        pascal_case,
        Some(&pushdown),
    ))
}

pub(crate) fn execute_hybrid_query_with_stats(
    req: &HybridQueryReq,
    pk_hint: Option<&AttributeValue>,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<(HybridQueryResp, PushdownStats), DynamoError> {
    if let Some(pk_attr) = pk_hint {
        let resp =
            exec_single_partition_vector(pk_attr, schema, executor, vector_backend, |port| {
                port.hybrid_query(req)
            })?;
        let stats = PushdownStats {
            pushdown_partitions: 1,
            local_topk_merged: resp.items.len(),
            hydrated_items: resp.items.iter().filter(|h| h.item.is_some()).count(),
        };
        return Ok((resp, stats));
    }
    let dir = executor.directory(schema.id)?;
    if dir.partitions.len() <= 1 {
        let port = match dir.partitions.first() {
            Some(p) => vector_backend.vector_port_for_partition(schema.id, p.id)?,
            None => vector_backend.primary_vector_port()?,
        };
        let resp = port
            .hybrid_query(req)
            .map_err(DynamoErrorMapper::from_model_error)?;
        let stats = PushdownStats {
            pushdown_partitions: 1,
            local_topk_merged: resp.items.len(),
            hydrated_items: resp.items.iter().filter(|h| h.item.is_some()).count(),
        };
        return Ok((resp, stats));
    }

    let pushdown_req = if req.include_item {
        Some(HybridQueryReq {
            include_item: false,
            ..req.clone()
        })
    } else {
        None
    };
    let effective_req = pushdown_req.as_ref().unwrap_or(req);
    let per_partition =
        scatter_gather_partitions(&dir.partitions, schema.id, vector_backend, |port| {
            port.hybrid_query(effective_req)
        })?;
    let local_topk_merged: usize = per_partition.iter().map(|r| r.items.len()).sum();
    let mut merged = merge_hybrid_responses(per_partition, req.fusion, req.top_k);

    let mut hydrated_items = 0usize;
    if req.include_item {
        let missing_keys: Vec<_> = merged
            .items
            .iter()
            .filter(|h| h.item.is_none())
            .map(|h| h.key.clone())
            .collect();
        if !missing_keys.is_empty() {
            let mut hydrated =
                hydrate_missing_items(schema, &missing_keys, req.consistent_read, None, executor)?;
            for hit in &mut merged.items {
                if hit.item.is_none()
                    && let Some(item) = hydrated.remove(&canonical_key_bytes(&hit.key))
                {
                    hit.item = Some(item);
                    hydrated_items += 1;
                }
            }
        }
    }

    let stats = PushdownStats {
        pushdown_partitions: dir.partitions.len(),
        local_topk_merged,
        hydrated_items,
    };
    Ok((merged, stats))
}

pub(crate) fn execute_multivec_query_with_stats(
    req: &MultiVectorQueryReq,
    pk_hint: Option<&AttributeValue>,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<(MultiVectorQueryResp, PushdownStats), DynamoError> {
    if let Some(pk_attr) = pk_hint {
        let resp =
            exec_single_partition_vector(pk_attr, schema, executor, vector_backend, |port| {
                port.multi_vector_query(req)
            })?;
        let stats = PushdownStats {
            pushdown_partitions: 1,
            local_topk_merged: resp.items.len(),
            hydrated_items: resp.items.iter().filter(|h| h.item.is_some()).count(),
        };
        return Ok((resp, stats));
    }
    let dir = executor.directory(schema.id)?;
    if dir.partitions.len() <= 1 {
        let port = match dir.partitions.first() {
            Some(p) => vector_backend.vector_port_for_partition(schema.id, p.id)?,
            None => vector_backend.primary_vector_port()?,
        };
        let resp = port
            .multi_vector_query(req)
            .map_err(DynamoErrorMapper::from_model_error)?;
        let stats = PushdownStats {
            pushdown_partitions: 1,
            local_topk_merged: resp.items.len(),
            hydrated_items: resp.items.iter().filter(|h| h.item.is_some()).count(),
        };
        return Ok((resp, stats));
    }

    let pushdown_req = if req.include_item {
        Some(MultiVectorQueryReq {
            include_item: false,
            ..req.clone()
        })
    } else {
        None
    };
    let effective_req = pushdown_req.as_ref().unwrap_or(req);
    let per_partition =
        scatter_gather_partitions(&dir.partitions, schema.id, vector_backend, |port| {
            port.multi_vector_query(effective_req)
        })?;
    let local_topk_merged: usize = per_partition.iter().map(|r| r.items.len()).sum();
    let mut merged = merge_multivec_responses(per_partition, req.top_k);

    let mut hydrated_items = 0usize;
    if req.include_item {
        let missing_keys: Vec<_> = merged
            .items
            .iter()
            .filter(|h| h.item.is_none())
            .map(|h| h.key.clone())
            .collect();
        if !missing_keys.is_empty() {
            let mut hydrated =
                hydrate_missing_items(schema, &missing_keys, req.consistent_read, None, executor)?;
            for hit in &mut merged.items {
                if hit.item.is_none()
                    && let Some(item) = hydrated.remove(&canonical_key_bytes(&hit.key))
                {
                    hit.item = Some(item);
                    hydrated_items += 1;
                }
            }
        }
    }

    let stats = PushdownStats {
        pushdown_partitions: dir.partitions.len(),
        local_topk_merged,
        hydrated_items,
    };
    Ok((merged, stats))
}

fn exec_single_partition_vector<T>(
    pk_attr: &AttributeValue,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    op: impl Fn(&dyn contracts::table::VectorSearchPort) -> model::Result<T>,
) -> Result<T, DynamoError> {
    let scalar = pk_attr
        .as_key_scalar(schema.key_schema.partition_key.kind)
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let pk_bytes = scalar
        .encode_order_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let range = executor.route_key(schema.id, &pk_bytes)?;
    let port = vector_backend.vector_port_for_partition(schema.id, range.id)?;
    match op(port.as_ref()) {
        Ok(resp) => Ok(resp),
        Err(err) if is_partition_retryable_error(&err) => {
            let _ = executor.refresh_directory(schema.id)?;
            let fresh = executor.route_key(schema.id, &pk_bytes)?;
            let fresh_port = vector_backend.vector_port_for_partition(schema.id, fresh.id)?;
            op(fresh_port.as_ref()).map_err(DynamoErrorMapper::from_model_error)
        }
        Err(err) => Err(DynamoErrorMapper::from_model_error(err)),
    }
}

/// Stateless global scatter-gather merge for `HybridQueryResp` across partitions.
pub(crate) fn merge_hybrid_responses(
    resps: Vec<HybridQueryResp>,
    fusion: FusionStrategy,
    top_k: usize,
) -> HybridQueryResp {
    let mut plans = Vec::with_capacity(resps.len());
    let mut dedup: HashMap<Vec<u8>, HybridScoredItem> = HashMap::new();

    for resp in resps {
        if let Some(p) = resp.plan {
            plans.push(p);
        }
        for hit in resp.items {
            let kbytes = canonical_key_bytes(&hit.key);
            if let Some(existing) = dedup.get_mut(&kbytes) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                }
                if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
                existing.dense_rank = min_opt_rank(existing.dense_rank, hit.dense_rank);
                existing.sparse_rank = min_opt_rank(existing.sparse_rank, hit.sparse_rank);
            } else {
                dedup.insert(kbytes, hit);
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
    HybridQueryResp {
        items: entries.into_iter().map(|(h, _)| h).collect(),
        plan: aggregate_query_plans(&plans),
    }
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

/// Stateless global scatter-gather merge for `MultiVectorQueryResp` (`MaxSim`) across partitions.
pub(crate) fn merge_multivec_responses(
    resps: Vec<MultiVectorQueryResp>,
    top_k: usize,
) -> MultiVectorQueryResp {
    let mut plans = Vec::with_capacity(resps.len());
    let mut dedup: HashMap<Vec<u8>, ScoredTableItem> = HashMap::new();

    for resp in resps {
        if let Some(p) = resp.plan {
            plans.push(p);
        }
        for hit in resp.items {
            let kbytes = canonical_key_bytes(&hit.key);
            if let Some(existing) = dedup.get_mut(&kbytes) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                    if hit.item.is_some() {
                        existing.item = hit.item;
                    }
                } else if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
            } else {
                dedup.insert(kbytes, hit);
            }
        }
    }

    let mut entries: Vec<(ScoredTableItem, Vec<u8>)> =
        dedup.into_iter().map(|(k, h)| (h, k)).collect();
    entries.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
    entries.truncate(top_k);
    MultiVectorQueryResp {
        items: entries.into_iter().map(|(h, _)| h).collect(),
        plan: aggregate_query_plans(&plans),
    }
}

fn aggregate_query_plans(plans: &[QueryPlanInfo]) -> Option<QueryPlanInfo> {
    let first = plans.first()?;
    let mut total_candidates = 0u64;
    let mut weighted_sel = 0u128;
    let mut sum_sel = 0u64;
    let mut best_path = first.execution_path;
    let mut best_candidates = 0u64;

    for plan in plans {
        total_candidates = total_candidates.saturating_add(plan.estimated_candidates);
        weighted_sel = weighted_sel.saturating_add(
            u128::from(plan.estimated_candidates) * u128::from(plan.selectivity_bps),
        );
        sum_sel = sum_sel.saturating_add(u64::from(plan.selectivity_bps));
        if plan.estimated_candidates >= best_candidates {
            best_candidates = plan.estimated_candidates;
            best_path = plan.execution_path;
        }
    }

    let selectivity_bps = if total_candidates > 0 {
        (weighted_sel / u128::from(total_candidates)).min(10_000) as u16
    } else {
        (sum_sel / (plans.len() as u64)).min(10_000) as u16
    };

    Some(QueryPlanInfo {
        execution_path: best_path,
        estimated_candidates: total_candidates,
        selectivity_bps,
    })
}

fn min_opt_rank(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn canonical_key_bytes(key: &TableKey) -> Vec<u8> {
    key.encode_composite_key()
        .unwrap_or_else(|_| format!("{key:?}").into_bytes())
}
