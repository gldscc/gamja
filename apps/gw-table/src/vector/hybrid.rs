//! Hybrid (Dense + Sparse + Payload) and Multi-Vector (`MaxSim`) HTTP adapters
//! with partition routing, stateless global RRF/score-ordered scatter-gather merge,
//! and `QueryPlanInfo` aggregation.

use super::{
    codec::{
        decode_hybrid_query_req, decode_multivec_query_req, encode_hybrid_resp_with_pushdown,
        encode_multivec_resp_with_pushdown,
    },
    http::{VectorGatewayBackend, extract_table_name_field},
    pushdown::{
        PushdownStats, canonical_key_bytes, hydrate_missing_items, scatter_gather_partitions,
    },
};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorMapper},
    gateway::gateway_backend::is_partition_retryable_error,
};
use contracts::table::{
    AttributeValue, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp,
    TableSchema,
    merge::{merge_hybrid_responses, merge_multivec_responses},
};
use serde_json::Value;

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
                    && let Some(item) = hydrated.remove(&canonical_key_bytes(&hit.key)?)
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
                    && let Some(item) = hydrated.remove(&canonical_key_bytes(&hit.key)?)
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
