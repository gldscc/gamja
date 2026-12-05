//! Vector search and compaction HTTP adapters (`GamjaVector_20260101.*` and `POST /v1/tables/{table}/vectors/query`).

use super::pushdown::{
    PushdownStats, canonical_key_bytes, hydrate_missing_items, scatter_gather_partitions,
};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    dynamo::{
        decode_attr_names, decode_attr_value, decode_attr_values, decode_f32_vector, encode_item,
        encode_key,
    },
    error::{DynamoError, DynamoErrorMapper},
};
use contracts::table::is_partition_moved_error;
use contracts::table::{
    AttributeType, AttributeValue, CompactVectorsReq, CompactVectorsResp, FilterExpr, KeyScalar,
    PartitionId, TableId, TableSchema, VectorQueryReq, VectorQueryResp, VectorSearchHit,
    VectorSearchPort,
};
use serde_json::{Map, Value};
use std::sync::Arc;

/// Port exposing vector search + optional controller-backed compaction.
pub trait VectorGatewayBackend: Send + Sync {
    fn vector_port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> Result<Arc<dyn VectorSearchPort>, DynamoError>;
    fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError>;
    fn compact_vectors_cluster(
        &self,
        req: &CompactVectorsReq,
    ) -> Result<CompactVectorsResp, DynamoError>;
    fn branch_vector_port(&self) -> Option<&dyn crate::branch::TableBranchPort> {
        None
    }
}

/// Handle REST `POST /v1/tables/{table}/vectors/query`.
pub fn handle_rest_vector_query(
    table_name: &str,
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
    let schema = executor.resolve_schema(table_name)?;
    let req = decode_vector_query_req(body, &schema)?;
    let rcu = read_cost_rcu(req.consistent_read, 4096 * req.top_k.max(1));
    admission.admit_read(schema.id, schema.throughput, rcu)?;
    let resp = match &branch_ctx {
        Some(ctx) => crate::branch::ensure_branch_port(vector_backend.branch_vector_port())?
            .vector_query_branch(&req, ctx)?,
        None => execute_vector_query(&req, &schema, executor, vector_backend)?,
    };

    let hits: Vec<Value> = resp
        .hits
        .iter()
        .map(|h| encode_vector_hit(h, &schema, false))
        .collect();
    Ok(serde_json::json!({
        "hits": hits,
        "probed_lists": resp.probed_lists,
    }))
}

/// Handle `X-Amz-Target: GamjaVector_20260101.QueryVectors`.
pub fn handle_target_query_vectors(
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
    let table_name = extract_table_name_field(body)?;
    let schema = executor.resolve_schema(table_name)?;
    let req = decode_vector_query_req(body, &schema)?;
    let rcu = read_cost_rcu(req.consistent_read, 4096 * req.top_k.max(1));
    admission.admit_read(schema.id, schema.throughput, rcu)?;
    let resp = match &branch_ctx {
        Some(ctx) => crate::branch::ensure_branch_port(vector_backend.branch_vector_port())?
            .vector_query_branch(&req, ctx)?,
        None => execute_vector_query(&req, &schema, executor, vector_backend)?,
    };

    let hits: Vec<Value> = resp
        .hits
        .iter()
        .map(|h| encode_vector_hit(h, &schema, true))
        .collect();
    Ok(serde_json::json!({
        "Hits": hits,
        "ProbedLists": resp.probed_lists,
    }))
}

/// Handle `X-Amz-Target: GamjaVector_20260101.CompactVectors`.
pub fn handle_target_compact_vectors(
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<Value, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("CompactVectors body must be a JSON object"))?;
    let table_name = extract_table_name_field(body)?;
    let schema = executor.resolve_schema(table_name)?;
    let index_name = get_str(obj, &["IndexName", "index_name"])
        .ok_or_else(|| DynamoError::validation("CompactVectors requires IndexName"))?;
    let partition_id = match obj.get("PartitionId").or_else(|| obj.get("partition_id")) {
        Some(v) => Some(PartitionId(v.as_u64().ok_or_else(|| {
            DynamoError::validation("PartitionId must be a positive integer")
        })?)),
        None => None,
    };
    let req = CompactVectorsReq {
        table_id: schema.id,
        index_name: index_name.to_owned(),
        partition_id,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let resp = vector_backend.compact_vectors_cluster(&req)?;
    Ok(serde_json::json!({
        "CompactedVectors": resp.compacted_vectors,
        "SegmentBytes": resp.segment_bytes,
    }))
}

fn execute_vector_query(
    req: &VectorQueryReq,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<VectorQueryResp, DynamoError> {
    let (resp, _) = execute_vector_query_with_stats(req, schema, executor, vector_backend)?;
    Ok(resp)
}

pub(crate) fn execute_vector_query_with_stats(
    req: &VectorQueryReq,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<(VectorQueryResp, PushdownStats), DynamoError> {
    if let Some(pk_attr) = &req.partition_key {
        return execute_partition_routed_vector_query(
            pk_attr,
            req,
            schema,
            executor,
            vector_backend,
        );
    }

    let dir = executor.directory(schema.id)?;
    if dir.partitions.len() <= 1 {
        let first_id = dir.partitions.first().map(|p| p.id);
        return execute_single_partition_vector_query(req, schema, first_id, vector_backend);
    }

    // Parallel agent-side pushdown: request non-hydrated O(K) hits, merge globally,
    // and hydrate at most the final global <= top_k winners when include_item=true.
    let effective_req = if req.include_item {
        VectorQueryReq {
            include_item: false,
            ..req.clone()
        }
    } else {
        req.clone()
    };
    let per_partition =
        scatter_gather_partitions(&dir.partitions, schema.id, vector_backend, move |port| {
            port.vector_query(&effective_req)
        })?;

    let (mut all_hits, total_probed, local_topk_merged) =
        merge_partition_vector_hits(per_partition, req.top_k);
    let hydrated_items = hydrate_vector_hits_if_needed(req, schema, executor, &mut all_hits)?;

    let stats = PushdownStats {
        pushdown_partitions: dir.partitions.len(),
        local_topk_merged,
        hydrated_items,
    };
    Ok((
        VectorQueryResp {
            hits: all_hits,
            probed_lists: total_probed,
        },
        stats,
    ))
}

fn execute_partition_routed_vector_query(
    pk_attr: &AttributeValue,
    req: &VectorQueryReq,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<(VectorQueryResp, PushdownStats), DynamoError> {
    let scalar = pk_attr
        .as_key_scalar(schema.key_schema.partition_key.kind)
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let pk_bytes = scalar
        .encode_order_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let range = executor.route_key(schema.id, &pk_bytes)?;
    let port = vector_backend.vector_port_for_partition(schema.id, range.id)?;
    let resp = match port.vector_query(req) {
        Ok(resp) => resp,
        Err(err) if is_partition_moved_error(&err) => {
            let _ = executor.refresh_directory(schema.id)?;
            let fresh = executor.route_key(schema.id, &pk_bytes)?;
            let fresh_port = vector_backend.vector_port_for_partition(schema.id, fresh.id)?;
            fresh_port
                .vector_query(req)
                .map_err(DynamoErrorMapper::from_model_error)?
        }
        Err(err) => return Err(DynamoErrorMapper::from_model_error(err)),
    };
    let stats = PushdownStats {
        pushdown_partitions: 1,
        local_topk_merged: resp.hits.len(),
        hydrated_items: resp.hits.iter().filter(|h| h.item.is_some()).count(),
    };
    Ok((resp, stats))
}

fn execute_single_partition_vector_query(
    req: &VectorQueryReq,
    schema: &TableSchema,
    first_partition: Option<PartitionId>,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<(VectorQueryResp, PushdownStats), DynamoError> {
    let port = match first_partition {
        Some(id) => vector_backend.vector_port_for_partition(schema.id, id)?,
        None => vector_backend.primary_vector_port()?,
    };
    let resp = port
        .vector_query(req)
        .map_err(DynamoErrorMapper::from_model_error)?;
    let stats = PushdownStats {
        pushdown_partitions: 1,
        local_topk_merged: resp.hits.len(),
        hydrated_items: resp.hits.iter().filter(|h| h.item.is_some()).count(),
    };
    Ok((resp, stats))
}

fn merge_partition_vector_hits(
    per_partition: Vec<VectorQueryResp>,
    top_k: usize,
) -> (Vec<VectorSearchHit>, usize, usize) {
    let mut all_hits: Vec<VectorSearchHit> = Vec::new();
    let mut total_probed = 0usize;
    for resp in per_partition {
        total_probed = total_probed.saturating_add(resp.probed_lists);
        all_hits.extend(resp.hits);
    }
    let local_topk_merged = all_hits.len();
    all_hits.sort_by(|a, b| {
        a.score
            .total_cmp(&b.score)
            .then_with(|| {
                a.key
                    .pk
                    .cmp_canonical(&b.key.pk)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| match (&a.key.sk, &b.key.sk) {
                (Some(sa), Some(sb)) => sa.cmp_canonical(sb).unwrap_or(std::cmp::Ordering::Equal),
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Less,
                (Some(_), None) => std::cmp::Ordering::Greater,
            })
    });
    all_hits.truncate(top_k);
    (all_hits, total_probed, local_topk_merged)
}

fn hydrate_vector_hits_if_needed(
    req: &VectorQueryReq,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    all_hits: &mut [VectorSearchHit],
) -> Result<usize, DynamoError> {
    if !req.include_item {
        return Ok(0);
    }
    let missing_keys: Vec<_> = all_hits
        .iter()
        .filter(|h| h.item.is_none())
        .map(|h| h.key.clone())
        .collect();
    if missing_keys.is_empty() {
        return Ok(0);
    }
    let strip_attr = if req.include_vector {
        None
    } else {
        schema
            .vector_indexes
            .iter()
            .find(|v| v.name == req.index_name)
            .map(|v| v.vector_attr.as_str())
    };
    let mut hydrated = hydrate_missing_items(
        schema,
        &missing_keys,
        req.consistent_read,
        strip_attr,
        executor,
    )?;
    let mut hydrated_items = 0usize;
    for hit in all_hits {
        if hit.item.is_none()
            && let Ok(comp) = canonical_key_bytes(&hit.key)
            && let Some(item) = hydrated.remove(&comp)
        {
            hit.item = Some(item);
            hydrated_items += 1;
        }
    }
    Ok(hydrated_items)
}

pub fn decode_vector_query_req(
    body: &Value,
    schema: &TableSchema,
) -> Result<VectorQueryReq, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("vector query body must be a JSON object"))?;
    let index_name = get_str(obj, &["IndexName", "index_name"])
        .ok_or_else(|| DynamoError::validation("vector query requires IndexName / index_name"))?;
    let vec_val = obj
        .get("Vector")
        .or_else(|| obj.get("vector"))
        .ok_or_else(|| DynamoError::validation("vector query requires Vector / vector"))?;
    let vector = decode_f32_vector(vec_val)?;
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
    let oversample = obj
        .get("Oversample")
        .or_else(|| obj.get("oversample"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let consistent_read = obj
        .get("ConsistentRead")
        .or_else(|| obj.get("consistent_read"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let include_vector = obj
        .get("IncludeVector")
        .or_else(|| obj.get("include_vector"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let include_item = obj
        .get("IncludeItem")
        .or_else(|| obj.get("include_item"))
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let partition_key = match obj.get("PartitionKey").or_else(|| obj.get("partition_key")) {
        Some(Value::Null) | None => None,
        Some(v) => Some(decode_partition_key_flex(
            v,
            schema.key_schema.partition_key.kind,
        )?),
    };

    let names = decode_attr_names(
        obj.get("ExpressionAttributeNames")
            .or_else(|| obj.get("expr_attr_names")),
    )?;
    let values = decode_attr_values(
        obj.get("ExpressionAttributeValues")
            .or_else(|| obj.get("expr_attr_values")),
    )?;
    let filter = get_str(obj, &["FilterExpression", "filter"]).map(|expr| FilterExpr {
        expression: expr.to_owned(),
        expr_attr_names: names,
        expr_attr_values: values,
    });

    let req = VectorQueryReq {
        table_id: schema.id,
        index_name: index_name.to_owned(),
        partition_key,
        vector,
        top_k,
        nprobe,
        oversample,
        filter,
        consistent_read,
        include_vector,
        include_item,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok(req)
}

pub(crate) fn decode_partition_key_flex(
    val: &Value,
    expected: AttributeType,
) -> Result<AttributeValue, DynamoError> {
    if val.is_object() {
        return decode_attr_value(val);
    }
    match (val, expected) {
        (Value::String(s), AttributeType::String) => {
            KeyScalar::String(s.clone())
                .validate()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            Ok(AttributeValue::S(s.clone()))
        }
        (Value::Number(n), AttributeType::Number) => {
            let s = n.to_string();
            KeyScalar::Number(s.clone())
                .validate()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            Ok(AttributeValue::N(s))
        }
        (Value::String(s), AttributeType::Number) => {
            KeyScalar::Number(s.clone())
                .validate()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            Ok(AttributeValue::N(s.clone()))
        }
        _ => Err(DynamoError::validation(
            "partition_key does not match table partition key type",
        )),
    }
}

pub(crate) fn encode_vector_hit(
    hit: &VectorSearchHit,
    schema: &TableSchema,
    pascal_case: bool,
) -> Value {
    let key_json = Value::Object(encode_key(&hit.key, &schema.key_schema));
    let item_json = hit.item.as_ref().map(|it| Value::Object(encode_item(it)));
    if pascal_case {
        let mut m = Map::new();
        m.insert("Key".into(), key_json);
        if let Some(item) = item_json {
            m.insert("Item".into(), item);
        }
        m.insert("Score".into(), serde_json::json!(hit.score));
        Value::Object(m)
    } else {
        let mut m = Map::new();
        m.insert("key".into(), key_json);
        if let Some(item) = item_json {
            m.insert("item".into(), item);
        }
        m.insert("score".into(), serde_json::json!(hit.score));
        Value::Object(m)
    }
}

pub(crate) fn extract_table_name_field(body: &Value) -> Result<&str, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("request body must be a JSON object"))?;
    get_str(obj, &["TableName", "table_name"])
        .ok_or_else(|| DynamoError::validation("request requires TableName"))
}

pub(crate) fn get_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
}
