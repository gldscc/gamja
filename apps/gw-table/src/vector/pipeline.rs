//! Unified template-method pipeline for Dense, Hybrid, and MultiVector search
//! execution across `gw-table` REST and `X-Amz-Target` endpoints (Audit Wave 5d A65 + A52).

use super::{
    http::VectorGatewayBackend,
    pushdown::{
        PushdownStats, canonical_key_bytes, hydrate_missing_items, scatter_gather_partitions,
    },
};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu},
    branch::{TableBranchPort, ensure_branch_port, parse_table_branch_context},
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorMapper},
    mapper::require_table_name,
};
use contracts::table::{
    AttributeValue, Item, PartitionRange, TableBranchContext, TableId, TableKey, TableSchema,
    VectorSearchPort, is_partition_moved_error,
};
use serde_json::Value;
use std::{collections::HashMap, marker::PhantomData};
use transport::PooledTableClient;

/// Protocol-level strategy hook plugged into [`VectorSearchPipeline`].
pub(crate) trait QueryPlan {
    type Req: Clone + Send + Sync + 'static;
    type Resp: Send + 'static;

    fn decode(
        body: &Value,
        schema: &TableSchema,
    ) -> Result<(Self::Req, Option<AttributeValue>), DynamoError>;

    fn pk_hint<'a>(
        req: &'a Self::Req,
        decoded_hint: Option<&'a AttributeValue>,
    ) -> Option<&'a AttributeValue> {
        let _ = req;
        decoded_hint
    }

    fn top_k(req: &Self::Req) -> usize;
    fn consistent_read(req: &Self::Req) -> bool;
    fn include_item(req: &Self::Req) -> bool;
    fn strip_attr<'a>(req: &Self::Req, schema: &'a TableSchema) -> Option<&'a str>;
    fn set_include_item(req: &mut Self::Req, include_item: bool);
    fn set_table_id(req: &mut Self::Req, table_id: TableId);

    fn execute_branch(
        port: &dyn TableBranchPort,
        req: &Self::Req,
        ctx: &TableBranchContext,
    ) -> Result<Self::Resp, DynamoError>;

    fn execute_partition(port: &dyn VectorSearchPort, req: &Self::Req)
    -> model::Result<Self::Resp>;

    fn scatter_and_merge(
        req: &Self::Req,
        partitions: &[PartitionRange],
        table_id: TableId,
        vector_backend: &dyn VectorGatewayBackend,
    ) -> Result<(Self::Resp, usize), DynamoError> {
        default_scatter_and_merge::<Self>(req, partitions, table_id, vector_backend)
    }

    fn merge(req: &Self::Req, resps: Vec<Self::Resp>) -> (Self::Resp, usize);
    fn hit_count(resp: &Self::Resp) -> usize;
    fn hydrated_count(resp: &Self::Resp) -> usize;
    fn missing_keys(resp: &Self::Resp) -> Vec<TableKey>;
    fn apply_hydrated(
        resp: &mut Self::Resp,
        hydrated: &mut HashMap<Vec<u8>, Item>,
    ) -> Result<usize, DynamoError>;
    fn encode(
        resp: &Self::Resp,
        schema: &TableSchema,
        pascal_case: bool,
        pushdown: &PushdownStats,
    ) -> Value;
}

pub(super) fn default_scatter_and_merge<Q: QueryPlan + ?Sized>(
    req: &Q::Req,
    partitions: &[PartitionRange],
    table_id: TableId,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<(Q::Resp, usize), DynamoError> {
    let mut effective = req.clone();
    Q::set_include_item(&mut effective, false);
    let per_partition =
        scatter_gather_partitions(partitions, table_id, vector_backend, move |port| {
            Q::execute_partition(port, &effective)
        })?;
    Ok(Q::merge(req, per_partition))
}

/// Shared Template Method pipeline handling admission, branch routing, pk-hint routing,
/// multi-partition scatter-gather + global fusion, and selective `BatchGet` hydration.
pub(crate) struct VectorSearchPipeline<Q: QueryPlan>(PhantomData<Q>);

impl<Q: QueryPlan> VectorSearchPipeline<Q> {
    pub(crate) fn dispatch_http(
        table_override: Option<&str>,
        body: &Value,
        executor: &dyn PartitionExecutor,
        vector_backend: &dyn VectorGatewayBackend,
        admission: &TableAdmissionController,
        pascal_case: bool,
    ) -> Result<Value, DynamoError> {
        let branch_ctx = parse_table_branch_context(body, false)?;
        let table_name = match table_override {
            Some(t) => t,
            None => require_table_name(body)?,
        };
        let schema = executor.resolve_schema(table_name)?;
        let (req, decoded_hint) = Q::decode(body, &schema)?;
        let rcu = read_cost_rcu(Q::consistent_read(&req), 4096 * Q::top_k(&req).max(1));
        admission.admit_read(schema.id, schema.throughput, rcu)?;
        let (resp, pushdown) = match &branch_ctx {
            Some(ctx) => {
                let r = Q::execute_branch(
                    ensure_branch_port(vector_backend.branch_vector_port())?,
                    &req,
                    ctx,
                )?;
                let stats = single_partition_stats::<Q>(&r);
                (r, stats)
            }
            None => {
                let hint = Q::pk_hint(&req, decoded_hint.as_ref());
                Self::execute_with_stats(&req, hint, &schema, executor, vector_backend)?
            }
        };
        Ok(Q::encode(&resp, &schema, pascal_case, &pushdown))
    }

    pub(crate) fn execute_with_stats(
        req: &Q::Req,
        pk_hint: Option<&AttributeValue>,
        schema: &TableSchema,
        executor: &dyn PartitionExecutor,
        vector_backend: &dyn VectorGatewayBackend,
    ) -> Result<(Q::Resp, PushdownStats), DynamoError> {
        if let Some(pk_attr) = pk_hint {
            let resp = exec_partition_routed::<Q>(pk_attr, req, schema, executor, vector_backend)?;
            let stats = single_partition_stats::<Q>(&resp);
            return Ok((resp, stats));
        }

        let dir = executor.directory(schema.id)?;
        if dir.partitions.len() <= 1 {
            let first_id = dir.partitions.first().map(|p| p.id);
            let resp = exec_first_partition::<Q>(req, schema, first_id, executor, vector_backend)?;
            let stats = single_partition_stats::<Q>(&resp);
            return Ok((resp, stats));
        }

        let (mut merged, local_topk_merged) =
            Q::scatter_and_merge(req, &dir.partitions, schema.id, vector_backend)?;
        let hydrated_items = if Q::include_item(req) {
            let missing_keys = Q::missing_keys(&merged);
            if missing_keys.is_empty() {
                0
            } else {
                let mut hydrated = hydrate_missing_items(
                    schema,
                    &missing_keys,
                    Q::consistent_read(req),
                    Q::strip_attr(req, schema),
                    executor,
                )?;
                Q::apply_hydrated(&mut merged, &mut hydrated)?
            }
        } else {
            0
        };

        let stats = PushdownStats {
            pushdown_partitions: dir.partitions.len(),
            local_topk_merged,
            hydrated_items,
        };
        Ok((merged, stats))
    }
}

fn single_partition_stats<Q: QueryPlan>(resp: &Q::Resp) -> PushdownStats {
    PushdownStats {
        pushdown_partitions: 1,
        local_topk_merged: Q::hit_count(resp),
        hydrated_items: Q::hydrated_count(resp),
    }
}

fn exec_first_partition<Q: QueryPlan>(
    req: &Q::Req,
    schema: &TableSchema,
    first_id: Option<contracts::table::PartitionId>,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<Q::Resp, DynamoError> {
    let port = match first_id {
        Some(id) => vector_backend.vector_port_for_partition(schema.id, id)?,
        None => vector_backend.primary_vector_port()?,
    };
    match Q::execute_partition(port.as_ref(), req) {
        Ok(r) => Ok(r),
        Err(err) if PooledTableClient::is_schema_stale_error(&err) => {
            let refreshed_schema = executor.try_refresh_schema_on_mismatch(&schema.name)?;
            let active = refreshed_schema.as_deref().unwrap_or(schema);
            let refreshed = executor.directory(active.id)?;
            let retry_port = match refreshed.partitions.first() {
                Some(p) => vector_backend.vector_port_for_partition(active.id, p.id)?,
                None => vector_backend.primary_vector_port()?,
            };
            let mut retry_req = req.clone();
            Q::set_table_id(&mut retry_req, active.id);
            Q::execute_partition(retry_port.as_ref(), &retry_req)
                .map_err(DynamoErrorMapper::from_model_error)
        }
        Err(err) => Err(DynamoErrorMapper::from_model_error(err)),
    }
}

fn exec_partition_routed<Q: QueryPlan>(
    pk_attr: &AttributeValue,
    req: &Q::Req,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<Q::Resp, DynamoError> {
    let scalar = pk_attr
        .as_key_scalar(schema.key_schema.partition_key.kind)
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let pk_bytes = scalar
        .encode_order_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let range = executor.route_key(schema.id, &pk_bytes)?;
    let port = vector_backend.vector_port_for_partition(schema.id, range.id)?;
    match Q::execute_partition(port.as_ref(), req) {
        Ok(resp) => Ok(resp),
        Err(err)
            if is_partition_moved_error(&err) || PooledTableClient::is_schema_stale_error(&err) =>
        {
            let refreshed_schema = if PooledTableClient::is_schema_stale_error(&err) {
                executor.try_refresh_schema_on_mismatch(&schema.name)?
            } else {
                let _ = executor.refresh_directory(schema.id)?;
                None
            };
            let active = refreshed_schema.as_deref().unwrap_or(schema);
            let retry_pk_bytes =
                if active.key_schema.partition_key.kind != schema.key_schema.partition_key.kind {
                    pk_attr
                        .as_key_scalar(active.key_schema.partition_key.kind)
                        .map_err(|e| DynamoError::validation(e.to_string()))?
                        .encode_order_key()
                        .map_err(|e| DynamoError::validation(e.to_string()))?
                } else {
                    pk_bytes
                };
            let fresh = executor.route_key(active.id, &retry_pk_bytes)?;
            let fresh_port = vector_backend.vector_port_for_partition(active.id, fresh.id)?;
            let mut retry_req = req.clone();
            Q::set_table_id(&mut retry_req, active.id);
            Q::execute_partition(fresh_port.as_ref(), &retry_req)
                .map_err(DynamoErrorMapper::from_model_error)
        }
        Err(err) => Err(DynamoErrorMapper::from_model_error(err)),
    }
}

/// Apply pre-fetched items onto hit slots in `items` and return how many slots were populated.
pub(super) fn apply_hydrated_hits<T>(
    items: &mut [T],
    key_of: impl Fn(&T) -> &TableKey,
    item_of: impl Fn(&mut T) -> &mut Option<Item>,
    hydrated: &mut HashMap<Vec<u8>, Item>,
) -> Result<usize, DynamoError> {
    let mut populated = 0usize;
    for hit in items {
        let key_bytes = canonical_key_bytes(key_of(hit))?;
        let slot = item_of(hit);
        if slot.is_none()
            && let Some(item) = hydrated.remove(&key_bytes)
        {
            *slot = Some(item);
            populated += 1;
        }
    }
    Ok(populated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{error::DynamoErrorCode, test_support::make_schema, vector::http::DensePlan};
    use contracts::table::{
        CompactVectorsReq, CompactVectorsResp, HybridQueryReq, HybridQueryResp,
        MultiVectorQueryReq, MultiVectorQueryResp, PartitionDirectorySnapshot, PartitionId,
        TablePort, VectorQueryReq, VectorQueryResp,
    };
    use parking_lot::Mutex;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct StaleVectorPort {
        expected_table_id: TableId,
        seen_table_ids: Mutex<Vec<TableId>>,
    }

    impl VectorSearchPort for StaleVectorPort {
        fn vector_query(&self, req: &VectorQueryReq) -> model::Result<VectorQueryResp> {
            self.seen_table_ids.lock().push(req.table_id);
            if req.table_id != self.expected_table_id {
                return Err(model::Error::invalid_input(
                    "vector_query",
                    "schema mismatch: stale table_id",
                ));
            }
            Ok(VectorQueryResp {
                hits: Vec::new(),
                probed_lists: 0,
            })
        }

        fn hybrid_query(&self, _req: &HybridQueryReq) -> model::Result<HybridQueryResp> {
            unreachable!()
        }

        fn multi_vector_query(
            &self,
            _req: &MultiVectorQueryReq,
        ) -> model::Result<MultiVectorQueryResp> {
            unreachable!()
        }

        fn compact_vectors(&self, _req: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
            unreachable!()
        }
    }

    struct RetryVectorHarness {
        v2: Arc<TableSchema>,
        port: Arc<StaleVectorPort>,
        refresh_calls: AtomicUsize,
        routed_table_ids: Mutex<Vec<TableId>>,
    }

    impl PartitionExecutor for RetryVectorHarness {
        fn resolve_schema(&self, _: &str) -> Result<Arc<TableSchema>, DynamoError> {
            Ok(Arc::clone(&self.v2))
        }
        fn resolve_schema_by_id(&self, _: TableId) -> Result<Arc<TableSchema>, DynamoError> {
            Ok(Arc::clone(&self.v2))
        }
        fn directory(
            &self,
            table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            self.routed_table_ids.lock().push(table_id);
            Ok(Arc::new(PartitionDirectorySnapshot {
                table_id,
                epoch: 1,
                partitions: vec![PartitionRange {
                    id: PartitionId(1),
                    table_id,
                    group_id: contracts::table::ReplicaGroupId([1; 16]),
                    start_key: Vec::new(),
                    end_key: None,
                    epoch: 1,
                }],
            }))
        }
        fn refresh_directory(
            &self,
            table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            self.directory(table_id)
        }
        fn route_key(&self, table_id: TableId, _: &[u8]) -> Result<PartitionRange, DynamoError> {
            self.routed_table_ids.lock().push(table_id);
            Ok(PartitionRange {
                id: PartitionId(1),
                table_id,
                group_id: contracts::table::ReplicaGroupId([1; 16]),
                start_key: Vec::new(),
                end_key: None,
                epoch: 1,
            })
        }
        fn port_for_partition(
            &self,
            _: TableId,
            _: PartitionId,
        ) -> Result<Arc<dyn TablePort>, DynamoError> {
            Err(DynamoError::new(
                DynamoErrorCode::InternalServerError,
                "unused",
            ))
        }
        fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
            Err(DynamoError::new(
                DynamoErrorCode::InternalServerError,
                "unused",
            ))
        }
        fn try_refresh_schema_on_mismatch(
            &self,
            _: &str,
        ) -> Result<Option<Arc<TableSchema>>, DynamoError> {
            self.refresh_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(Arc::clone(&self.v2)))
        }
    }

    impl VectorGatewayBackend for RetryVectorHarness {
        fn vector_port_for_partition(
            &self,
            _: TableId,
            _: PartitionId,
        ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
            Ok(Arc::clone(&self.port) as Arc<dyn VectorSearchPort>)
        }
        fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
            Ok(Arc::clone(&self.port) as Arc<dyn VectorSearchPort>)
        }
        fn compact_vectors_cluster(
            &self,
            _req: &CompactVectorsReq,
        ) -> Result<CompactVectorsResp, DynamoError> {
            unreachable!()
        }
    }

    #[test]
    fn vector_retry_consumes_refreshed_schema_table_id_for_first_and_routed_paths() {
        let v1 = make_schema(1, "vecs", false, 100, 100);
        let v2 = Arc::new(make_schema(2, "vecs", false, 100, 100));
        let port = Arc::new(StaleVectorPort {
            expected_table_id: v2.id,
            seen_table_ids: Mutex::new(Vec::new()),
        });
        let harness = RetryVectorHarness {
            v2: Arc::clone(&v2),
            port: Arc::clone(&port),
            refresh_calls: AtomicUsize::new(0),
            routed_table_ids: Mutex::new(Vec::new()),
        };
        let req = VectorQueryReq {
            table_id: v1.id,
            index_name: "emb".to_owned(),
            vector: vec![1.0, 0.0],
            top_k: 5,
            nprobe: None,
            oversample: None,
            filter: None,
            partition_key: None,
            consistent_read: false,
            include_item: false,
            include_vector: false,
        };

        // First-partition retry consumes refreshed V2 table_id.
        exec_first_partition::<DensePlan>(&req, &v1, Some(PartitionId(1)), &harness, &harness)
            .expect("first-partition retry must succeed with refreshed V2 table_id");
        assert_eq!(harness.refresh_calls.load(Ordering::SeqCst), 1);
        assert_eq!(*port.seen_table_ids.lock(), vec![v1.id, v2.id]);
        assert_eq!(*harness.routed_table_ids.lock(), vec![v2.id]);

        // Partition-routed retry also consumes refreshed V2 table_id.
        port.seen_table_ids.lock().clear();
        harness.routed_table_ids.lock().clear();
        let pk_attr = AttributeValue::S("tenant-1".to_owned());
        exec_partition_routed::<DensePlan>(&pk_attr, &req, &v1, &harness, &harness)
            .expect("partition-routed retry must succeed with refreshed V2 table_id");
        assert_eq!(harness.refresh_calls.load(Ordering::SeqCst), 2);
        assert_eq!(*port.seen_table_ids.lock(), vec![v1.id, v2.id]);
        assert_eq!(*harness.routed_table_ids.lock(), vec![v1.id, v2.id]);
    }
}
