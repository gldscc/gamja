//! `BatchGetItem` and `BatchWriteItem` mappers for DynamoDB JSON 1.0.

use super::{as_obj, opt_str};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu, write_cost_wcu},
    coordinator_2pc::PartitionExecutor,
    dynamo_json::{
        decode_attr_names, decode_item, decode_key, encode_item, encode_key, estimate_item_bytes,
    },
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    gateway::gateway_backend::is_partition_retryable_error,
};
use contracts::table::{
    BatchGetReq, BatchGetTableItems, BatchGetTableKeys, BatchWriteOp, BatchWriteReq,
    BatchWriteTableOps, PartitionId, TableId, TableKey, TablePort, TableSchema,
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, sync::Arc};

struct BatchGetTask {
    table_id: TableId,
    port: Arc<dyn TablePort>,
    entry: BatchGetTableKeys,
}

struct BatchWriteTask {
    table_id: TableId,
    port: Arc<dyn TablePort>,
    ops: Vec<BatchWriteOp>,
}

pub(super) fn handle_batch_get(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "BatchGetItem")?;
    let req_items = obj
        .get("RequestItems")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("BatchGetItem requires RequestItems"))?;

    let mut schemas: BTreeMap<TableId, Arc<TableSchema>> = BTreeMap::new();
    let mut id_to_name: BTreeMap<TableId, String> = BTreeMap::new();
    let mut tables = Vec::with_capacity(req_items.len());

    for (table_name, entry_val) in req_items {
        let schema = executor.resolve_schema(table_name)?;
        let entry = entry_val
            .as_object()
            .ok_or_else(|| DynamoError::validation("BatchGet RequestItems entry must be object"))?;
        let keys_arr = entry
            .get("Keys")
            .and_then(Value::as_array)
            .ok_or_else(|| DynamoError::validation("BatchGet entry requires Keys"))?;
        let consistent_read = entry
            .get("ConsistentRead")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        admission.admit_read(
            schema.id,
            schema.throughput,
            read_cost_rcu(consistent_read, 4096 * keys_arr.len().max(1)),
        )?;
        let keys = keys_arr
            .iter()
            .map(|k| decode_key(k, &schema.key_schema))
            .collect::<Result<Vec<_>, _>>()?;
        let table_id = schema.id;
        id_to_name.insert(table_id, table_name.clone());
        schemas.insert(table_id, schema);
        tables.push(BatchGetTableKeys {
            table_id,
            keys,
            consistent_read,
            projection_expr: opt_str(entry, "ProjectionExpression"),
            expr_attr_names: decode_attr_names(entry.get("ExpressionAttributeNames"))?,
        });
    }

    let req = BatchGetReq { tables };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;

    let mut responses_by_table: BTreeMap<TableId, Vec<Value>> =
        id_to_name.keys().map(|&tid| (tid, Vec::new())).collect();
    let mut unprocessed_by_table: BTreeMap<TableId, Vec<TableKey>> = BTreeMap::new();

    let mut tasks = Vec::new();
    for entry in req.tables {
        tasks.extend(build_batch_get_tasks(entry, executor)?);
    }

    let task_results = fan_out_scope(tasks, "batch_get worker panicked", |task| {
        execute_batch_get_task(task, executor)
    })?;

    for table_items in task_results.into_iter().flatten() {
        let items_out = responses_by_table.entry(table_items.table_id).or_default();
        items_out.extend(
            table_items
                .items
                .iter()
                .map(|i| Value::Object(encode_item(i))),
        );
        if !table_items.unprocessed_keys.is_empty() {
            unprocessed_by_table
                .entry(table_items.table_id)
                .or_default()
                .extend(table_items.unprocessed_keys);
        }
    }

    let mut responses: Map<String, Value> = Map::new();
    for (tid, items) in responses_by_table {
        if let Some(name) = id_to_name.get(&tid) {
            responses.insert(name.clone(), Value::Array(items));
        }
    }

    let mut unprocessed: Map<String, Value> = Map::new();
    for (tid, keys) in unprocessed_by_table {
        if !keys.is_empty()
            && let (Some(name), Some(schema)) = (id_to_name.get(&tid), schemas.get(&tid))
        {
            let unp: Vec<Value> = keys
                .iter()
                .map(|k| Value::Object(encode_key(k, &schema.key_schema)))
                .collect();
            unprocessed.insert(name.clone(), serde_json::json!({ "Keys": unp }));
        }
    }

    Ok(serde_json::json!({
        "Responses": Value::Object(responses),
        "UnprocessedKeys": Value::Object(unprocessed),
    }))
}

fn build_batch_get_tasks(
    entry: BatchGetTableKeys,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<BatchGetTask>, DynamoError> {
    if entry.keys.is_empty() {
        return Ok(Vec::new());
    }
    let dir = executor.directory(entry.table_id)?;
    if dir.partitions.len() <= 1 {
        let port = match dir.partitions.first() {
            Some(p) => executor.port_for_partition(entry.table_id, p.id)?,
            None => executor.primary_port()?,
        };
        return Ok(vec![BatchGetTask {
            table_id: entry.table_id,
            port,
            entry,
        }]);
    }

    let mut by_partition: BTreeMap<PartitionId, Vec<TableKey>> = BTreeMap::new();
    for key in entry.keys {
        let pk_bytes = key
            .encode_partition_key()
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        let range = executor.route_key(entry.table_id, &pk_bytes)?;
        by_partition.entry(range.id).or_default().push(key);
    }

    let total_parts = by_partition.len();
    let mut projection_expr = entry.projection_expr;
    let mut expr_attr_names = entry.expr_attr_names;
    let mut tasks = Vec::with_capacity(total_parts);
    for (idx, (pid, keys)) in by_partition.into_iter().enumerate() {
        let port = executor.port_for_partition(entry.table_id, pid)?;
        let is_last = idx + 1 == total_parts;
        tasks.push(BatchGetTask {
            table_id: entry.table_id,
            port,
            entry: BatchGetTableKeys {
                table_id: entry.table_id,
                keys,
                consistent_read: entry.consistent_read,
                projection_expr: if is_last {
                    projection_expr.take()
                } else {
                    projection_expr.clone()
                },
                expr_attr_names: if is_last {
                    std::mem::take(&mut expr_attr_names)
                } else {
                    expr_attr_names.clone()
                },
            },
        });
    }
    Ok(tasks)
}

fn execute_batch_get_task(
    task: BatchGetTask,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<BatchGetTableItems>, DynamoError> {
    let sub_req = BatchGetReq {
        tables: vec![task.entry],
    };
    match task.port.batch_get(&sub_req) {
        Ok(resp) => Ok(resp.tables),
        Err(err) if is_partition_retryable_error(&err) => {
            let _ = executor.refresh_directory(task.table_id)?;
            let Some(entry) = sub_req.tables.into_iter().next() else {
                return Ok(Vec::new());
            };
            let retry_tasks = build_batch_get_tasks(entry, executor)?;
            let retried = fan_out_scope(retry_tasks, "batch_get retry worker panicked", |t| {
                let req = BatchGetReq {
                    tables: vec![t.entry],
                };
                t.port
                    .batch_get(&req)
                    .map(|r| r.tables)
                    .map_err(DynamoErrorMapper::from_model_error)
            })?;
            Ok(retried.into_iter().flatten().collect())
        }
        Err(err) => Err(DynamoErrorMapper::from_model_error(err)),
    }
}

pub(super) fn handle_batch_write(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "BatchWriteItem")?;
    let req_items = obj
        .get("RequestItems")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("BatchWriteItem requires RequestItems"))?;

    let mut tables = Vec::with_capacity(req_items.len());
    let mut schemas: BTreeMap<TableId, Arc<TableSchema>> = BTreeMap::new();
    let mut id_to_name: BTreeMap<TableId, String> = BTreeMap::new();

    for (table_name, ops_val) in req_items {
        let schema = executor.resolve_schema(table_name)?;
        let ops_arr = ops_val
            .as_array()
            .ok_or_else(|| DynamoError::validation("BatchWrite entry must be an array"))?;
        let mut ops = Vec::with_capacity(ops_arr.len());
        let mut total_bytes = 0usize;

        for raw_op in ops_arr {
            let op_obj = raw_op
                .as_object()
                .ok_or_else(|| DynamoError::validation("BatchWrite op must be an object"))?;
            if let Some(put) = op_obj.get("PutRequest").and_then(Value::as_object) {
                let item_val = put
                    .get("Item")
                    .ok_or_else(|| DynamoError::validation("PutRequest requires Item"))?;
                let item = decode_item(item_val)?;
                let _ = TableKey::from_item(&item, &schema.key_schema)
                    .map_err(|e| DynamoError::validation(e.to_string()))?;
                total_bytes = total_bytes.saturating_add(estimate_item_bytes(&item));
                ops.push(BatchWriteOp::Put(item));
            } else if let Some(del) = op_obj.get("DeleteRequest").and_then(Value::as_object) {
                let key_val = del
                    .get("Key")
                    .ok_or_else(|| DynamoError::validation("DeleteRequest requires Key"))?;
                let key = decode_key(key_val, &schema.key_schema)?;
                total_bytes = total_bytes.saturating_add(1024);
                ops.push(BatchWriteOp::Delete(key));
            } else {
                return Err(DynamoError::validation(
                    "BatchWrite op must contain PutRequest or DeleteRequest",
                ));
            }
        }
        let table_id = schema.id;
        admission.admit_write(table_id, schema.throughput, write_cost_wcu(total_bytes))?;
        id_to_name.insert(table_id, table_name.clone());
        schemas.insert(table_id, schema);
        tables.push(BatchWriteTableOps { table_id, ops });
    }

    let req = BatchWriteReq { tables };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;

    if req.tables.len() == 1 {
        let tid = req.tables[0].table_id;
        let dir = executor.directory(tid)?;
        if dir.partitions.len() <= 1 {
            let port = match dir.partitions.first() {
                Some(p) => executor.port_for_partition(tid, p.id)?,
                None => executor.primary_port()?,
            };
            let resp = port
                .batch_write(&req)
                .map_err(DynamoErrorMapper::from_model_error)?;
            return Ok(encode_unprocessed_writes(
                &resp.unprocessed,
                &id_to_name,
                &schemas,
            ));
        }
    }

    let mut grouped: BTreeMap<(TableId, PartitionId), Vec<BatchWriteOp>> = BTreeMap::new();
    for table_ops in req.tables {
        let schema = &schemas[&table_ops.table_id];
        for op in table_ops.ops {
            let pk_bytes = match &op {
                BatchWriteOp::Put(item) => TableKey::from_item(item, &schema.key_schema)
                    .map_err(|e| DynamoError::validation(e.to_string()))?
                    .encode_partition_key()
                    .map_err(|e| DynamoError::validation(e.to_string()))?,
                BatchWriteOp::Delete(key) => key
                    .encode_partition_key()
                    .map_err(|e| DynamoError::validation(e.to_string()))?,
            };
            let range = executor.route_key(table_ops.table_id, &pk_bytes)?;
            grouped
                .entry((table_ops.table_id, range.id))
                .or_default()
                .push(op);
        }
    }

    let mut tasks = Vec::with_capacity(grouped.len());
    for ((tid, pid), ops) in grouped {
        let port = executor.port_for_partition(tid, pid)?;
        tasks.push(BatchWriteTask {
            table_id: tid,
            port,
            ops,
        });
    }

    let per_part_unprocessed = fan_out_scope(tasks, "batch_write worker panicked", |task| {
        let sub_req = BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: task.table_id,
                ops: task.ops,
            }],
        };
        task.port
            .batch_write(&sub_req)
            .map(|r| r.unprocessed)
            .map_err(DynamoErrorMapper::from_model_error)
    })?;

    let unprocessed: Vec<BatchWriteTableOps> = per_part_unprocessed.into_iter().flatten().collect();
    Ok(encode_unprocessed_writes(
        &unprocessed,
        &id_to_name,
        &schemas,
    ))
}

fn fan_out_scope<T, R, F>(
    items: Vec<T>,
    panic_msg: &'static str,
    f: F,
) -> Result<Vec<R>, DynamoError>
where
    T: Send,
    R: Send,
    F: Fn(T) -> Result<R, DynamoError> + Sync,
{
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if items.len() == 1 {
        let Some(single) = items.into_iter().next() else {
            return Ok(Vec::new());
        };
        return Ok(vec![f(single)?]);
    }
    std::thread::scope(|scope| {
        let handles: Vec<_> = items
            .into_iter()
            .map(|item| scope.spawn(|| f(item)))
            .collect();
        let mut out = Vec::with_capacity(handles.len());
        for handle in handles {
            let res = handle
                .join()
                .map_err(|_| DynamoError::new(DynamoErrorCode::InternalServerError, panic_msg))?;
            out.push(res?);
        }
        Ok(out)
    })
}

fn encode_unprocessed_writes(
    unprocessed: &[BatchWriteTableOps],
    id_to_name: &BTreeMap<TableId, String>,
    schemas: &BTreeMap<TableId, Arc<TableSchema>>,
) -> Value {
    let mut map = Map::new();
    for entry in unprocessed {
        if entry.ops.is_empty() {
            continue;
        }
        let (Some(name), Some(schema)) = (
            id_to_name.get(&entry.table_id),
            schemas.get(&entry.table_id),
        ) else {
            continue;
        };
        let encoded_ops = entry.ops.iter().map(|op| match op {
            BatchWriteOp::Put(item) => serde_json::json!({
                "PutRequest": { "Item": Value::Object(encode_item(item)) }
            }),
            BatchWriteOp::Delete(key) => serde_json::json!({
                "DeleteRequest": { "Key": Value::Object(encode_key(key, &schema.key_schema)) }
            }),
        });
        match map.get_mut(name) {
            Some(Value::Array(existing)) => existing.extend(encoded_ops),
            _ => {
                map.insert(name.clone(), Value::Array(encoded_ops.collect()));
            }
        }
    }
    serde_json::json!({ "UnprocessedItems": Value::Object(map) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        replication::ReplicaGroupId,
        table::{
            AbortTransactReq, AttributeType, AttributeValue, BatchGetResp, BatchGetTableItems,
            BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq,
            GetItemResp, Item, KeyAttribute, KeyScalar, KeySchema, PartitionDirectorySnapshot,
            PartitionRange, PrepareTransactReq, PrepareTransactResp, ProvisionedThroughput,
            PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp, TableMetricsSnapshot,
            TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        },
    };
    use model::{Error as ModelError, Result as ModelResult};
    use serde_json::json;
    use std::{
        collections::BTreeSet,
        sync::{
            Condvar, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    #[derive(Default)]
    struct InFlightTracker {
        active: usize,
        peak: usize,
    }

    struct ConcurrencyProbe {
        state: Mutex<InFlightTracker>,
        cv: Condvar,
        expected: usize,
    }

    impl ConcurrencyProbe {
        fn new(expected: usize) -> Self {
            Self {
                state: Mutex::new(InFlightTracker::default()),
                cv: Condvar::new(),
                expected,
            }
        }

        fn enter_and_wait(&self) {
            let mut g = self.state.lock().unwrap();
            g.active += 1;
            g.peak = g.peak.max(g.active);
            self.cv.notify_all();
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while g.peak < self.expected {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let (next, _) = self.cv.wait_timeout(g, remaining).unwrap();
                g = next;
            }
            g.active -= 1;
        }

        fn peak(&self) -> usize {
            self.state.lock().unwrap().peak
        }
    }

    struct MockBatchPort {
        rows: Mutex<BTreeMap<String, Item>>,
        unprocessed_get_pks: Mutex<BTreeSet<String>>,
        unprocessed_write_pks: Mutex<BTreeSet<String>>,
        fail_moved_once: AtomicBool,
        get_item_calls: AtomicUsize,
        batch_get_calls: AtomicUsize,
        batch_write_calls: AtomicUsize,
        probe: Option<Arc<ConcurrencyProbe>>,
    }

    impl MockBatchPort {
        fn new(probe: Option<Arc<ConcurrencyProbe>>) -> Self {
            Self {
                rows: Mutex::new(BTreeMap::new()),
                unprocessed_get_pks: Mutex::new(BTreeSet::new()),
                unprocessed_write_pks: Mutex::new(BTreeSet::new()),
                fail_moved_once: AtomicBool::new(false),
                get_item_calls: AtomicUsize::new(0),
                batch_get_calls: AtomicUsize::new(0),
                batch_write_calls: AtomicUsize::new(0),
                probe,
            }
        }

        fn insert_row(&self, pk: &str) {
            let mut item = Item::new();
            item.insert("pk".into(), AttributeValue::S(pk.to_owned()));
            item.insert("val".into(), AttributeValue::S(format!("v-{pk}")));
            self.rows.lock().unwrap().insert(pk.to_owned(), item);
        }
    }

    impl TablePort for MockBatchPort {
        fn put_item(&self, _req: &PutItemReq) -> ModelResult<PutItemResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn get_item(&self, _req: &GetItemReq) -> ModelResult<GetItemResp> {
            self.get_item_calls.fetch_add(1, Ordering::Relaxed);
            Err(ModelError::InvalidArgument(
                "multi-partition BatchGet must not fall back to get_item",
            ))
        }

        fn update_item(&self, _req: &UpdateItemReq) -> ModelResult<UpdateItemResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn delete_item(&self, _req: &DeleteItemReq) -> ModelResult<DeleteItemResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn query(&self, _req: &QueryReq) -> ModelResult<QueryResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn scan(&self, _req: &ScanReq) -> ModelResult<ScanResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn batch_get(&self, req: &BatchGetReq) -> ModelResult<BatchGetResp> {
            self.batch_get_calls.fetch_add(1, Ordering::Relaxed);
            if let Some(probe) = &self.probe {
                probe.enter_and_wait();
            }
            if self.fail_moved_once.swap(false, Ordering::AcqRel) {
                return Err(ModelError::Conflict("partition moved".into()));
            }
            let rows = self.rows.lock().unwrap();
            let unp = self.unprocessed_get_pks.lock().unwrap();
            let mut tables = Vec::with_capacity(req.tables.len());
            for entry in &req.tables {
                let mut items = Vec::new();
                let mut unprocessed_keys = Vec::new();
                for k in &entry.keys {
                    let KeyScalar::String(pk) = &k.pk else {
                        continue;
                    };
                    if unp.contains(pk) {
                        unprocessed_keys.push(k.clone());
                    } else if let Some(it) = rows.get(pk) {
                        items.push(it.clone());
                    }
                }
                tables.push(BatchGetTableItems {
                    table_id: entry.table_id,
                    items,
                    unprocessed_keys,
                });
            }
            Ok(BatchGetResp { tables })
        }

        fn batch_write(&self, req: &BatchWriteReq) -> ModelResult<BatchWriteResp> {
            self.batch_write_calls.fetch_add(1, Ordering::Relaxed);
            if let Some(probe) = &self.probe {
                probe.enter_and_wait();
            }
            let mut rows = self.rows.lock().unwrap();
            let unp_pks = self.unprocessed_write_pks.lock().unwrap();
            let mut unprocessed = Vec::new();
            for entry in &req.tables {
                let mut unp_ops = Vec::new();
                for op in &entry.ops {
                    let pk = match op {
                        BatchWriteOp::Put(item) => match item.get("pk") {
                            Some(AttributeValue::S(s)) => s.clone(),
                            _ => String::new(),
                        },
                        BatchWriteOp::Delete(k) => match &k.pk {
                            KeyScalar::String(s) => s.clone(),
                            _ => String::new(),
                        },
                    };
                    if unp_pks.contains(&pk) {
                        unp_ops.push(op.clone());
                    } else {
                        match op {
                            BatchWriteOp::Put(item) => {
                                rows.insert(pk, item.clone());
                            }
                            BatchWriteOp::Delete(_) => {
                                rows.remove(&pk);
                            }
                        }
                    }
                }
                if !unp_ops.is_empty() {
                    unprocessed.push(BatchWriteTableOps {
                        table_id: entry.table_id,
                        ops: unp_ops,
                    });
                }
            }
            Ok(BatchWriteResp { unprocessed })
        }

        fn transact_write(&self, _req: &TransactWriteReq) -> ModelResult<TransactWriteResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn prepare_transact_item(
            &self,
            _req: &PrepareTransactReq,
        ) -> ModelResult<PrepareTransactResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn commit_transact(&self, _req: &CommitTransactReq) -> ModelResult<()> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn abort_transact(&self, _req: &AbortTransactReq) -> ModelResult<()> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn table_metrics(&self, table_id: TableId) -> ModelResult<TableMetricsSnapshot> {
            Ok(TableMetricsSnapshot {
                table_id,
                ..Default::default()
            })
        }
    }

    struct MockBatchExecutor {
        schema: Arc<TableSchema>,
        dir: Mutex<Arc<PartitionDirectorySnapshot>>,
        refreshed_dir: Mutex<Option<Arc<PartitionDirectorySnapshot>>>,
        ports: BTreeMap<PartitionId, Arc<MockBatchPort>>,
    }

    impl MockBatchExecutor {
        fn two_partition(probe: Option<Arc<ConcurrencyProbe>>) -> Self {
            let schema = Arc::new(TableSchema {
                id: TableId(42),
                name: "batch_tbl".into(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "pk".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                lsis: Vec::new(),
                gsis: Vec::new(),
                vector_indexes: Vec::new(),
                sparse_indexes: Vec::new(),
                payload_indexes: Vec::new(),
                multi_vector_indexes: Vec::new(),
                ttl: None,
                throughput: ProvisionedThroughput {
                    read_capacity_units: 0,
                    write_capacity_units: 0,
                },
                created_at_ms: 1_700_000_000_000,
            });
            let split_key = KeyScalar::String("m".into()).encode_order_key().unwrap();
            let dir = Arc::new(PartitionDirectorySnapshot {
                table_id: schema.id,
                epoch: 1,
                partitions: vec![
                    PartitionRange {
                        id: PartitionId(1),
                        table_id: schema.id,
                        start_key: Vec::new(),
                        end_key: Some(split_key.clone()),
                        group_id: ReplicaGroupId([1; 16]),
                        epoch: 1,
                    },
                    PartitionRange {
                        id: PartitionId(2),
                        table_id: schema.id,
                        start_key: split_key,
                        end_key: None,
                        group_id: ReplicaGroupId([2; 16]),
                        epoch: 1,
                    },
                ],
            });
            let mut ports = BTreeMap::new();
            ports.insert(PartitionId(1), Arc::new(MockBatchPort::new(probe.clone())));
            ports.insert(PartitionId(2), Arc::new(MockBatchPort::new(probe)));
            Self {
                schema,
                dir: Mutex::new(dir),
                refreshed_dir: Mutex::new(None),
                ports,
            }
        }
    }

    impl PartitionExecutor for MockBatchExecutor {
        fn resolve_schema(&self, table_name: &str) -> Result<Arc<TableSchema>, DynamoError> {
            if table_name == self.schema.name {
                Ok(Arc::clone(&self.schema))
            } else {
                Err(DynamoError::not_found("table not found"))
            }
        }

        fn resolve_schema_by_id(&self, table_id: TableId) -> Result<Arc<TableSchema>, DynamoError> {
            if table_id == self.schema.id {
                Ok(Arc::clone(&self.schema))
            } else {
                Err(DynamoError::not_found("table not found"))
            }
        }

        fn directory(
            &self,
            _table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            Ok(Arc::clone(&self.dir.lock().unwrap()))
        }

        fn refresh_directory(
            &self,
            _table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            if let Some(new_dir) = self.refreshed_dir.lock().unwrap().take() {
                *self.dir.lock().unwrap() = Arc::clone(&new_dir);
                return Ok(new_dir);
            }
            self.directory(self.schema.id)
        }

        fn route_key(
            &self,
            _table_id: TableId,
            pk_bytes: &[u8],
        ) -> Result<PartitionRange, DynamoError> {
            let dir = self.dir.lock().unwrap();
            dir.locate(pk_bytes)
                .cloned()
                .map_err(|_| DynamoError::not_found("route missing"))
        }

        fn port_for_partition(
            &self,
            _table_id: TableId,
            partition_id: PartitionId,
        ) -> Result<Arc<dyn TablePort>, DynamoError> {
            self.ports
                .get(&partition_id)
                .map(|p| Arc::clone(p) as Arc<dyn TablePort>)
                .ok_or_else(|| DynamoError::not_found("partition missing"))
        }

        fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
            self.port_for_partition(self.schema.id, PartitionId(1))
        }
    }

    #[test]
    fn multi_partition_batch_get_runs_in_parallel_and_aggregates_unprocessed() {
        let probe = Arc::new(ConcurrencyProbe::new(2));
        let exec = MockBatchExecutor::two_partition(Some(Arc::clone(&probe)));
        exec.ports[&PartitionId(1)].insert_row("alpha");
        exec.ports[&PartitionId(2)].insert_row("zeta");
        exec.ports[&PartitionId(1)]
            .unprocessed_get_pks
            .lock()
            .unwrap()
            .insert("beta".into());
        exec.ports[&PartitionId(2)]
            .unprocessed_get_pks
            .lock()
            .unwrap()
            .insert("omega".into());

        let adm = TableAdmissionController::new(16, 1024 * 1024, 0, 0, 1).unwrap();
        let body = json!({
            "RequestItems": {
                "batch_tbl": {
                    "Keys": [
                        { "pk": { "S": "alpha" } },
                        { "pk": { "S": "beta" } },
                        { "pk": { "S": "zeta" } },
                        { "pk": { "S": "omega" } }
                    ]
                }
            }
        });

        let resp = handle_batch_get(&body, &exec, &adm).unwrap();
        assert_eq!(probe.peak(), 2);
        assert_eq!(
            exec.ports[&PartitionId(1)]
                .get_item_calls
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            exec.ports[&PartitionId(2)]
                .get_item_calls
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            exec.ports[&PartitionId(1)]
                .batch_get_calls
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            exec.ports[&PartitionId(2)]
                .batch_get_calls
                .load(Ordering::Relaxed),
            1
        );

        let found: BTreeSet<String> = resp["Responses"]["batch_tbl"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["pk"]["S"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(found, BTreeSet::from(["alpha".into(), "zeta".into()]));

        let unp: BTreeSet<String> = resp["UnprocessedKeys"]["batch_tbl"]["Keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["pk"]["S"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(unp, BTreeSet::from(["beta".into(), "omega".into()]));
    }

    #[test]
    fn multi_partition_batch_get_retries_on_partition_moved() {
        let mut exec = MockBatchExecutor::two_partition(None);
        let p3 = Arc::new(MockBatchPort::new(None));
        p3.insert_row("alpha");
        exec.ports.insert(PartitionId(3), Arc::clone(&p3));
        exec.ports[&PartitionId(2)].insert_row("zeta");
        exec.ports[&PartitionId(1)]
            .fail_moved_once
            .store(true, Ordering::Release);

        let split_key = KeyScalar::String("m".into()).encode_order_key().unwrap();
        *exec.refreshed_dir.lock().unwrap() = Some(Arc::new(PartitionDirectorySnapshot {
            table_id: exec.schema.id,
            epoch: 2,
            partitions: vec![
                PartitionRange {
                    id: PartitionId(3),
                    table_id: exec.schema.id,
                    start_key: Vec::new(),
                    end_key: Some(split_key.clone()),
                    group_id: ReplicaGroupId([3; 16]),
                    epoch: 2,
                },
                PartitionRange {
                    id: PartitionId(2),
                    table_id: exec.schema.id,
                    start_key: split_key,
                    end_key: None,
                    group_id: ReplicaGroupId([2; 16]),
                    epoch: 2,
                },
            ],
        }));

        let adm = TableAdmissionController::new(16, 1024 * 1024, 0, 0, 1).unwrap();
        let body = json!({
            "RequestItems": {
                "batch_tbl": {
                    "Keys": [
                        { "pk": { "S": "alpha" } },
                        { "pk": { "S": "zeta" } }
                    ]
                }
            }
        });

        let resp = handle_batch_get(&body, &exec, &adm).unwrap();
        let found: BTreeSet<String> = resp["Responses"]["batch_tbl"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["pk"]["S"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(found, BTreeSet::from(["alpha".into(), "zeta".into()]));
        assert_eq!(p3.batch_get_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn multi_partition_batch_write_runs_in_parallel_and_aggregates_unprocessed() {
        let probe = Arc::new(ConcurrencyProbe::new(2));
        let exec = MockBatchExecutor::two_partition(Some(Arc::clone(&probe)));
        exec.ports[&PartitionId(1)]
            .unprocessed_write_pks
            .lock()
            .unwrap()
            .insert("beta".into());
        exec.ports[&PartitionId(2)]
            .unprocessed_write_pks
            .lock()
            .unwrap()
            .insert("omega".into());

        let adm = TableAdmissionController::new(16, 1024 * 1024, 0, 0, 1).unwrap();
        let body = json!({
            "RequestItems": {
                "batch_tbl": [
                    { "PutRequest": { "Item": { "pk": { "S": "alpha" } } } },
                    { "PutRequest": { "Item": { "pk": { "S": "beta" } } } },
                    { "PutRequest": { "Item": { "pk": { "S": "zeta" } } } },
                    { "DeleteRequest": { "Key": { "pk": { "S": "omega" } } } }
                ]
            }
        });

        let resp = handle_batch_write(&body, &exec, &adm).unwrap();
        assert_eq!(probe.peak(), 2);
        assert!(
            exec.ports[&PartitionId(1)]
                .rows
                .lock()
                .unwrap()
                .contains_key("alpha")
        );
        assert!(
            exec.ports[&PartitionId(2)]
                .rows
                .lock()
                .unwrap()
                .contains_key("zeta")
        );

        let unp = resp["UnprocessedItems"]["batch_tbl"].as_array().unwrap();
        assert_eq!(unp.len(), 2);
    }
}
