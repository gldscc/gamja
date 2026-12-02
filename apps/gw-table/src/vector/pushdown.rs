//! Parallel partition scatter-gather pushdown and selective `BatchGet` hydration
//! for multi-partition vector, hybrid, and multi-vector queries.

use super::http::VectorGatewayBackend;
use crate::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    gateway::gateway_backend::is_partition_retryable_error,
};
use contracts::table::{
    BatchGetReq, BatchGetTableKeys, GetItemReq, Item, MAX_BATCH_GET_ITEMS, PartitionId,
    PartitionRange, TableId, TableKey, TablePort, TableSchema, VectorSearchPort,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

/// Telemetry summarizing multi-partition pushdown fan-out and selective winner hydration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushdownStats {
    pub pushdown_partitions: usize,
    pub local_topk_merged: usize,
    pub hydrated_items: usize,
}

/// Dispatches a read-only vector/hybrid/multivec query concurrently across `partitions`.
pub(crate) fn scatter_gather_partitions<Resp, F>(
    partitions: &[PartitionRange],
    table_id: TableId,
    vector_backend: &dyn VectorGatewayBackend,
    op: F,
) -> Result<Vec<Resp>, DynamoError>
where
    Resp: Send,
    F: Fn(&dyn VectorSearchPort) -> model::Result<Resp> + Sync,
{
    let ports: Vec<Arc<dyn VectorSearchPort>> = partitions
        .iter()
        .map(|part| vector_backend.vector_port_for_partition(table_id, part.id))
        .collect::<Result<_, _>>()?;

    std::thread::scope(|scope| {
        let handles: Vec<_> = ports
            .iter()
            .map(|port| {
                let port_ref = port.as_ref();
                scope.spawn(|| op(port_ref).map_err(DynamoErrorMapper::from_model_error))
            })
            .collect();

        let mut out = Vec::with_capacity(handles.len());
        for handle in handles {
            let res = handle.join().map_err(|_| {
                DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    "partition scatter-gather worker panicked",
                )
            })?;
            out.push(res?);
        }
        Ok(out)
    })
}

/// Hydrates at most `keys.len()` (`<= top_k`) winning items via partition-routed `BatchGet`.
pub(crate) fn hydrate_missing_items(
    schema: &TableSchema,
    keys: &[TableKey],
    consistent_read: bool,
    strip_attr: Option<&str>,
    executor: &dyn PartitionExecutor,
) -> Result<HashMap<Vec<u8>, Item>, DynamoError> {
    if keys.is_empty() {
        return Ok(HashMap::new());
    }

    let mut seen: HashSet<Vec<u8>> = HashSet::with_capacity(keys.len());
    let mut grouped: BTreeMap<PartitionId, Vec<TableKey>> = BTreeMap::new();
    for key in keys {
        let comp = canonical_key_bytes(key)?;
        if !seen.insert(comp) {
            continue;
        }
        let pk_bytes = key
            .encode_partition_key()
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        let range = executor.route_key(schema.id, &pk_bytes)?;
        grouped.entry(range.id).or_default().push(key.clone());
    }

    if grouped.len() <= 1 {
        let Some((pid, part_keys)) = grouped.into_iter().next() else {
            return Ok(HashMap::new());
        };
        let port = executor.port_for_partition(schema.id, pid)?;
        let items = fetch_partition_items(
            schema,
            pid,
            port.as_ref(),
            &part_keys,
            consistent_read,
            strip_attr,
            executor,
        )?;
        return Ok(items.into_iter().collect());
    }

    let mut targets: Vec<(PartitionId, Arc<dyn TablePort>, Vec<TableKey>)> =
        Vec::with_capacity(grouped.len());
    for (pid, part_keys) in grouped {
        let port = executor.port_for_partition(schema.id, pid)?;
        targets.push((pid, port, part_keys));
    }

    std::thread::scope(|scope| {
        let handles: Vec<_> = targets
            .iter()
            .map(|(pid, port, part_keys)| {
                let pid = *pid;
                let port_ref = port.as_ref();
                let keys_slice = part_keys.as_slice();
                scope.spawn(move || {
                    fetch_partition_items(
                        schema,
                        pid,
                        port_ref,
                        keys_slice,
                        consistent_read,
                        strip_attr,
                        executor,
                    )
                })
            })
            .collect();

        let mut merged = HashMap::with_capacity(keys.len());
        for handle in handles {
            let pairs = handle.join().map_err(|_| {
                DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    "partition hydration worker panicked",
                )
            })?;
            for (comp, item) in pairs? {
                merged.insert(comp, item);
            }
        }
        Ok(merged)
    })
}

fn fetch_partition_items(
    schema: &TableSchema,
    _pid: PartitionId,
    port: &dyn TablePort,
    keys: &[TableKey],
    consistent_read: bool,
    strip_attr: Option<&str>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<(Vec<u8>, Item)>, DynamoError> {
    let mut out = Vec::with_capacity(keys.len());
    for chunk in keys.chunks(MAX_BATCH_GET_ITEMS) {
        let req = BatchGetReq {
            tables: vec![BatchGetTableKeys {
                table_id: schema.id,
                keys: chunk.to_vec(),
                consistent_read,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }],
        };
        match port.batch_get(&req) {
            Ok(resp) => {
                for table_items in resp.tables {
                    for mut item in table_items.items {
                        let key = TableKey::from_item(&item, &schema.key_schema)
                            .map_err(|e| DynamoError::validation(e.to_string()))?;
                        let comp = canonical_key_bytes(&key)?;
                        if let Some(attr) = strip_attr {
                            item.remove(attr);
                        }
                        out.push((comp, item));
                    }
                }
            }
            Err(err) if is_partition_retryable_error(&err) => {
                let _ = executor.refresh_directory(schema.id)?;
                for key in chunk {
                    let pk_bytes = key
                        .encode_partition_key()
                        .map_err(|e| DynamoError::validation(e.to_string()))?;
                    let fresh = executor.route_key(schema.id, &pk_bytes)?;
                    let fresh_port = executor.port_for_partition(schema.id, fresh.id)?;
                    let got = fresh_port
                        .get_item(&GetItemReq {
                            table_id: schema.id,
                            key: key.clone(),
                            consistent_read,
                            projection_expr: None,
                            expr_attr_names: BTreeMap::new(),
                        })
                        .map_err(DynamoErrorMapper::from_model_error)?;
                    if let Some(mut item) = got.item {
                        let comp = canonical_key_bytes(key)?;
                        if let Some(attr) = strip_attr {
                            item.remove(attr);
                        }
                        out.push((comp, item));
                    }
                }
            }
            Err(err) => return Err(DynamoErrorMapper::from_model_error(err)),
        }
    }
    Ok(out)
}

pub(crate) fn canonical_key_bytes(key: &TableKey) -> Result<Vec<u8>, DynamoError> {
    key.encode_composite_key()
        .map_err(|e| DynamoError::validation(e.to_string()))
}
