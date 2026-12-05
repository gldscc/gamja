//! Parallel partition scatter-gather pushdown and selective `BatchGet` hydration
//! for multi-partition vector, hybrid, and multi-vector queries.

use super::http::VectorGatewayBackend;
use crate::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::is_partition_moved_error;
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
    Resp: Send + 'static,
    F: Fn(&dyn VectorSearchPort) -> model::Result<Resp> + Send + Sync + 'static,
{
    let ports: Vec<Arc<dyn VectorSearchPort>> = partitions
        .iter()
        .map(|part| vector_backend.vector_port_for_partition(table_id, part.id))
        .collect::<Result<_, _>>()?;

    if ports.len() <= 1 {
        return ports
            .into_iter()
            .map(|port| op(port.as_ref()).map_err(DynamoErrorMapper::from_model_error))
            .collect();
    }

    let results = model::exec::global_fanout_pool()
        .map(ports, move |port| {
            op(port.as_ref()).map_err(DynamoErrorMapper::from_model_error)
        })
        .map_err(|_| {
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                "partition scatter-gather worker panicked",
            )
        })?;
    results.into_iter().collect()
}

struct HydrateBatchJob {
    port: Arc<dyn TablePort>,
    keys: Vec<TableKey>,
}

struct PartitionBatchOutcome {
    items: Vec<(Vec<u8>, Item)>,
    moved_keys: Vec<TableKey>,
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
        let outcome = fetch_partition_batch(
            schema,
            port.as_ref(),
            &part_keys,
            consistent_read,
            strip_attr,
        )?;
        let mut merged: HashMap<Vec<u8>, Item> = outcome.items.into_iter().collect();
        for (comp, item) in hydrate_moved_keys(
            schema,
            &outcome.moved_keys,
            consistent_read,
            strip_attr,
            executor,
        )? {
            merged.insert(comp, item);
        }
        return Ok(merged);
    }

    let mut jobs = Vec::with_capacity(grouped.len());
    for (pid, part_keys) in grouped {
        let port = executor.port_for_partition(schema.id, pid)?;
        jobs.push(HydrateBatchJob {
            port,
            keys: part_keys,
        });
    }

    let schema_owned = schema.clone();
    let strip_owned = strip_attr.map(str::to_owned);
    let outcomes = model::exec::global_fanout_pool()
        .map(jobs, move |job| {
            fetch_partition_batch(
                &schema_owned,
                job.port.as_ref(),
                &job.keys,
                consistent_read,
                strip_owned.as_deref(),
            )
        })
        .map_err(|_| {
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                "partition hydration worker panicked",
            )
        })?;

    let mut merged = HashMap::with_capacity(keys.len());
    let mut moved_keys = Vec::new();
    for outcome in outcomes {
        let outcome = outcome?;
        for (comp, item) in outcome.items {
            merged.insert(comp, item);
        }
        moved_keys.extend(outcome.moved_keys);
    }
    for (comp, item) in
        hydrate_moved_keys(schema, &moved_keys, consistent_read, strip_attr, executor)?
    {
        merged.insert(comp, item);
    }
    Ok(merged)
}

fn fetch_partition_batch(
    schema: &TableSchema,
    port: &dyn TablePort,
    keys: &[TableKey],
    consistent_read: bool,
    strip_attr: Option<&str>,
) -> Result<PartitionBatchOutcome, DynamoError> {
    let mut items = Vec::with_capacity(keys.len());
    let mut moved_keys = Vec::new();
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
                        items.push((comp, item));
                    }
                }
            }
            Err(err) if is_partition_moved_error(&err) => {
                moved_keys.extend_from_slice(chunk);
            }
            Err(err) => return Err(DynamoErrorMapper::from_model_error(err)),
        }
    }
    Ok(PartitionBatchOutcome { items, moved_keys })
}

fn hydrate_moved_keys(
    schema: &TableSchema,
    moved_keys: &[TableKey],
    consistent_read: bool,
    strip_attr: Option<&str>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<(Vec<u8>, Item)>, DynamoError> {
    if moved_keys.is_empty() {
        return Ok(Vec::new());
    }
    let _ = executor.refresh_directory(schema.id)?;
    let mut out = Vec::with_capacity(moved_keys.len());
    for key in moved_keys {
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
    Ok(out)
}

pub(crate) fn canonical_key_bytes(key: &TableKey) -> Result<Vec<u8>, DynamoError> {
    key.encode_composite_key()
        .map_err(|e| DynamoError::validation(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{MapCluster, TestTablePort, impl_table_port, make_schema, split_dir};
    use contracts::table::{
        AttributeValue, BatchGetResp, BatchGetTableItems, CompactVectorsReq, CompactVectorsResp,
        GetItemResp, HybridQueryReq, HybridQueryResp, KeyScalar, MultiVectorQueryReq,
        MultiVectorQueryResp, VectorQueryReq, VectorQueryResp, partition_out_of_split_range,
    };
    use model::{Error as ModelError, Result as ModelResult};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MockVecPort {
        pid: PartitionId,
        panic: bool,
    }

    impl VectorSearchPort for MockVecPort {
        fn vector_query(&self, _: &VectorQueryReq) -> ModelResult<VectorQueryResp> {
            if self.panic {
                panic!("simulated vector worker panic");
            }
            Ok(VectorQueryResp {
                hits: Vec::new(),
                probed_lists: self.pid.0 as usize,
            })
        }
        fn compact_vectors(&self, _: &CompactVectorsReq) -> ModelResult<CompactVectorsResp> {
            Err(ModelError::NotFound)
        }
        fn hybrid_query(&self, _: &HybridQueryReq) -> ModelResult<HybridQueryResp> {
            Err(ModelError::NotFound)
        }
        fn multi_vector_query(&self, _: &MultiVectorQueryReq) -> ModelResult<MultiVectorQueryResp> {
            Err(ModelError::NotFound)
        }
    }

    struct MockVecBackend {
        ports: BTreeMap<PartitionId, Arc<dyn VectorSearchPort>>,
    }

    impl VectorGatewayBackend for MockVecBackend {
        fn vector_port_for_partition(
            &self,
            _: TableId,
            partition_id: PartitionId,
        ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
            self.ports
                .get(&partition_id)
                .cloned()
                .ok_or_else(|| DynamoError::not_found("port"))
        }
        fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
            Err(DynamoError::not_found("unused"))
        }
        fn compact_vectors_cluster(
            &self,
            _: &CompactVectorsReq,
        ) -> Result<CompactVectorsResp, DynamoError> {
            Err(DynamoError::not_found("unused"))
        }
    }

    fn dummy_vec_req() -> VectorQueryReq {
        VectorQueryReq {
            table_id: TableId(1),
            index_name: "idx".into(),
            partition_key: None,
            vector: vec![1.0],
            top_k: 5,
            nprobe: None,
            oversample: None,
            filter: None,
            consistent_read: false,
            include_vector: false,
            include_item: false,
        }
    }

    #[test]
    fn scatter_gather_inlines_singleton_preserves_order_and_isolates_panic() {
        let dir = split_dir(TableId(1), 1, &["m", "t"]);
        let backend = MockVecBackend {
            ports: BTreeMap::from([
                (
                    PartitionId(1),
                    Arc::new(MockVecPort {
                        pid: PartitionId(1),
                        panic: false,
                    }) as Arc<dyn VectorSearchPort>,
                ),
                (
                    PartitionId(2),
                    Arc::new(MockVecPort {
                        pid: PartitionId(2),
                        panic: false,
                    }) as Arc<dyn VectorSearchPort>,
                ),
                (
                    PartitionId(3),
                    Arc::new(MockVecPort {
                        pid: PartitionId(3),
                        panic: false,
                    }) as Arc<dyn VectorSearchPort>,
                ),
            ]),
        };

        // Singleton runs inline on the caller thread.
        let caller_tid = std::thread::current().id();
        let single_tids =
            scatter_gather_partitions(&dir.partitions[..1], TableId(1), &backend, |_| {
                Ok(std::thread::current().id())
            })
            .unwrap();
        assert_eq!(single_tids, vec![caller_tid]);

        // Multi-partition preserves exact partition order.
        let req = dummy_vec_req();
        let resps = scatter_gather_partitions(&dir.partitions, TableId(1), &backend, move |p| {
            p.vector_query(&req)
        })
        .unwrap();
        let probed: Vec<usize> = resps.into_iter().map(|r| r.probed_lists).collect();
        assert_eq!(probed, vec![1, 2, 3]);

        // Worker panic is isolated and mapped to InternalServerError.
        let panic_backend = MockVecBackend {
            ports: BTreeMap::from([
                (
                    PartitionId(1),
                    Arc::new(MockVecPort {
                        pid: PartitionId(1),
                        panic: false,
                    }) as Arc<dyn VectorSearchPort>,
                ),
                (
                    PartitionId(2),
                    Arc::new(MockVecPort {
                        pid: PartitionId(2),
                        panic: true,
                    }) as Arc<dyn VectorSearchPort>,
                ),
            ]),
        };
        let req = dummy_vec_req();
        let err =
            scatter_gather_partitions(&dir.partitions[..2], TableId(1), &panic_backend, move |p| {
                p.vector_query(&req)
            })
            .unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::InternalServerError);
        assert!(err.message.contains("scatter-gather worker panicked"));
    }

    struct MockHydratePort {
        items: BTreeMap<String, Item>,
        fail_moved_once: AtomicBool,
        panic_batch: bool,
    }

    impl TestTablePort for MockHydratePort {
        fn get_item(&self, req: &GetItemReq) -> ModelResult<GetItemResp> {
            let KeyScalar::String(pk) = &req.key.pk else {
                return Ok(GetItemResp { item: None });
            };
            Ok(GetItemResp {
                item: self.items.get(pk).cloned(),
            })
        }

        fn batch_get(&self, req: &BatchGetReq) -> ModelResult<BatchGetResp> {
            if self.panic_batch {
                panic!("simulated hydration worker panic");
            }
            if self.fail_moved_once.swap(false, Ordering::AcqRel) {
                return Err(partition_out_of_split_range(TableId(1), 1));
            }
            let mut found = Vec::new();
            for tbl in &req.tables {
                for key in &tbl.keys {
                    if let KeyScalar::String(pk) = &key.pk
                        && let Some(item) = self.items.get(pk)
                    {
                        found.push(item.clone());
                    }
                }
            }
            Ok(BatchGetResp {
                tables: vec![BatchGetTableItems {
                    table_id: TableId(1),
                    items: found,
                    unprocessed_keys: Vec::new(),
                }],
            })
        }
    }
    impl_table_port!(MockHydratePort);

    fn mk_item(pk: &str) -> Item {
        BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("vec".into(), AttributeValue::S("strip-me".into())),
            ("v".into(), AttributeValue::S(format!("val-{pk}"))),
        ])
    }

    fn pk_key(pk: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        }
    }

    #[test]
    fn hydrate_missing_items_handles_parallel_moved_fallback_and_panic() {
        let schema = make_schema(1, "docs", false, 0, 0);
        let dir = split_dir(TableId(1), 1, &["m"]);
        let p1 = Arc::new(MockHydratePort {
            items: BTreeMap::from([("alpha".into(), mk_item("alpha"))]),
            fail_moved_once: AtomicBool::new(false),
            panic_batch: false,
        });
        let p2 = Arc::new(MockHydratePort {
            items: BTreeMap::from([("zeta".into(), mk_item("zeta"))]),
            fail_moved_once: AtomicBool::new(true),
            panic_batch: false,
        });
        let exec = MapCluster::with_ports(
            Some(schema.clone()),
            Some(dir.clone()),
            BTreeMap::from([(PartitionId(1), p1), (PartitionId(2), p2)]),
        );

        let keys = vec![pk_key("alpha"), pk_key("zeta"), pk_key("alpha")];
        let hydrated =
            hydrate_missing_items(&schema, &keys, true, Some("vec"), exec.as_ref()).unwrap();
        assert_eq!(hydrated.len(), 2);
        let alpha = &hydrated[&canonical_key_bytes(&pk_key("alpha")).unwrap()];
        let zeta = &hydrated[&canonical_key_bytes(&pk_key("zeta")).unwrap()];
        assert_eq!(alpha.get("v"), Some(&AttributeValue::S("val-alpha".into())));
        assert_eq!(zeta.get("v"), Some(&AttributeValue::S("val-zeta".into())));
        assert!(!alpha.contains_key("vec"));
        assert!(!zeta.contains_key("vec"));

        // Panic during parallel hydration maps to InternalServerError.
        let p_ok = Arc::new(MockHydratePort {
            items: BTreeMap::from([("alpha".into(), mk_item("alpha"))]),
            fail_moved_once: AtomicBool::new(false),
            panic_batch: false,
        });
        let p_panic = Arc::new(MockHydratePort {
            items: BTreeMap::new(),
            fail_moved_once: AtomicBool::new(false),
            panic_batch: true,
        });
        let panic_exec = MapCluster::with_ports(
            Some(schema.clone()),
            Some(dir),
            BTreeMap::from([(PartitionId(1), p_ok), (PartitionId(2), p_panic)]),
        );
        let err =
            hydrate_missing_items(&schema, &keys, false, None, panic_exec.as_ref()).unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::InternalServerError);
        assert!(err.message.contains("hydration worker panicked"));
    }
}
