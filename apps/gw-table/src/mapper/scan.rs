//! `Scan` mapper (single- and multi-partition) for DynamoDB JSON 1.0.

use super::{as_obj, opt_str, require_table_name};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    dynamo_json::{decode_attr_names, decode_attr_values, decode_key, encode_item, encode_key},
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::{FilterExpr, PartitionId, PartitionRange, ScanReq, ScanResp, TableKey};
use serde_json::Value;

const PARALLEL_FILTER_SCAN_CHUNK: usize = 4;

pub(super) fn handle_scan(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
    let obj = as_obj(body, "Scan")?;
    let schema = executor.resolve_schema(require_table_name(body)?)?;
    let consistent_read = obj
        .get("ConsistentRead")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let limit = obj.get("Limit").and_then(Value::as_u64).unwrap_or(100) as usize;
    admission.admit_read(
        schema.id,
        schema.throughput,
        read_cost_rcu(consistent_read, 4096),
    )?;

    let names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(obj.get("ExpressionAttributeValues"))?;
    let filter = obj
        .get("FilterExpression")
        .and_then(Value::as_str)
        .map(|expr| FilterExpr {
            expression: expr.to_owned(),
            expr_attr_names: names,
            expr_attr_values: values,
        });
    let exclusive_start_key = match obj.get("ExclusiveStartKey") {
        Some(v) => Some(decode_key(v, &schema.key_schema)?),
        None => None,
    };
    let req = ScanReq {
        table_id: schema.id,
        index_name: opt_str(obj, "IndexName"),
        filter,
        projection_expr: opt_str(obj, "ProjectionExpression"),
        consistent_read,
        segment: obj.get("Segment").and_then(Value::as_u64).unwrap_or(0) as u32,
        total_segments: obj
            .get("TotalSegments")
            .and_then(Value::as_u64)
            .unwrap_or(1) as u32,
        limit,
        exclusive_start_key,
    };

    let resp = if let Some(ctx) = &branch_ctx {
        crate::branch::ensure_branch_port(executor.branch_port())?.scan_branch(&req, ctx)?
    } else {
        let dir = executor.directory(schema.id)?;
        if dir.partitions.len() <= 1 {
            let port = match dir.partitions.first() {
                Some(p) => executor.port_for_partition(schema.id, p.id)?,
                None => executor.primary_port()?,
            };
            port.scan(&req)
                .map_err(DynamoErrorMapper::from_model_error)?
        } else {
            scan_multi_partition(req, &dir.partitions, executor)?
        }
    };

    let items: Vec<Value> = resp
        .items
        .iter()
        .map(|it| Value::Object(encode_item(it)))
        .collect();
    let mut out = serde_json::json!({
        "Items": items,
        "Count": resp.items.len(),
        "ScannedCount": resp.scanned_count,
    });
    if let Some(lek) = &resp.last_evaluated_key {
        out["LastEvaluatedKey"] = Value::Object(encode_key(lek, &schema.key_schema));
    }
    Ok(out)
}

fn find_start_partition(partitions: &[PartitionRange], pk: &[u8]) -> usize {
    let idx = partitions.partition_point(|p| p.start_key.as_slice() <= pk);
    if idx > 0 && partitions[idx - 1].contains(pk) {
        idx - 1
    } else {
        0
    }
}

fn scan_single_partition(
    req: &ScanReq,
    part_id: PartitionId,
    executor: &dyn PartitionExecutor,
) -> Result<ScanResp, DynamoError> {
    let port = executor.port_for_partition(req.table_id, part_id)?;
    port.scan(req).map_err(DynamoErrorMapper::from_model_error)
}

fn scan_filtered_chunk(
    base_req: &ScanReq,
    chunk: &[PartitionRange],
    chunk_limit: usize,
    first_start_key: Option<TableKey>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<Result<ScanResp, DynamoError>>, DynamoError> {
    let mut sub_reqs = Vec::with_capacity(chunk.len());
    for idx in 0..chunk.len() {
        let mut sub_req = base_req.clone();
        sub_req.limit = chunk_limit;
        sub_req.exclusive_start_key = if idx == 0 {
            first_start_key.clone()
        } else {
            None
        };
        sub_reqs.push(sub_req);
    }

    std::thread::scope(|scope| {
        let handles: Vec<_> = chunk
            .iter()
            .zip(sub_reqs.iter())
            .map(|(part, sub_req)| {
                let part_id = part.id;
                scope.spawn(move || scan_single_partition(sub_req, part_id, executor))
            })
            .collect();

        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            let res = handle.join().map_err(|_| {
                DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    "parallel scan worker panicked",
                )
            })?;
            results.push(res);
        }
        Ok(results)
    })
}

fn scan_multi_partition(
    mut req: ScanReq,
    partitions: &[PartitionRange],
    executor: &dyn PartitionExecutor,
) -> Result<ScanResp, DynamoError> {
    let start_idx = match &req.exclusive_start_key {
        Some(k) => {
            let pk = k
                .encode_partition_key()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            find_start_partition(partitions, &pk)
        }
        None => 0,
    };
    let total_limit = req.limit;
    let mut items = Vec::new();
    let mut scanned_count = 0usize;
    let mut last_key = None;
    let mut cursor = start_idx;

    while cursor < partitions.len() {
        let remaining = total_limit.saturating_sub(items.len());
        if remaining == 0 {
            break;
        }
        let tail = &partitions[cursor..];
        if req.filter.is_some() && tail.len() >= 2 {
            let chunk_len = tail.len().min(PARALLEL_FILTER_SCAN_CHUNK);
            let chunk = &tail[..chunk_len];
            let chunk_start_key = req.exclusive_start_key.take();
            let sub_results =
                scan_filtered_chunk(&req, chunk, remaining, chunk_start_key, executor)?;

            let mut stop = false;
            for (part, sub_res) in chunk.iter().zip(sub_results) {
                let rem_now = total_limit.saturating_sub(items.len());
                if rem_now == 0 {
                    stop = true;
                    break;
                }
                let mut sub = sub_res?;
                // If an earlier partition in this chunk already consumed part of `remaining`,
                // and this partition reached or exceeded `rem_now` (or hit its filter scan cap),
                // re-scan this single boundary partition with `limit = rem_now` so `Limit`,
                // `LastEvaluatedKey`, and `ScannedCount` match sequential semantics exactly.
                if rem_now < remaining
                    && (sub.items.len() >= rem_now || sub.last_evaluated_key.is_some())
                {
                    let mut trim_req = req.clone();
                    trim_req.limit = rem_now;
                    trim_req.exclusive_start_key = None;
                    sub = scan_single_partition(&trim_req, part.id, executor)?;
                }
                scanned_count = scanned_count.saturating_add(sub.scanned_count);
                items.extend(sub.items);
                if sub.last_evaluated_key.is_some() {
                    last_key = sub.last_evaluated_key;
                    stop = true;
                    break;
                }
            }
            cursor += chunk_len;
            if stop {
                break;
            }
        } else {
            req.limit = remaining;
            let sub = scan_single_partition(&req, partitions[cursor].id, executor)?;
            req.exclusive_start_key = None;
            scanned_count = scanned_count.saturating_add(sub.scanned_count);
            items.extend(sub.items);
            if sub.last_evaluated_key.is_some() {
                last_key = sub.last_evaluated_key;
                break;
            }
            cursor += 1;
        }
    }

    Ok(ScanResp {
        items,
        last_evaluated_key: last_key,
        scanned_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        replication::ReplicaGroupId,
        table::{
            AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq,
            GetItemResp, Item, KeyScalar, PartitionDirectorySnapshot, PartitionId,
            PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
            TableId, TableKey, TableMetricsSnapshot, TablePort, TableSchema, TransactWriteReq,
            TransactWriteResp, UpdateItemReq, UpdateItemResp,
        },
    };
    use model::{Error, Result as ModelResult};
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex},
    };

    #[derive(Clone, Debug, PartialEq)]
    struct RecordedScanCall {
        partition_id: PartitionId,
        limit: usize,
        exclusive_start_key: Option<TableKey>,
        filter: Option<FilterExpr>,
        projection_expr: Option<String>,
    }

    struct MockScanPort {
        partition_id: PartitionId,
        rows: Vec<(Vec<u8>, TableKey, Item)>,
        extra_scanned: usize,
        calls: Arc<Mutex<Vec<RecordedScanCall>>>,
    }

    impl MockScanPort {
        fn new(
            partition_id: PartitionId,
            pks: &[&str],
            extra_scanned: usize,
            calls: Arc<Mutex<Vec<RecordedScanCall>>>,
        ) -> Self {
            let rows = pks
                .iter()
                .map(|pk| {
                    let key = TableKey {
                        pk: KeyScalar::String((*pk).to_owned()),
                        sk: None,
                    };
                    let encoded = key.encode_composite_key().unwrap();
                    let mut item = Item::new();
                    item.insert("pk".to_owned(), AttributeValue::S((*pk).to_owned()));
                    (encoded, key, item)
                })
                .collect();
            Self {
                partition_id,
                rows,
                extra_scanned,
                calls,
            }
        }
    }

    impl TablePort for MockScanPort {
        fn put_item(&self, _req: &PutItemReq) -> ModelResult<PutItemResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn get_item(&self, _req: &GetItemReq) -> ModelResult<GetItemResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn update_item(&self, _req: &UpdateItemReq) -> ModelResult<UpdateItemResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn delete_item(&self, _req: &DeleteItemReq) -> ModelResult<DeleteItemResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn query(&self, _req: &QueryReq) -> ModelResult<QueryResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn scan(&self, req: &ScanReq) -> ModelResult<ScanResp> {
            self.calls.lock().unwrap().push(RecordedScanCall {
                partition_id: self.partition_id,
                limit: req.limit,
                exclusive_start_key: req.exclusive_start_key.clone(),
                filter: req.filter.clone(),
                projection_expr: req.projection_expr.clone(),
            });

            let start_bytes = req
                .exclusive_start_key
                .as_ref()
                .map(TableKey::encode_composite_key)
                .transpose()?;
            let matching: Vec<&(Vec<u8>, TableKey, Item)> = self
                .rows
                .iter()
                .filter(|(encoded, _, _)| {
                    start_bytes
                        .as_ref()
                        .is_none_or(|start| encoded.as_slice() > start.as_slice())
                })
                .collect();

            let take_count = matching.len().min(req.limit);
            let items: Vec<Item> = matching[..take_count]
                .iter()
                .map(|(_, _, item)| item.clone())
                .collect();
            let last_evaluated_key = if take_count < matching.len() && take_count > 0 {
                Some(matching[take_count - 1].1.clone())
            } else {
                None
            };
            let scanned_count = take_count.saturating_add(self.extra_scanned);
            Ok(ScanResp {
                items,
                last_evaluated_key,
                scanned_count,
            })
        }

        fn batch_get(&self, _req: &BatchGetReq) -> ModelResult<BatchGetResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn batch_write(&self, _req: &BatchWriteReq) -> ModelResult<BatchWriteResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn transact_write(&self, _req: &TransactWriteReq) -> ModelResult<TransactWriteResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn prepare_transact_item(
            &self,
            _req: &PrepareTransactReq,
        ) -> ModelResult<PrepareTransactResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn commit_transact(&self, _req: &CommitTransactReq) -> ModelResult<()> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn abort_transact(&self, _req: &AbortTransactReq) -> ModelResult<()> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn table_metrics(&self, table_id: TableId) -> ModelResult<TableMetricsSnapshot> {
            Ok(TableMetricsSnapshot {
                table_id,
                ..Default::default()
            })
        }
    }

    struct MockScanExecutor {
        ports: BTreeMap<PartitionId, Arc<MockScanPort>>,
    }

    impl PartitionExecutor for MockScanExecutor {
        fn resolve_schema(&self, _table_name: &str) -> Result<Arc<TableSchema>, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }

        fn resolve_schema_by_id(
            &self,
            _table_id: TableId,
        ) -> Result<Arc<TableSchema>, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }

        fn directory(
            &self,
            _table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }

        fn refresh_directory(
            &self,
            _table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }

        fn route_key(
            &self,
            _table_id: TableId,
            _pk_bytes: &[u8],
        ) -> Result<PartitionRange, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }

        fn port_for_partition(
            &self,
            _table_id: TableId,
            partition_id: PartitionId,
        ) -> Result<Arc<dyn TablePort>, DynamoError> {
            self.ports
                .get(&partition_id)
                .map(|p| Arc::clone(p) as Arc<dyn TablePort>)
                .ok_or_else(|| DynamoError::not_found("missing partition port"))
        }

        fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }
    }

    fn encode_pk(pk: &str) -> Vec<u8> {
        KeyScalar::String(pk.to_owned()).encode_order_key().unwrap()
    }

    fn make_range(id: u64, start_key: Vec<u8>, end_key: Option<Vec<u8>>) -> PartitionRange {
        PartitionRange {
            id: PartitionId(id),
            table_id: TableId(1),
            start_key,
            end_key,
            group_id: ReplicaGroupId([id as u8; 16]),
            epoch: 1,
        }
    }

    fn three_partitions() -> Vec<PartitionRange> {
        let split_m = encode_pk("m");
        let split_t = encode_pk("t");
        vec![
            make_range(1, Vec::new(), Some(split_m.clone())),
            make_range(2, split_m, Some(split_t.clone())),
            make_range(3, split_t, None),
        ]
    }

    fn sample_filter() -> FilterExpr {
        let mut names = BTreeMap::new();
        names.insert("#st".to_owned(), "status".to_owned());
        let mut values = BTreeMap::new();
        values.insert(":ok".to_owned(), AttributeValue::S("active".to_owned()));
        FilterExpr {
            expression: "#st = :ok".to_owned(),
            expr_attr_names: names,
            expr_attr_values: values,
        }
    }

    fn base_req(limit: usize, exclusive_start_key: Option<TableKey>) -> ScanReq {
        ScanReq {
            table_id: TableId(1),
            index_name: Some("gsi_status".to_owned()),
            filter: Some(sample_filter()),
            projection_expr: Some("pk, #st".to_owned()),
            consistent_read: true,
            segment: 0,
            total_segments: 1,
            limit,
            exclusive_start_key,
        }
    }

    fn unfiltered_req(limit: usize, exclusive_start_key: Option<TableKey>) -> ScanReq {
        ScanReq {
            filter: None,
            ..base_req(limit, exclusive_start_key)
        }
    }

    fn item_pks(resp: &ScanResp) -> Vec<&str> {
        resp.items
            .iter()
            .map(|it| match it.get("pk") {
                Some(AttributeValue::S(s)) => s.as_str(),
                other => panic!("unexpected pk attribute: {other:?}"),
            })
            .collect()
    }

    #[test]
    fn binary_search_selects_start_partition_across_boundaries() {
        let split_d = encode_pk("d");
        let split_m = encode_pk("m");
        let split_t = encode_pk("t");
        let partitions = vec![
            make_range(1, Vec::new(), Some(split_d.clone())),
            make_range(2, split_d, Some(split_m.clone())),
            make_range(3, split_m, Some(split_t.clone())),
            make_range(4, split_t, None),
        ];

        assert_eq!(find_start_partition(&partitions, &encode_pk("a")), 0);
        assert_eq!(find_start_partition(&partitions, &encode_pk("c")), 0);
        assert_eq!(find_start_partition(&partitions, &encode_pk("d")), 1);
        assert_eq!(find_start_partition(&partitions, &encode_pk("h")), 1);
        assert_eq!(find_start_partition(&partitions, &encode_pk("m")), 2);
        assert_eq!(find_start_partition(&partitions, &encode_pk("p")), 2);
        assert_eq!(find_start_partition(&partitions, &encode_pk("t")), 3);
        assert_eq!(find_start_partition(&partitions, &encode_pk("z")), 3);

        // Edge cases: empty slice and out-of-range / gapped slices fall back to 0.
        assert_eq!(find_start_partition(&[], &encode_pk("a")), 0);
        let gapped = vec![
            make_range(1, encode_pk("b"), Some(encode_pk("d"))),
            make_range(2, encode_pk("m"), None),
        ];
        assert_eq!(find_start_partition(&gapped, &encode_pk("a")), 0);
        assert_eq!(find_start_partition(&gapped, &encode_pk("f")), 0);
        assert_eq!(find_start_partition(&gapped, &encode_pk("m")), 1);
    }

    #[test]
    fn scan_multi_partition_empty_middle_and_last_start_key_cursor_advancement() {
        let partitions = three_partitions();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut ports = BTreeMap::new();
        ports.insert(
            PartitionId(1),
            Arc::new(MockScanPort::new(
                PartitionId(1),
                &["a", "b"],
                1,
                Arc::clone(&calls),
            )),
        );
        ports.insert(
            PartitionId(2),
            Arc::new(MockScanPort::new(
                PartitionId(2),
                &["m", "n", "o"],
                2,
                Arc::clone(&calls),
            )),
        );
        ports.insert(
            PartitionId(3),
            Arc::new(MockScanPort::new(
                PartitionId(3),
                &["t", "u"],
                0,
                Arc::clone(&calls),
            )),
        );
        let executor = MockScanExecutor { ports };

        // 1) Empty ExclusiveStartKey stops on p2 with LastEvaluatedKey and preserves projection.
        // Unfiltered path runs sequentially; filtered path produces the exact same output.
        let resp = scan_multi_partition(unfiltered_req(4, None), &partitions, &executor).unwrap();
        assert_eq!(item_pks(&resp), vec!["a", "b", "m", "n"]);
        assert_eq!(resp.scanned_count, 7);
        assert_eq!(
            resp.last_evaluated_key,
            Some(TableKey {
                pk: KeyScalar::String("n".to_owned()),
                sk: None,
            })
        );
        {
            let recorded = calls.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            assert_eq!(recorded[0].partition_id, PartitionId(1));
            assert_eq!(recorded[0].limit, 4);
            assert_eq!(recorded[0].exclusive_start_key, None);
            assert_eq!(recorded[0].filter, None);
            assert_eq!(recorded[0].projection_expr.as_deref(), Some("pk, #st"));

            assert_eq!(recorded[1].partition_id, PartitionId(2));
            assert_eq!(recorded[1].limit, 2);
            assert_eq!(recorded[1].exclusive_start_key, None);
            assert_eq!(recorded[1].filter, None);
            assert_eq!(recorded[1].projection_expr.as_deref(), Some("pk, #st"));
        }
        calls.lock().unwrap().clear();
        let filtered_resp =
            scan_multi_partition(base_req(4, None), &partitions, &executor).unwrap();
        assert_eq!(filtered_resp.items, resp.items);
        assert_eq!(filtered_resp.scanned_count, resp.scanned_count);
        assert_eq!(filtered_resp.last_evaluated_key, resp.last_evaluated_key);

        // 2) Middle-partition ExclusiveStartKey skips p1, passes key only to p2, clears it for p3.
        calls.lock().unwrap().clear();
        let mid_key = TableKey {
            pk: KeyScalar::String("n".to_owned()),
            sk: None,
        };
        let resp = scan_multi_partition(
            unfiltered_req(10, Some(mid_key.clone())),
            &partitions,
            &executor,
        )
        .unwrap();
        assert_eq!(item_pks(&resp), vec!["o", "t", "u"]);
        assert_eq!(resp.scanned_count, 5);
        assert_eq!(resp.last_evaluated_key, None);
        {
            let recorded = calls.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            assert_eq!(recorded[0].partition_id, PartitionId(2));
            assert_eq!(recorded[0].limit, 10);
            assert_eq!(recorded[0].exclusive_start_key, Some(mid_key.clone()));
            assert_eq!(recorded[1].partition_id, PartitionId(3));
            assert_eq!(recorded[1].limit, 9);
            assert_eq!(recorded[1].exclusive_start_key, None);
        }
        calls.lock().unwrap().clear();
        let filtered_resp =
            scan_multi_partition(base_req(10, Some(mid_key)), &partitions, &executor).unwrap();
        assert_eq!(filtered_resp.items, resp.items);
        assert_eq!(filtered_resp.scanned_count, resp.scanned_count);
        assert_eq!(filtered_resp.last_evaluated_key, resp.last_evaluated_key);

        // 3) Last-partition ExclusiveStartKey starts directly at p3 (single partition, preserves filter).
        calls.lock().unwrap().clear();
        let last_start = TableKey {
            pk: KeyScalar::String("t".to_owned()),
            sk: None,
        };
        let resp = scan_multi_partition(
            base_req(5, Some(last_start.clone())),
            &partitions,
            &executor,
        )
        .unwrap();
        assert_eq!(item_pks(&resp), vec!["u"]);
        assert_eq!(resp.scanned_count, 1);
        assert_eq!(resp.last_evaluated_key, None);
        {
            let recorded = calls.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].partition_id, PartitionId(3));
            assert_eq!(recorded[0].limit, 5);
            assert_eq!(recorded[0].exclusive_start_key, Some(last_start));
            assert_eq!(recorded[0].filter, Some(sample_filter()));
        }
    }

    #[test]
    fn scan_multi_partition_exact_limit_decrements_and_stops_across_partitions() {
        let partitions = three_partitions();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut ports = BTreeMap::new();
        ports.insert(
            PartitionId(1),
            Arc::new(MockScanPort::new(
                PartitionId(1),
                &["a", "b"],
                0,
                Arc::clone(&calls),
            )),
        );
        ports.insert(
            PartitionId(2),
            Arc::new(MockScanPort::new(
                PartitionId(2),
                &["m", "n"],
                0,
                Arc::clone(&calls),
            )),
        );
        ports.insert(
            PartitionId(3),
            Arc::new(MockScanPort::new(
                PartitionId(3),
                &["t", "u"],
                0,
                Arc::clone(&calls),
            )),
        );
        let executor = MockScanExecutor { ports };

        // Limit == 4 matches p1 (2) + p2 (2) with last_evaluated_key = None from p2;
        // sequential unfiltered loop stops before touching p3, and filtered parallel matches output.
        let resp = scan_multi_partition(unfiltered_req(4, None), &partitions, &executor).unwrap();
        assert_eq!(item_pks(&resp), vec!["a", "b", "m", "n"]);
        assert_eq!(resp.last_evaluated_key, None);
        assert_eq!(resp.scanned_count, 4);
        {
            let recorded = calls.lock().unwrap();
            let limits: Vec<(PartitionId, usize)> =
                recorded.iter().map(|c| (c.partition_id, c.limit)).collect();
            assert_eq!(limits, vec![(PartitionId(1), 4), (PartitionId(2), 2)]);
        }
        calls.lock().unwrap().clear();
        let filtered_resp =
            scan_multi_partition(base_req(4, None), &partitions, &executor).unwrap();
        assert_eq!(filtered_resp.items, resp.items);
        assert_eq!(filtered_resp.last_evaluated_key, resp.last_evaluated_key);
        assert_eq!(filtered_resp.scanned_count, resp.scanned_count);

        // Empty p1 (with filtered scanned_count) preserves full limit for p2, then stops on p3.
        calls.lock().unwrap().clear();
        let mut ports_empty_p1 = BTreeMap::new();
        ports_empty_p1.insert(
            PartitionId(1),
            Arc::new(MockScanPort::new(
                PartitionId(1),
                &[],
                3,
                Arc::clone(&calls),
            )),
        );
        ports_empty_p1.insert(
            PartitionId(2),
            Arc::new(MockScanPort::new(
                PartitionId(2),
                &["m", "n"],
                0,
                Arc::clone(&calls),
            )),
        );
        ports_empty_p1.insert(
            PartitionId(3),
            Arc::new(MockScanPort::new(
                PartitionId(3),
                &["t", "u"],
                0,
                Arc::clone(&calls),
            )),
        );
        let executor_empty_p1 = MockScanExecutor {
            ports: ports_empty_p1,
        };
        let resp =
            scan_multi_partition(unfiltered_req(3, None), &partitions, &executor_empty_p1).unwrap();
        assert_eq!(item_pks(&resp), vec!["m", "n", "t"]);
        assert_eq!(resp.scanned_count, 6);
        assert_eq!(
            resp.last_evaluated_key,
            Some(TableKey {
                pk: KeyScalar::String("t".to_owned()),
                sk: None,
            })
        );
        {
            let recorded = calls.lock().unwrap();
            let limits: Vec<(PartitionId, usize)> =
                recorded.iter().map(|c| (c.partition_id, c.limit)).collect();
            assert_eq!(
                limits,
                vec![
                    (PartitionId(1), 3),
                    (PartitionId(2), 3),
                    (PartitionId(3), 1),
                ]
            );
        }
        calls.lock().unwrap().clear();
        let filtered_resp =
            scan_multi_partition(base_req(3, None), &partitions, &executor_empty_p1).unwrap();
        assert_eq!(filtered_resp.items, resp.items);
        assert_eq!(filtered_resp.last_evaluated_key, resp.last_evaluated_key);
        assert_eq!(filtered_resp.scanned_count, resp.scanned_count);

        // Zero limit makes zero partition calls.
        calls.lock().unwrap().clear();
        let resp = scan_multi_partition(base_req(0, None), &partitions, &executor).unwrap();
        assert!(resp.items.is_empty());
        assert_eq!(resp.scanned_count, 0);
        assert_eq!(resp.last_evaluated_key, None);
        assert!(calls.lock().unwrap().is_empty());
    }

    struct ConcurrentProbePort {
        inner: MockScanPort,
        in_flight: Arc<std::sync::atomic::AtomicUsize>,
        peak_in_flight: Arc<std::sync::atomic::AtomicUsize>,
        chunk1_barrier: Option<Arc<std::sync::Barrier>>,
        barrier_once: std::sync::atomic::AtomicBool,
        fail_with_error: bool,
    }

    impl TablePort for ConcurrentProbePort {
        fn put_item(&self, _req: &PutItemReq) -> ModelResult<PutItemResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn get_item(&self, _req: &GetItemReq) -> ModelResult<GetItemResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn update_item(&self, _req: &UpdateItemReq) -> ModelResult<UpdateItemResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn delete_item(&self, _req: &DeleteItemReq) -> ModelResult<DeleteItemResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn query(&self, _req: &QueryReq) -> ModelResult<QueryResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn scan(&self, req: &ScanReq) -> ModelResult<ScanResp> {
            use std::sync::atomic::Ordering;
            let cur = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
            self.peak_in_flight.fetch_max(cur, Ordering::AcqRel);
            if let Some(bar) = &self.chunk1_barrier
                && self.barrier_once.swap(false, Ordering::AcqRel)
            {
                bar.wait();
            }
            let res = if self.fail_with_error {
                Err(Error::Conflict("injected partition scan failure".into()))
            } else {
                self.inner.scan(req)
            };
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            res
        }

        fn batch_get(&self, _req: &BatchGetReq) -> ModelResult<BatchGetResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn batch_write(&self, _req: &BatchWriteReq) -> ModelResult<BatchWriteResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn transact_write(&self, _req: &TransactWriteReq) -> ModelResult<TransactWriteResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn prepare_transact_item(
            &self,
            _req: &PrepareTransactReq,
        ) -> ModelResult<PrepareTransactResp> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn commit_transact(&self, _req: &CommitTransactReq) -> ModelResult<()> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn abort_transact(&self, _req: &AbortTransactReq) -> ModelResult<()> {
            Err(Error::InvalidArgument("unused in scan tests"))
        }

        fn table_metrics(&self, table_id: TableId) -> ModelResult<TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

    struct ProbeScanExecutor {
        ports: BTreeMap<PartitionId, Arc<ConcurrentProbePort>>,
    }

    impl PartitionExecutor for ProbeScanExecutor {
        fn resolve_schema(&self, _table_name: &str) -> Result<Arc<TableSchema>, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }

        fn resolve_schema_by_id(
            &self,
            _table_id: TableId,
        ) -> Result<Arc<TableSchema>, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }

        fn directory(
            &self,
            _table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }

        fn refresh_directory(
            &self,
            _table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }

        fn route_key(
            &self,
            _table_id: TableId,
            _pk_bytes: &[u8],
        ) -> Result<PartitionRange, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }

        fn port_for_partition(
            &self,
            _table_id: TableId,
            partition_id: PartitionId,
        ) -> Result<Arc<dyn TablePort>, DynamoError> {
            self.ports
                .get(&partition_id)
                .map(|p| Arc::clone(p) as Arc<dyn TablePort>)
                .ok_or_else(|| DynamoError::not_found("missing partition port"))
        }

        fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
            Err(DynamoError::not_found("unused in scan tests"))
        }
    }

    fn six_partitions() -> Vec<PartitionRange> {
        let splits = ["c", "f", "i", "l", "o"].map(encode_pk);
        vec![
            make_range(1, Vec::new(), Some(splits[0].clone())),
            make_range(2, splits[0].clone(), Some(splits[1].clone())),
            make_range(3, splits[1].clone(), Some(splits[2].clone())),
            make_range(4, splits[2].clone(), Some(splits[3].clone())),
            make_range(5, splits[3].clone(), Some(splits[4].clone())),
            make_range(6, splits[4].clone(), None),
        ]
    }

    #[test]
    fn scan_multi_partition_parallel_filtered_chunks_bounded_at_four_and_deterministic() {
        let partitions = six_partitions();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak_in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let chunk1_barrier = Arc::new(std::sync::Barrier::new(4));

        let rows_per_part: [(&[&str], usize); 6] = [
            (&["a"], 2),
            (&[], 4),
            (&["g"], 3),
            (&["j"], 1),
            (&["m", "n"], 2),
            (&["p"], 1),
        ];
        let mut ports = BTreeMap::new();
        for (idx, (pks, extra)) in rows_per_part.iter().enumerate() {
            let pid = PartitionId((idx + 1) as u64);
            ports.insert(
                pid,
                Arc::new(ConcurrentProbePort {
                    inner: MockScanPort::new(pid, pks, *extra, Arc::clone(&calls)),
                    in_flight: Arc::clone(&in_flight),
                    peak_in_flight: Arc::clone(&peak_in_flight),
                    chunk1_barrier: if idx < 4 {
                        Some(Arc::clone(&chunk1_barrier))
                    } else {
                        None
                    },
                    barrier_once: std::sync::atomic::AtomicBool::new(idx < 4),
                    fail_with_error: false,
                }),
            );
        }
        let executor = ProbeScanExecutor { ports };

        // Limit=4 spans chunk 1 (4 partitions in parallel -> 3 items) and chunk 2 (2 partitions -> 1 item).
        let resp = scan_multi_partition(base_req(4, None), &partitions, &executor).unwrap();
        assert_eq!(item_pks(&resp), vec!["a", "g", "j", "m"]);
        assert_eq!(resp.scanned_count, 16); // (1+2) + 4 + (1+3) + (1+1) + (1+2) = 16
        assert_eq!(
            resp.last_evaluated_key,
            Some(TableKey {
                pk: KeyScalar::String("m".to_owned()),
                sk: None,
            })
        );
        assert_eq!(
            peak_in_flight.load(std::sync::atomic::Ordering::Acquire),
            4,
            "chunk 1 must execute 4 partitions concurrently without exceeding 4"
        );

        // When chunk 1 alone satisfies limit=2, chunk 2 (p5, p6) must not be touched at all.
        calls.lock().unwrap().clear();
        peak_in_flight.store(0, std::sync::atomic::Ordering::Release);
        let resp_chunk1_only =
            scan_multi_partition(base_req(2, None), &partitions, &executor).unwrap();
        assert_eq!(item_pks(&resp_chunk1_only), vec!["a", "g"]);
        assert_eq!(resp_chunk1_only.scanned_count, 11); // p1(1+2) + p2(4) + p3(1+3) = 11
        assert_eq!(resp_chunk1_only.last_evaluated_key, None);
        let touched_p5_or_p6 = calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.partition_id == PartitionId(5) || c.partition_id == PartitionId(6));
        assert!(!touched_p5_or_p6);
    }

    #[test]
    fn scan_multi_partition_parallel_filtered_matches_sequential_across_cursors_and_limits() {
        let partitions = six_partitions();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let specs: [(&[&str], usize); 6] = [
            (&["a", "b"], 1),
            (&[], 5),
            (&["g", "h"], 2),
            (&["j"], 0),
            (&["m", "n", "o"], 3),
            (&["p", "q"], 1),
        ];
        let mut ports = BTreeMap::new();
        for (idx, (pks, extra)) in specs.iter().enumerate() {
            let pid = PartitionId((idx + 1) as u64);
            ports.insert(
                pid,
                Arc::new(MockScanPort::new(pid, pks, *extra, Arc::clone(&calls))),
            );
        }
        let executor = MockScanExecutor { ports };

        let start_keys = [
            None,
            Some(TableKey {
                pk: KeyScalar::String("a".to_owned()),
                sk: None,
            }),
            Some(TableKey {
                pk: KeyScalar::String("g".to_owned()),
                sk: None,
            }),
            Some(TableKey {
                pk: KeyScalar::String("m".to_owned()),
                sk: None,
            }),
        ];

        for start in start_keys {
            for limit in 0..=12 {
                let seq = scan_multi_partition(
                    unfiltered_req(limit, start.clone()),
                    &partitions,
                    &executor,
                )
                .unwrap();
                let par =
                    scan_multi_partition(base_req(limit, start.clone()), &partitions, &executor)
                        .unwrap();
                assert_eq!(
                    par.items, seq.items,
                    "items mismatch for limit={limit}, start={start:?}"
                );
                assert_eq!(
                    par.last_evaluated_key, seq.last_evaluated_key,
                    "LEK mismatch for limit={limit}, start={start:?}"
                );
                assert_eq!(
                    par.scanned_count, seq.scanned_count,
                    "scanned_count mismatch for limit={limit}, start={start:?}"
                );
            }
        }
    }

    #[test]
    fn scan_multi_partition_parallel_filtered_error_respects_partition_order() {
        let partitions = three_partitions();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let mut ports = BTreeMap::new();
        ports.insert(
            PartitionId(1),
            Arc::new(ConcurrentProbePort {
                inner: MockScanPort::new(PartitionId(1), &["a", "b", "c"], 0, Arc::clone(&calls)),
                in_flight: Arc::clone(&in_flight),
                peak_in_flight: Arc::clone(&peak),
                chunk1_barrier: None,
                barrier_once: std::sync::atomic::AtomicBool::new(false),
                fail_with_error: false,
            }),
        );
        ports.insert(
            PartitionId(2),
            Arc::new(ConcurrentProbePort {
                inner: MockScanPort::new(PartitionId(2), &["m"], 0, Arc::clone(&calls)),
                in_flight: Arc::clone(&in_flight),
                peak_in_flight: Arc::clone(&peak),
                chunk1_barrier: None,
                barrier_once: std::sync::atomic::AtomicBool::new(false),
                fail_with_error: true,
            }),
        );
        ports.insert(
            PartitionId(3),
            Arc::new(ConcurrentProbePort {
                inner: MockScanPort::new(PartitionId(3), &["t"], 0, Arc::clone(&calls)),
                in_flight: Arc::clone(&in_flight),
                peak_in_flight: Arc::clone(&peak),
                chunk1_barrier: None,
                barrier_once: std::sync::atomic::AtomicBool::new(false),
                fail_with_error: false,
            }),
        );
        let executor = ProbeScanExecutor { ports };

        // Limit=2 is satisfied by p1 (with LEK="b"), so p2's error is ignored just like sequential.
        let ok_resp = scan_multi_partition(base_req(2, None), &partitions, &executor).unwrap();
        assert_eq!(item_pks(&ok_resp), vec!["a", "b"]);
        assert_eq!(
            ok_resp.last_evaluated_key,
            Some(TableKey {
                pk: KeyScalar::String("b".to_owned()),
                sk: None,
            })
        );

        // Limit=5 needs p2, so p2's error is propagated deterministically.
        let err = scan_multi_partition(base_req(5, None), &partitions, &executor).unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::ConditionalCheckFailedException);
    }
}
