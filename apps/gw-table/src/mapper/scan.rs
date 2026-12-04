//! `Scan` mapper (single- and multi-partition) for DynamoDB JSON 1.0.

use super::{as_obj, opt_str, require_table_name};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    dynamo::{decode_attr_names, decode_attr_values, decode_key, encode_item, encode_key},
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
            expr_attr_names: names.clone(),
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
        expr_attr_names: names,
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
#[allow(clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::test_support::{
        MapCluster, TestTablePort, encode_pk, impl_table_port, make_range, split_dir,
    };
    use contracts::table::{AttributeValue, Item, KeyScalar, PartitionId, TableId, TableKey};
    use model::{Error, Result as ModelResult};
    use std::{
        collections::BTreeMap,
        sync::{
            Arc, Barrier, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    type ScanLog = Arc<Mutex<Vec<(PartitionId, usize, Option<TableKey>)>>>;

    struct MockScan {
        pid: PartitionId,
        rows: Vec<(Vec<u8>, TableKey, Item)>,
        extra: usize,
        calls: ScanLog,
        probe: Option<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
        bar: Option<(Arc<Barrier>, AtomicBool)>,
        fail: bool,
    }
    impl MockScan {
        fn new(pid: PartitionId, pks: &[&str], extra: usize, calls: ScanLog) -> Self {
            let rows = pks
                .iter()
                .map(|pk| {
                    let k = TableKey {
                        pk: KeyScalar::String((*pk).into()),
                        sk: None,
                    };
                    (
                        k.encode_composite_key().unwrap(),
                        k,
                        BTreeMap::from([("pk".into(), AttributeValue::S((*pk).into()))]),
                    )
                })
                .collect();
            Self {
                pid,
                rows,
                extra,
                calls,
                probe: None,
                bar: None,
                fail: false,
            }
        }
    }
    impl TestTablePort for MockScan {
        fn scan(&self, req: &ScanReq) -> ModelResult<ScanResp> {
            if let Some((c, p)) = &self.probe {
                p.fetch_max(c.fetch_add(1, Ordering::AcqRel) + 1, Ordering::AcqRel);
            }
            if let Some((b, once)) = &self.bar
                && once.swap(false, Ordering::AcqRel)
            {
                b.wait();
            }
            let res = if self.fail {
                Err(Error::from(contracts::table::TableConflict::Condition(
                    contracts::table::ConditionCheck::Put,
                )))
            } else {
                self.calls.lock().unwrap().push((
                    self.pid,
                    req.limit,
                    req.exclusive_start_key.clone(),
                ));
                let sb = req
                    .exclusive_start_key
                    .as_ref()
                    .map(TableKey::encode_composite_key)
                    .transpose()?;
                let m: Vec<_> = self
                    .rows
                    .iter()
                    .filter(|(e, _, _)| sb.as_ref().is_none_or(|s| e.as_slice() > s.as_slice()))
                    .collect();
                let take = m.len().min(req.limit);
                Ok(ScanResp {
                    items: m[..take].iter().map(|(_, _, it)| it.clone()).collect(),
                    last_evaluated_key: (take < m.len() && take > 0).then(|| m[take - 1].1.clone()),
                    scanned_count: take.saturating_add(self.extra),
                })
            };
            if let Some((c, _)) = &self.probe {
                c.fetch_sub(1, Ordering::AcqRel);
            }
            res
        }
    }
    impl_table_port!(MockScan);

    fn pk_key(pk: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        }
    }
    fn sreq(limit: usize, exclusive_start_key: Option<TableKey>, filtered: bool) -> ScanReq {
        ScanReq {
            table_id: TableId(1),
            index_name: Some("gsi_status".into()),
            filter: filtered.then(|| FilterExpr {
                expression: "#st = :ok".into(),
                expr_attr_names: BTreeMap::from([("#st".into(), "status".into())]),
                expr_attr_values: BTreeMap::from([(
                    ":ok".into(),
                    AttributeValue::S("active".into()),
                )]),
            }),
            projection_expr: Some("pk, #st".into()),
            expr_attr_names: BTreeMap::from([("#st".into(), "status".into())]),
            consistent_read: true,
            segment: 0,
            total_segments: 1,
            limit,
            exclusive_start_key,
        }
    }
    fn pks(r: &ScanResp) -> Vec<&str> {
        r.items
            .iter()
            .map(|it| match &it["pk"] {
                AttributeValue::S(s) => s.as_str(),
                _ => panic!(),
            })
            .collect()
    }
    fn mk_exec(specs: &[(&[&str], usize)], calls: &ScanLog) -> Arc<MapCluster<MockScan>> {
        let ports = specs
            .iter()
            .enumerate()
            .map(|(i, (p, e))| {
                let pid = PartitionId((i + 1) as u64);
                (pid, Arc::new(MockScan::new(pid, p, *e, Arc::clone(calls))))
            })
            .collect();
        MapCluster::with_ports(None, None, ports)
    }

    #[test]
    fn scan_routing_cursors_limits_and_parallel_filtered_parity() {
        let parts4 = split_dir(TableId(1), 1, &["d", "m", "t"]).partitions;
        for (k, exp) in [("a", 0), ("d", 1), ("m", 2), ("t", 3), ("z", 3)] {
            assert_eq!(find_start_partition(&parts4, &encode_pk(k)), exp);
        }
        assert_eq!(find_start_partition(&[], &encode_pk("a")), 0);
        let gapped = vec![
            make_range(1, TableId(1), encode_pk("b"), Some(encode_pk("d")), 1),
            make_range(2, TableId(1), encode_pk("m"), None, 1),
        ];
        assert_eq!(
            (
                find_start_partition(&gapped, &encode_pk("f")),
                find_start_partition(&gapped, &encode_pk("m"))
            ),
            (0, 1)
        );

        let parts = split_dir(TableId(1), 1, &["m", "t"]).partitions;
        let calls = Arc::new(Mutex::new(vec![]));
        let exec = mk_exec(
            &[(&["a", "b"], 1), (&["m", "n", "o"], 2), (&["t", "u"], 0)],
            &calls,
        );

        let r1 = scan_multi_partition(sreq(4, None, false), &parts, exec.as_ref()).unwrap();
        assert_eq!(
            (pks(&r1), r1.scanned_count, &r1.last_evaluated_key),
            (vec!["a", "b", "m", "n"], 7, &Some(pk_key("n")))
        );
        assert_eq!(
            calls
                .lock()
                .unwrap()
                .iter()
                .map(|c| (c.0, c.1))
                .collect::<Vec<_>>(),
            vec![(PartitionId(1), 4), (PartitionId(2), 2)]
        );

        calls.lock().unwrap().clear();
        let mid = pk_key("n");
        let r2 = scan_multi_partition(sreq(10, Some(mid.clone()), false), &parts, exec.as_ref())
            .unwrap();
        assert_eq!(
            (pks(&r2), r2.scanned_count, &r2.last_evaluated_key),
            (vec!["o", "t", "u"], 5, &None)
        );
        assert_eq!(calls.lock().unwrap()[0], (PartitionId(2), 10, Some(mid)));

        calls.lock().unwrap().clear();
        let zero = scan_multi_partition(sreq(0, None, true), &parts, exec.as_ref()).unwrap();
        assert!(
            zero.items.is_empty() && zero.scanned_count == 0 && calls.lock().unwrap().is_empty()
        );

        let parts6 = split_dir(TableId(1), 1, &["c", "f", "i", "l", "o"]).partitions;
        let exec6 = mk_exec(
            &[
                (&["a", "b"], 1),
                (&[], 5),
                (&["g", "h"], 2),
                (&["j"], 0),
                (&["m", "n", "o"], 3),
                (&["p", "q"], 1),
            ],
            &calls,
        );
        for start in [
            None,
            Some(pk_key("a")),
            Some(pk_key("g")),
            Some(pk_key("m")),
        ] {
            for lim in 0..=10 {
                let s =
                    scan_multi_partition(sreq(lim, start.clone(), false), &parts6, exec6.as_ref())
                        .unwrap();
                let p =
                    scan_multi_partition(sreq(lim, start.clone(), true), &parts6, exec6.as_ref())
                        .unwrap();
                assert_eq!(
                    (p.items, p.last_evaluated_key, p.scanned_count),
                    (s.items, s.last_evaluated_key, s.scanned_count)
                );
            }
        }
    }

    #[test]
    fn scan_parallel_filtered_chunk_bound_and_error_order() {
        let parts = split_dir(TableId(1), 1, &["c", "f", "i", "l", "o"]).partitions;
        let calls = Arc::new(Mutex::new(vec![]));
        let (cur, peak, bar) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Barrier::new(4)),
        );
        let specs: [(&[&str], usize); 6] = [
            (&["a"], 2),
            (&[], 4),
            (&["g"], 3),
            (&["j"], 1),
            (&["m", "n"], 2),
            (&["p"], 1),
        ];
        let ports = specs
            .iter()
            .enumerate()
            .map(|(i, (ps, ex))| {
                let pid = PartitionId((i + 1) as u64);
                let mut m = MockScan::new(pid, ps, *ex, Arc::clone(&calls));
                m.probe = Some((Arc::clone(&cur), Arc::clone(&peak)));
                m.bar = (i < 4).then(|| (Arc::clone(&bar), AtomicBool::new(true)));
                (pid, Arc::new(m))
            })
            .collect();
        let exec = MapCluster::with_ports(None, None, ports);

        let r = scan_multi_partition(sreq(4, None, true), &parts, exec.as_ref()).unwrap();
        assert_eq!(
            (
                pks(&r),
                r.scanned_count,
                &r.last_evaluated_key,
                peak.load(Ordering::Acquire)
            ),
            (vec!["a", "g", "j", "m"], 16, &Some(pk_key("m")), 4)
        );

        calls.lock().unwrap().clear();
        let r2 = scan_multi_partition(sreq(2, None, true), &parts, exec.as_ref()).unwrap();
        assert_eq!((pks(&r2), r2.scanned_count), (vec!["a", "g"], 11));
        assert!(
            !calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.0 == PartitionId(5) || c.0 == PartitionId(6))
        );

        let parts3 = split_dir(TableId(1), 1, &["m", "t"]).partitions;
        let eports = [
            (1, &["a", "b", "c"][..], false),
            (2, &["m"][..], true),
            (3, &["t"][..], false),
        ]
        .into_iter()
        .map(|(id, ps, fail)| {
            let pid = PartitionId(id);
            let mut m = MockScan::new(pid, ps, 0, Arc::clone(&calls));
            m.fail = fail;
            (pid, Arc::new(m))
        })
        .collect();
        let eexec = MapCluster::with_ports(None, None, eports);
        let ok = scan_multi_partition(sreq(2, None, true), &parts3, eexec.as_ref()).unwrap();
        assert_eq!(
            (pks(&ok), &ok.last_evaluated_key),
            (vec!["a", "b"], &Some(pk_key("b")))
        );
        assert_eq!(
            scan_multi_partition(sreq(5, None, true), &parts3, eexec.as_ref())
                .unwrap_err()
                .code,
            DynamoErrorCode::ConditionalCheckFailedException
        );
    }

    #[test]
    fn dynamo_query_and_scan_forward_standalone_projection_expr_attr_names() {
        struct CapturePort {
            last_query: Mutex<Option<contracts::table::QueryReq>>,
            last_scan: Mutex<Option<ScanReq>>,
        }
        impl TestTablePort for CapturePort {
            fn query(
                &self,
                req: &contracts::table::QueryReq,
            ) -> ModelResult<contracts::table::QueryResp> {
                *self.last_query.lock().unwrap() = Some(req.clone());
                Ok(contracts::table::QueryResp {
                    items: vec![],
                    last_evaluated_key: None,
                    scanned_count: 0,
                })
            }
            fn scan(&self, req: &ScanReq) -> ModelResult<ScanResp> {
                *self.last_scan.lock().unwrap() = Some(req.clone());
                Ok(ScanResp {
                    items: vec![],
                    last_evaluated_key: None,
                    scanned_count: 0,
                })
            }
        }
        impl_table_port!(CapturePort);

        let port = Arc::new(CapturePort {
            last_query: Mutex::new(None),
            last_scan: Mutex::new(None),
        });
        let schema = crate::test_support::make_schema(1, "docs", false, 0, 0);
        let dir = split_dir(TableId(1), 1, &[]);
        let exec = MapCluster::with_ports(
            Some(schema),
            Some(dir),
            BTreeMap::from([(PartitionId(1), Arc::clone(&port))]),
        );
        let adm = crate::test_support::test_adm();

        let q_body = serde_json::json!({
            "TableName": "docs",
            "KeyConditionExpression": "pk = :pk",
            "ProjectionExpression": "#st, #n",
            "ExpressionAttributeNames": {"#st": "status", "#n": "name"},
            "ExpressionAttributeValues": {":pk": {"S": "u1"}}
        });
        crate::mapper::item::handle_query(&q_body, exec.as_ref(), &adm).unwrap();
        let captured_q = port.last_query.lock().unwrap().take().unwrap();
        assert_eq!(captured_q.filter, None);
        assert_eq!(captured_q.projection_expr.as_deref(), Some("#st, #n"));
        assert_eq!(
            captured_q.expr_attr_names,
            BTreeMap::from([
                ("#st".into(), "status".into()),
                ("#n".into(), "name".into()),
            ])
        );

        let s_body = serde_json::json!({
            "TableName": "docs",
            "ProjectionExpression": "#st, #n",
            "ExpressionAttributeNames": {"#st": "status", "#n": "name"}
        });
        handle_scan(&s_body, exec.as_ref(), &adm).unwrap();
        let captured_s = port.last_scan.lock().unwrap().take().unwrap();
        assert_eq!(captured_s.filter, None);
        assert_eq!(captured_s.projection_expr.as_deref(), Some("#st, #n"));
        assert_eq!(
            captured_s.expr_attr_names,
            BTreeMap::from([
                ("#st".into(), "status".into()),
                ("#n".into(), "name".into()),
            ])
        );
    }
}
