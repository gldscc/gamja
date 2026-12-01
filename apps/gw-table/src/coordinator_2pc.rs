//! Multi-partition Two-Phase Commit (2PC) coordinator for `TransactWriteItems`.

use crate::{
    error::{CancellationReason, DynamoError, DynamoErrorCode, DynamoErrorMapper},
    gateway::gateway_backend::{ShardedClockCache, is_partition_retryable_error},
};
use contracts::table::{
    AbortTransactReq, CommitTransactReq, PartitionDirectorySnapshot, PartitionId, PartitionRange,
    PrepareTransactReq, TableId, TableKey, TablePort, TableSchema, TransactId, TransactWriteAction,
    TransactWriteReq, TransactWriteResp,
};
use model::{Result, time::unix_now_ms};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const MAX_TOKEN_CACHE: usize = 4096;

/// Abstraction over live `PooledTableClient` / `AgentPool` and mock unit-test `TablePort`s.
pub trait PartitionExecutor: Send + Sync {
    fn resolve_schema(
        &self,
        table_name: &str,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError>;
    fn resolve_schema_by_id(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError>;
    fn directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError>;
    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError>;
    fn route_key(
        &self,
        table_id: TableId,
        pk_bytes: &[u8],
    ) -> std::result::Result<PartitionRange, DynamoError>;
    fn port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TablePort>, DynamoError>;
    fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError>;
    fn branch_port(&self) -> Option<&dyn crate::branch::TableBranchPort> {
        None
    }
}

#[derive(Clone)]
struct CachedTokenOutcome {
    digest: [u8; 32],
    resp: TransactWriteResp,
}

/// Stateless 2PC coordinator using `TablePort::{prepare_transact_item, commit_transact, abort_transact}`.
pub struct TransactCoordinator {
    executor: Arc<dyn PartitionExecutor>,
    next_seq: AtomicU64,
    token_cache: ShardedClockCache<String, CachedTokenOutcome>,
}

struct ResolvedAction {
    index: usize,
    table_id: TableId,
    partition_id: PartitionId,
    port: Arc<dyn TablePort>,
}

struct PreparedEntry {
    tx_id: TransactId,
    partition_id: PartitionId,
    port: Arc<dyn TablePort>,
}

enum PrepareSlot {
    Prepared(PreparedEntry),
    Canceled {
        index: usize,
        code: &'static str,
        message: String,
    },
    PartitionMoved(TableId),
    Panicked,
}

impl TransactCoordinator {
    pub fn new(executor: Arc<dyn PartitionExecutor>) -> Self {
        Self {
            executor,
            next_seq: AtomicU64::new(1),
            token_cache: ShardedClockCache::new(MAX_TOKEN_CACHE),
        }
    }

    pub fn execute(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<TransactWriteResp, DynamoError> {
        req.validate()
            .map_err(|e| DynamoError::validation(e.to_string()))?;

        let req_digest = request_digest(req)?;
        if let Some(token) = &req.client_request_token
            && let Some(cached) = self.token_cache.get(token.as_str())
        {
            if cached.digest != req_digest {
                return Err(DynamoError::new(
                    DynamoErrorCode::IdempotentParameterMismatchException,
                    "ClientRequestToken reused with different transaction payload",
                ));
            }
            return Ok(cached.resp);
        }

        let resp = match self.execute_once(req) {
            Ok(r) => r,
            Err(ExecOutcome::PartitionMoved(tables)) => {
                for tid in tables {
                    let _ = self.executor.refresh_directory(tid);
                }
                self.execute_once(req)
                    .map_err(|e| e.into_dynamo(req.items.len()))?
            }
            Err(ExecOutcome::Error(err)) => return Err(err),
        };

        if let Some(token) = &req.client_request_token {
            self.token_cache.insert(
                token.clone(),
                CachedTokenOutcome {
                    digest: req_digest,
                    resp,
                },
            );
        }
        Ok(resp)
    }

    fn execute_once(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<TransactWriteResp, ExecOutcome> {
        let resolved = self.resolve_actions(req).map_err(ExecOutcome::Error)?;
        let unique_partitions: BTreeSet<(TableId, PartitionId)> = resolved
            .iter()
            .map(|r| (r.table_id, r.partition_id))
            .collect();

        if unique_partitions.len() == 1 {
            let first = &resolved[0];
            match first.port.transact_write(req) {
                Ok(resp) => return Ok(resp),
                Err(err) if is_partition_retryable_error(&err) => {
                    return Err(ExecOutcome::PartitionMoved(vec![first.table_id]));
                }
                Err(err) => {
                    return Err(ExecOutcome::Error(map_single_tx_error(
                        err,
                        req.items.len(),
                    )));
                }
            }
        }

        let base_tx = self.allocate_tx_id();
        let slots: Vec<PrepareSlot> = std::thread::scope(|scope| {
            let handles: Vec<_> = req
                .items
                .iter()
                .zip(&resolved)
                .map(|(item, meta)| {
                    scope.spawn(move || {
                        let sub_tx = derive_sub_tx_id(base_tx, meta.index);
                        let prep_req = PrepareTransactReq {
                            tx_id: sub_tx,
                            partition_id: meta.partition_id,
                            action: item.clone(),
                        };
                        match meta.port.prepare_transact_item(&prep_req) {
                            Ok(resp) if resp.prepared => PrepareSlot::Prepared(PreparedEntry {
                                tx_id: sub_tx,
                                partition_id: meta.partition_id,
                                port: meta.port.clone(),
                            }),
                            Ok(_) => PrepareSlot::Canceled {
                                index: meta.index,
                                code: "ConditionalCheckFailed",
                                message: "Transaction item prepare returned false".to_owned(),
                            },
                            Err(err) if is_partition_retryable_error(&err) => {
                                PrepareSlot::PartitionMoved(meta.table_id)
                            }
                            Err(err) => {
                                let (code, message) = classify_cancel_reason(err);
                                PrepareSlot::Canceled {
                                    index: meta.index,
                                    code,
                                    message,
                                }
                            }
                        }
                    })
                })
                .collect();

            handles
                .into_iter()
                .map(|handle| handle.join().unwrap_or(PrepareSlot::Panicked))
                .collect()
        });

        let mut prepared = Vec::with_capacity(resolved.len());
        let mut moved_tables = BTreeSet::new();
        let mut cancel_failures: Vec<(usize, &'static str, String)> = Vec::new();
        let mut panicked = false;

        for slot in slots {
            match slot {
                PrepareSlot::Prepared(entry) => prepared.push(entry),
                PrepareSlot::Canceled {
                    index,
                    code,
                    message,
                } => cancel_failures.push((index, code, message)),
                PrepareSlot::PartitionMoved(tid) => {
                    moved_tables.insert(tid);
                }
                PrepareSlot::Panicked => panicked = true,
            }
        }

        if !moved_tables.is_empty() || !cancel_failures.is_empty() || panicked {
            abort_prepared(&prepared);
            if !moved_tables.is_empty() {
                return Err(ExecOutcome::PartitionMoved(
                    moved_tables.into_iter().collect(),
                ));
            }
            if !cancel_failures.is_empty() {
                return Err(ExecOutcome::Error(build_multi_canceled_error(
                    req.items.len(),
                    &cancel_failures,
                )));
            }
            return Err(ExecOutcome::Error(DynamoError::new(
                DynamoErrorCode::InternalServerError,
                "2PC prepare worker panicked",
            )));
        }

        commit_prepared(&prepared)?;

        Ok(TransactWriteResp {
            committed_at_ms: unix_now_ms(),
        })
    }

    fn resolve_actions(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<Vec<ResolvedAction>, DynamoError> {
        let mut seen_keys: BTreeSet<(TableId, Vec<u8>)> = BTreeSet::new();
        let mut out = Vec::with_capacity(req.items.len());

        for (index, action) in req.items.iter().enumerate() {
            let table_id = action_table_id(action);
            let schema = self.executor.resolve_schema_by_id(table_id)?;
            let key = extract_action_key(action, &schema)?;
            let composite = key
                .encode_composite_key()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            if !seen_keys.insert((table_id, composite)) {
                return Err(DynamoError::validation(
                    "Transaction request cannot include multiple operations on one item",
                ));
            }
            let pk_bytes = key
                .encode_partition_key()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            let range = self.executor.route_key(table_id, &pk_bytes)?;
            let port = self.executor.port_for_partition(table_id, range.id)?;
            out.push(ResolvedAction {
                index,
                table_id,
                partition_id: range.id,
                port,
            });
        }
        Ok(out)
    }

    fn allocate_tx_id(&self) -> TransactId {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let now = unix_now_ms();
        let mut hasher = Sha256::new();
        hasher.update(now.to_be_bytes());
        hasher.update(seq.to_be_bytes());
        let digest = hasher.finalize();
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&digest[..16]);
        if raw == [0u8; 16] {
            raw[0] = 1;
        }
        TransactId(raw)
    }
}

enum ExecOutcome {
    PartitionMoved(Vec<TableId>),
    Error(DynamoError),
}

impl ExecOutcome {
    fn into_dynamo(self, len: usize) -> DynamoError {
        match self {
            Self::PartitionMoved(_) => build_canceled_error(
                len,
                0,
                "TransactionConflict",
                "partition moved during 2PC retry",
            ),
            Self::Error(e) => e,
        }
    }
}

fn commit_prepared(prepared: &[PreparedEntry]) -> std::result::Result<(), ExecOutcome> {
    if prepared.is_empty() {
        return Ok(());
    }
    if prepared.len() == 1 {
        let entry = &prepared[0];
        return entry
            .port
            .commit_transact(&CommitTransactReq {
                tx_id: entry.tx_id,
                partition_id: entry.partition_id,
            })
            .map_err(|err| ExecOutcome::Error(DynamoErrorMapper::from_model_error(err)));
    }

    std::thread::scope(|scope| {
        let handles: Vec<_> = prepared
            .iter()
            .map(|entry| {
                scope.spawn(move || {
                    entry.port.commit_transact(&CommitTransactReq {
                        tx_id: entry.tx_id,
                        partition_id: entry.partition_id,
                    })
                })
            })
            .collect();

        let mut first_err: Option<ExecOutcome> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err =
                            Some(ExecOutcome::Error(DynamoErrorMapper::from_model_error(err)));
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(ExecOutcome::Error(DynamoError::new(
                            DynamoErrorCode::InternalServerError,
                            "2PC commit worker panicked",
                        )));
                    }
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    })
}

fn abort_prepared(prepared: &[PreparedEntry]) {
    if prepared.is_empty() {
        return;
    }
    if prepared.len() == 1 {
        let entry = &prepared[0];
        let _ = entry.port.abort_transact(&AbortTransactReq {
            tx_id: entry.tx_id,
            partition_id: entry.partition_id,
        });
        return;
    }
    std::thread::scope(|scope| {
        let handles: Vec<_> = prepared
            .iter()
            .map(|entry| {
                scope.spawn(move || {
                    let _ = entry.port.abort_transact(&AbortTransactReq {
                        tx_id: entry.tx_id,
                        partition_id: entry.partition_id,
                    });
                })
            })
            .collect();
        for handle in handles {
            let _ = handle.join();
        }
    });
}

fn derive_sub_tx_id(base: TransactId, index: usize) -> TransactId {
    let mut hasher = Sha256::new();
    hasher.update(base.0);
    hasher.update((index as u64).to_be_bytes());
    let digest = hasher.finalize();
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest[..16]);
    if raw == [0u8; 16] {
        raw[0] = 1;
    }
    TransactId(raw)
}

fn action_table_id(action: &TransactWriteAction) -> TableId {
    match action {
        TransactWriteAction::ConditionCheck { table_id, .. }
        | TransactWriteAction::Put { table_id, .. }
        | TransactWriteAction::Update { table_id, .. }
        | TransactWriteAction::Delete { table_id, .. } => *table_id,
    }
}

fn extract_action_key(
    action: &TransactWriteAction,
    schema: &TableSchema,
) -> std::result::Result<TableKey, DynamoError> {
    match action {
        TransactWriteAction::ConditionCheck { key, .. }
        | TransactWriteAction::Update { key, .. }
        | TransactWriteAction::Delete { key, .. } => {
            validate_key_schema(key, schema)?;
            Ok(key.clone())
        }
        TransactWriteAction::Put { item, .. } => TableKey::from_item(item, &schema.key_schema)
            .map_err(|e| DynamoError::validation(e.to_string())),
    }
}

fn validate_key_schema(
    key: &TableKey,
    schema: &TableSchema,
) -> std::result::Result<(), DynamoError> {
    if key.pk.kind() != schema.key_schema.partition_key.kind {
        return Err(DynamoError::validation("partition key type mismatch"));
    }
    match (&key.sk, &schema.key_schema.sort_key) {
        (Some(sk), Some(expected)) if sk.kind() == expected.kind => Ok(()),
        (None, None) => Ok(()),
        _ => Err(DynamoError::validation("sort key missing or type mismatch")),
    }
}

fn classify_cancel_reason(err: model::Error) -> (&'static str, String) {
    match &err {
        model::Error::Conflict(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("locked") || lower.contains("tx_id") || lower.contains("prepared") {
                ("TransactionConflict", msg.clone())
            } else {
                ("ConditionalCheckFailed", msg.clone())
            }
        }
        model::Error::InvalidArgument(msg) => ("ValidationError", (*msg).to_owned()),
        _ => ("TransactionConflict", err.to_string()),
    }
}

fn map_single_tx_error(err: model::Error, item_count: usize) -> DynamoError {
    match err {
        model::Error::Conflict(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("client_request_token") {
                return DynamoError::new(
                    crate::error::DynamoErrorCode::IdempotentParameterMismatchException,
                    msg,
                );
            }
            let reasons = vec![
                CancellationReason {
                    code: "ConditionalCheckFailed".to_owned(),
                    message: Some(msg.clone()),
                };
                item_count
            ];
            DynamoError::transaction_canceled(format!("Transaction cancelled: {msg}"), reasons)
        }
        other => DynamoErrorMapper::from_model_error(other),
    }
}

fn build_multi_canceled_error(
    total_items: usize,
    failures: &[(usize, &'static str, String)],
) -> DynamoError {
    let mut reasons = vec![
        CancellationReason {
            code: "None".to_owned(),
            message: None,
        };
        total_items
    ];
    for (idx, code, msg) in failures {
        if let Some(slot) = reasons.get_mut(*idx) {
            *slot = CancellationReason {
                code: (*code).to_owned(),
                message: Some(msg.clone()),
            };
        }
    }
    let (first_code, first_msg) = failures.first().map_or(
        ("TransactionConflict", "unknown cancellation"),
        |(_, c, m)| (*c, m.as_str()),
    );
    DynamoError::transaction_canceled(
        format!(
            "Transaction cancelled, please refer cancellation reasons for specific reasons [{first_code}: {first_msg}]"
        ),
        reasons,
    )
}

fn build_canceled_error(
    total_items: usize,
    failed_idx: usize,
    code: &'static str,
    msg: &str,
) -> DynamoError {
    build_multi_canceled_error(total_items, &[(failed_idx, code, msg.to_owned())])
}

fn request_digest(req: &TransactWriteReq) -> std::result::Result<[u8; 32], DynamoError> {
    let bytes = serde_json::to_vec(req)
        .map_err(|e| DynamoError::validation(format!("invalid transaction payload: {e}")))?;
    Ok(Sha256::digest(&bytes).into())
}

pub fn prepare_result_check(res: Result<()>) -> Result<()> {
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        ConcurrencyProbe, MapCluster, TestTablePort, impl_table_port, make_schema, pk_item,
        split_dir,
    };
    use contracts::table::{AttributeValue, ConditionExpr, KeyScalar, PrepareTransactResp};
    use model::Error as ModelError;
    use std::{
        collections::BTreeMap,
        sync::{
            Condvar, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    #[derive(Default)]
    struct State2pc {
        prepared: BTreeMap<(TransactId, PartitionId), TransactWriteAction>,
        aborted: usize,
        fail_pks: BTreeMap<String, String>,
        delay_ms: u64,
    }
    struct Mock2pc {
        st: Mutex<State2pc>,
        prep: Option<Arc<ConcurrencyProbe>>,
        commit: Option<Arc<ConcurrencyProbe>>,
        abort: Option<Arc<ConcurrencyProbe>>,
    }
    fn action_pk(a: &TransactWriteAction) -> &str {
        match a {
            TransactWriteAction::Put { item, .. } => match item.get("pk") {
                Some(AttributeValue::S(s)) => s.as_str(),
                _ => "",
            },
            TransactWriteAction::ConditionCheck { key, .. }
            | TransactWriteAction::Update { key, .. }
            | TransactWriteAction::Delete { key, .. } => match &key.pk {
                KeyScalar::String(s) => s.as_str(),
                _ => "",
            },
        }
    }
    impl TestTablePort for Mock2pc {
        fn prepare_transact_item(&self, r: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            if let Some(p) = &self.prep {
                p.enter_and_wait();
            }
            let d = self.st.lock().unwrap().delay_ms;
            if d > 0 {
                let _ = Condvar::new()
                    .wait_timeout(Mutex::new(()).lock().unwrap(), Duration::from_millis(d));
            }
            let mut g = self.st.lock().unwrap();
            if let Some(m) = g.fail_pks.get(action_pk(&r.action)) {
                return Err(ModelError::Conflict(m.clone()));
            }
            g.prepared
                .insert((r.tx_id, r.partition_id), r.action.clone());
            Ok(PrepareTransactResp { prepared: true })
        }
        fn commit_transact(&self, r: &CommitTransactReq) -> Result<()> {
            if let Some(p) = &self.commit {
                p.enter_and_wait();
            }
            self.st
                .lock()
                .unwrap()
                .prepared
                .remove(&(r.tx_id, r.partition_id))
                .ok_or(ModelError::NotFound)?;
            Ok(())
        }
        fn abort_transact(&self, r: &AbortTransactReq) -> Result<()> {
            if let Some(p) = &self.abort {
                p.enter_and_wait();
            }
            let mut g = self.st.lock().unwrap();
            g.prepared.remove(&(r.tx_id, r.partition_id));
            g.aborted += 1;
            Ok(())
        }
    }
    impl_table_port!(Mock2pc);

    fn c2pc(
        p: Option<Arc<ConcurrencyProbe>>,
        c: Option<Arc<ConcurrencyProbe>>,
        a: Option<Arc<ConcurrencyProbe>>,
    ) -> Arc<MapCluster<Mock2pc>> {
        let s = make_schema(77, "tx_tbl", false, 0, 0);
        let d = split_dir(s.id, 1, &["g", "p"]);
        let ports = [1, 2, 3]
            .into_iter()
            .map(|i| {
                (
                    PartitionId(i),
                    Arc::new(Mock2pc {
                        st: Mutex::default(),
                        prep: p.clone(),
                        commit: c.clone(),
                        abort: a.clone(),
                    }),
                )
            })
            .collect();
        MapCluster::with_ports(Some(s), Some(d), ports)
    }
    fn put_a(pk: &str) -> TransactWriteAction {
        TransactWriteAction::Put {
            table_id: TableId(77),
            item: pk_item(pk, None),
            condition: None,
        }
    }

    #[test]
    fn multi_partition_2pc_parallel_commit_idempotency_abort_and_ordered_reasons() {
        let (pp, cp) = (
            Arc::new(ConcurrencyProbe::new(3)),
            Arc::new(ConcurrencyProbe::new(3)),
        );
        let coord = Arc::new(TransactCoordinator::new(c2pc(
            Some(pp.clone()),
            Some(cp.clone()),
            None,
        )));
        let req = TransactWriteReq {
            client_request_token: Some("parallel-tok".into()),
            items: ["alpha", "mike", "zeta"].into_iter().map(put_a).collect(),
        };
        let first = coord.execute(&req).unwrap();
        assert_eq!(
            (pp.peak(), cp.peak(), coord.token_cache.total_capacity()),
            (3, 3, MAX_TOKEN_CACHE)
        );

        let hits = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..4 {
                let (c, r, h) = (Arc::clone(&coord), &req, &hits);
                s.spawn(move || {
                    assert_eq!(c.execute(r).unwrap().committed_at_ms, first.committed_at_ms);
                    h.fetch_add(1, Ordering::Relaxed);
                });
            }
        });
        assert_eq!(hits.load(Ordering::Relaxed), 4);
        assert_eq!(
            coord
                .execute(&TransactWriteReq {
                    client_request_token: Some("parallel-tok".into()),
                    items: vec![put_a("alpha")]
                })
                .unwrap_err()
                .code,
            DynamoErrorCode::IdempotentParameterMismatchException
        );

        // Parallel abort + index-ordered cancellation reasons.
        let ap = Arc::new(ConcurrencyProbe::new(2));
        let cl = c2pc(None, None, Some(ap.clone()));
        {
            let port1 = cl.port(PartitionId(1));
            let mut g = port1.st.lock().unwrap();
            g.delay_ms = 25;
            g.fail_pks.insert("alpha".into(), "condition failed".into());
        }
        let err = TransactCoordinator::new(cl.clone())
            .execute(&TransactWriteReq {
                client_request_token: None,
                items: ["alpha", "mike", "zeta"].into_iter().map(put_a).collect(),
            })
            .unwrap_err();
        assert_eq!(
            (err.code, ap.peak()),
            (DynamoErrorCode::TransactionCanceledException, 2)
        );
        assert_eq!(
            err.cancellation_reasons
                .iter()
                .map(|r| r.code.as_str())
                .collect::<Vec<_>>(),
            vec!["ConditionalCheckFailed", "None", "None"]
        );
        for pid in [PartitionId(2), PartitionId(3)] {
            let port = cl.port(pid);
            let st = port.st.lock().unwrap();
            assert_eq!((st.aborted, st.prepared.is_empty()), (1, true));
        }

        let cl2 = c2pc(None, None, None);
        cl2.port(PartitionId(1))
            .st
            .lock()
            .unwrap()
            .fail_pks
            .insert("alpha".into(), "row locked by tx_id".into());
        cl2.port(PartitionId(3))
            .st
            .lock()
            .unwrap()
            .fail_pks
            .insert("zeta".into(), "ConditionalCheckFailed".into());
        let err2 = TransactCoordinator::new(cl2.clone())
            .execute(&TransactWriteReq {
                client_request_token: None,
                items: vec![
                    TransactWriteAction::ConditionCheck {
                        table_id: TableId(77),
                        key: TableKey {
                            pk: KeyScalar::String("alpha".into()),
                            sk: None,
                        },
                        condition: ConditionExpr {
                            expression: "attribute_exists(pk)".into(),
                            expr_attr_names: BTreeMap::new(),
                            expr_attr_values: BTreeMap::new(),
                        },
                    },
                    put_a("mike"),
                    put_a("zeta"),
                ],
            })
            .unwrap_err();
        assert_eq!(
            err2.cancellation_reasons
                .iter()
                .map(|r| r.code.as_str())
                .collect::<Vec<_>>(),
            vec!["TransactionConflict", "None", "ConditionalCheckFailed"]
        );
        assert_eq!(cl2.port(PartitionId(2)).st.lock().unwrap().aborted, 1);
    }
}
