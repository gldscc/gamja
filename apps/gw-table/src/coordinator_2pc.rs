//! Multi-partition Two-Phase Commit (2PC) coordinator for `TransactWriteItems`.

use crate::{
    error::{CancellationReason, DynamoError, DynamoErrorCode, DynamoErrorMapper},
    gateway::gateway_backend::is_partition_retryable_error,
};
use contracts::table::{
    AbortTransactReq, CommitTransactReq, PartitionDirectorySnapshot, PartitionId, PartitionRange,
    PrepareTransactReq, TableId, TableKey, TablePort, TableSchema, TransactId, TransactWriteAction,
    TransactWriteReq, TransactWriteResp,
};
use model::{ClockCache, Result, RwLockExt, time::unix_now_ms};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    sync::{
        Arc, RwLock,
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
    token_cache: RwLock<ClockCache<String, CachedTokenOutcome>>,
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
            token_cache: RwLock::new(ClockCache::new(MAX_TOKEN_CACHE)),
        }
    }

    pub fn execute(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<TransactWriteResp, DynamoError> {
        req.validate()
            .map_err(|e| DynamoError::validation(e.to_string()))?;

        let req_digest = request_digest(req)?;
        if let Some(token) = &req.client_request_token {
            let guard = self.token_cache.read_or_recover();
            if let Some(cached) = guard.get(token.as_str()) {
                if cached.digest != req_digest {
                    return Err(DynamoError::new(
                        DynamoErrorCode::IdempotentParameterMismatchException,
                        "ClientRequestToken reused with different transaction payload",
                    ));
                }
                return Ok(cached.resp);
            }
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
            let mut guard = self.token_cache.write_or_recover();
            guard.insert(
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
    use contracts::{
        replication::ReplicaGroupId,
        table::{
            AttributeType, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, ConditionExpr, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp,
            Item, KeyAttribute, KeyScalar, KeySchema, PrepareTransactResp, ProvisionedThroughput,
            PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp, TableMetricsSnapshot,
            UpdateItemReq, UpdateItemResp,
        },
    };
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

    #[derive(Default)]
    struct Mock2pcState {
        prepared: BTreeMap<(TransactId, PartitionId), TransactWriteAction>,
        committed: Vec<(TransactId, PartitionId)>,
        aborted: Vec<(TransactId, PartitionId)>,
        fail_prepare_pks: BTreeMap<String, ModelError>,
    }

    struct Mock2pcPort {
        state: Mutex<Mock2pcState>,
        prepare_probe: Option<Arc<ConcurrencyProbe>>,
        commit_probe: Option<Arc<ConcurrencyProbe>>,
        abort_probe: Option<Arc<ConcurrencyProbe>>,
        prepare_delay_ms: u64,
    }

    impl Mock2pcPort {
        fn new(
            prepare_probe: Option<Arc<ConcurrencyProbe>>,
            commit_probe: Option<Arc<ConcurrencyProbe>>,
            abort_probe: Option<Arc<ConcurrencyProbe>>,
        ) -> Self {
            Self {
                state: Mutex::new(Mock2pcState::default()),
                prepare_probe,
                commit_probe,
                abort_probe,
                prepare_delay_ms: 0,
            }
        }
    }

    fn action_pk(action: &TransactWriteAction) -> &str {
        match action {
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

    impl TablePort for Mock2pcPort {
        fn put_item(&self, _req: &PutItemReq) -> Result<PutItemResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn get_item(&self, _req: &GetItemReq) -> Result<GetItemResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn update_item(&self, _req: &UpdateItemReq) -> Result<UpdateItemResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn delete_item(&self, _req: &DeleteItemReq) -> Result<DeleteItemResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn query(&self, _req: &QueryReq) -> Result<QueryResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn scan(&self, _req: &ScanReq) -> Result<ScanResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn batch_get(&self, _req: &BatchGetReq) -> Result<BatchGetResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn batch_write(&self, _req: &BatchWriteReq) -> Result<BatchWriteResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn transact_write(&self, _req: &TransactWriteReq) -> Result<TransactWriteResp> {
            Err(ModelError::InvalidArgument("unused"))
        }

        fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            if let Some(probe) = &self.prepare_probe {
                probe.enter_and_wait();
            }
            if self.prepare_delay_ms > 0 {
                let deadline =
                    std::time::Instant::now() + Duration::from_millis(self.prepare_delay_ms);
                let lock = Mutex::new(());
                let cv = Condvar::new();
                let mut g = lock.lock().unwrap();
                while std::time::Instant::now() < deadline {
                    let rem = deadline.saturating_duration_since(std::time::Instant::now());
                    let (next, _) = cv.wait_timeout(g, rem).unwrap();
                    g = next;
                }
            }
            let mut g = self.state.lock().unwrap();
            let pk = action_pk(&req.action);
            if let Some(err) = g.fail_prepare_pks.get(pk) {
                return Err(match err {
                    ModelError::Conflict(m) => ModelError::Conflict(m.clone()),
                    ModelError::InvalidArgument(m) => ModelError::InvalidArgument(m),
                    _ => ModelError::Conflict("prepare failed".into()),
                });
            }
            g.prepared
                .insert((req.tx_id, req.partition_id), req.action.clone());
            Ok(PrepareTransactResp { prepared: true })
        }

        fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
            if let Some(probe) = &self.commit_probe {
                probe.enter_and_wait();
            }
            let mut g = self.state.lock().unwrap();
            g.prepared
                .remove(&(req.tx_id, req.partition_id))
                .ok_or(ModelError::NotFound)?;
            g.committed.push((req.tx_id, req.partition_id));
            Ok(())
        }

        fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
            if let Some(probe) = &self.abort_probe {
                probe.enter_and_wait();
            }
            let mut g = self.state.lock().unwrap();
            g.prepared.remove(&(req.tx_id, req.partition_id));
            g.aborted.push((req.tx_id, req.partition_id));
            Ok(())
        }

        fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
            Ok(TableMetricsSnapshot {
                table_id,
                ..Default::default()
            })
        }
    }

    struct Mock2pcCluster {
        schema: Arc<TableSchema>,
        dir: Arc<PartitionDirectorySnapshot>,
        ports: BTreeMap<PartitionId, Arc<Mock2pcPort>>,
    }

    impl Mock2pcCluster {
        fn three_partition(
            prepare_probe: Option<Arc<ConcurrencyProbe>>,
            commit_probe: Option<Arc<ConcurrencyProbe>>,
            abort_probe: Option<Arc<ConcurrencyProbe>>,
        ) -> Self {
            let schema = Arc::new(TableSchema {
                id: TableId(77),
                name: "tx_tbl".into(),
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
            let split_g = KeyScalar::String("g".into()).encode_order_key().unwrap();
            let split_p = KeyScalar::String("p".into()).encode_order_key().unwrap();
            let dir = Arc::new(PartitionDirectorySnapshot {
                table_id: schema.id,
                epoch: 1,
                partitions: vec![
                    PartitionRange {
                        id: PartitionId(1),
                        table_id: schema.id,
                        start_key: Vec::new(),
                        end_key: Some(split_g.clone()),
                        group_id: ReplicaGroupId([1; 16]),
                        epoch: 1,
                    },
                    PartitionRange {
                        id: PartitionId(2),
                        table_id: schema.id,
                        start_key: split_g,
                        end_key: Some(split_p.clone()),
                        group_id: ReplicaGroupId([2; 16]),
                        epoch: 1,
                    },
                    PartitionRange {
                        id: PartitionId(3),
                        table_id: schema.id,
                        start_key: split_p,
                        end_key: None,
                        group_id: ReplicaGroupId([3; 16]),
                        epoch: 1,
                    },
                ],
            });
            let mut ports = BTreeMap::new();
            for pid in [PartitionId(1), PartitionId(2), PartitionId(3)] {
                ports.insert(
                    pid,
                    Arc::new(Mock2pcPort::new(
                        prepare_probe.clone(),
                        commit_probe.clone(),
                        abort_probe.clone(),
                    )),
                );
            }
            Self { schema, dir, ports }
        }
    }

    impl PartitionExecutor for Mock2pcCluster {
        fn resolve_schema(
            &self,
            table_name: &str,
        ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
            if table_name == self.schema.name {
                Ok(Arc::clone(&self.schema))
            } else {
                Err(DynamoError::not_found("table not found"))
            }
        }

        fn resolve_schema_by_id(
            &self,
            table_id: TableId,
        ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
            if table_id == self.schema.id {
                Ok(Arc::clone(&self.schema))
            } else {
                Err(DynamoError::not_found("table not found"))
            }
        }

        fn directory(
            &self,
            _table_id: TableId,
        ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            Ok(Arc::clone(&self.dir))
        }

        fn refresh_directory(
            &self,
            _table_id: TableId,
        ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            Ok(Arc::clone(&self.dir))
        }

        fn route_key(
            &self,
            _table_id: TableId,
            pk_bytes: &[u8],
        ) -> std::result::Result<PartitionRange, DynamoError> {
            self.dir
                .locate(pk_bytes)
                .cloned()
                .map_err(|_| DynamoError::not_found("route missing"))
        }

        fn port_for_partition(
            &self,
            _table_id: TableId,
            partition_id: PartitionId,
        ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
            self.ports
                .get(&partition_id)
                .map(|p| Arc::clone(p) as Arc<dyn TablePort>)
                .ok_or_else(|| DynamoError::not_found("port missing"))
        }

        fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
            self.port_for_partition(self.schema.id, PartitionId(1))
        }
    }

    fn put_action(table_id: TableId, pk: &str) -> TransactWriteAction {
        let mut item = Item::new();
        item.insert("pk".into(), AttributeValue::S(pk.to_owned()));
        TransactWriteAction::Put {
            table_id,
            item,
            condition: None,
        }
    }

    #[test]
    fn multi_partition_2pc_prepare_and_commit_run_in_parallel_with_clock_token_cache() {
        let prep_probe = Arc::new(ConcurrencyProbe::new(3));
        let commit_probe = Arc::new(ConcurrencyProbe::new(3));
        let cluster = Arc::new(Mock2pcCluster::three_partition(
            Some(Arc::clone(&prep_probe)),
            Some(Arc::clone(&commit_probe)),
            None,
        ));
        let coord = Arc::new(TransactCoordinator::new(cluster.clone()));
        let req = TransactWriteReq {
            client_request_token: Some("parallel-tok".into()),
            items: vec![
                put_action(cluster.schema.id, "alpha"),
                put_action(cluster.schema.id, "mike"),
                put_action(cluster.schema.id, "zeta"),
            ],
        };

        let first = coord.execute(&req).unwrap();
        assert_eq!(prep_probe.peak(), 3);
        assert_eq!(commit_probe.peak(), 3);

        // Concurrent parallel read hits against RwLock<ClockCache> return identical cached response.
        let hits = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let c = Arc::clone(&coord);
                let r = &req;
                let h = &hits;
                scope.spawn(move || {
                    let cached = c.execute(r).unwrap();
                    assert_eq!(cached.committed_at_ms, first.committed_at_ms);
                    h.fetch_add(1, Ordering::Relaxed);
                });
            }
        });
        assert_eq!(hits.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn multi_partition_2pc_aborts_all_prepared_items_and_preserves_index_ordered_reasons() {
        // Test 1: index 0 fails after index 1 & 2 already prepared concurrently -> BOTH 1 & 2 MUST abort!
        let abort_probe = Arc::new(ConcurrencyProbe::new(2));
        let mut cluster =
            Mock2pcCluster::three_partition(None, None, Some(Arc::clone(&abort_probe)));
        // Delay partition 1 so partitions 2 and 3 finish prepare first, then partition 1 fails.
        Arc::get_mut(cluster.ports.get_mut(&PartitionId(1)).unwrap())
            .unwrap()
            .prepare_delay_ms = 25;
        cluster.ports[&PartitionId(1)]
            .state
            .lock()
            .unwrap()
            .fail_prepare_pks
            .insert(
                "alpha".into(),
                ModelError::Conflict("condition failed".into()),
            );
        let cluster = Arc::new(cluster);
        let coord = TransactCoordinator::new(cluster.clone());

        let req = TransactWriteReq {
            client_request_token: None,
            items: vec![
                put_action(cluster.schema.id, "alpha"),
                put_action(cluster.schema.id, "mike"),
                put_action(cluster.schema.id, "zeta"),
            ],
        };
        let err = coord.execute(&req).unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::TransactionCanceledException);
        assert_eq!(err.cancellation_reasons.len(), 3);
        assert_eq!(err.cancellation_reasons[0].code, "ConditionalCheckFailed");
        assert_eq!(err.cancellation_reasons[1].code, "None");
        assert_eq!(err.cancellation_reasons[2].code, "None");
        assert_eq!(abort_probe.peak(), 2);
        assert_eq!(
            cluster.ports[&PartitionId(2)]
                .state
                .lock()
                .unwrap()
                .aborted
                .len(),
            1
        );
        assert_eq!(
            cluster.ports[&PartitionId(3)]
                .state
                .lock()
                .unwrap()
                .aborted
                .len(),
            1
        );
        assert!(
            cluster.ports[&PartitionId(2)]
                .state
                .lock()
                .unwrap()
                .prepared
                .is_empty()
        );
        assert!(
            cluster.ports[&PartitionId(3)]
                .state
                .lock()
                .unwrap()
                .prepared
                .is_empty()
        );

        // Test 2: simultaneous failures on index 0 (TransactionConflict) and index 2 (ConditionalCheckFailed)
        // while index 1 succeeds -> index 1 aborted AND CancellationReasons strictly index-ordered!
        let cluster2 = Arc::new(Mock2pcCluster::three_partition(None, None, None));
        cluster2.ports[&PartitionId(1)]
            .state
            .lock()
            .unwrap()
            .fail_prepare_pks
            .insert(
                "alpha".into(),
                ModelError::Conflict("row locked by tx_id".into()),
            );
        cluster2.ports[&PartitionId(3)]
            .state
            .lock()
            .unwrap()
            .fail_prepare_pks
            .insert(
                "zeta".into(),
                ModelError::Conflict("ConditionalCheckFailed".into()),
            );
        let coord2 = TransactCoordinator::new(cluster2.clone());
        let req2 = TransactWriteReq {
            client_request_token: None,
            items: vec![
                TransactWriteAction::ConditionCheck {
                    table_id: cluster2.schema.id,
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
                put_action(cluster2.schema.id, "mike"),
                put_action(cluster2.schema.id, "zeta"),
            ],
        };
        let err2 = coord2.execute(&req2).unwrap_err();
        assert_eq!(err2.code, DynamoErrorCode::TransactionCanceledException);
        assert_eq!(err2.cancellation_reasons.len(), 3);
        assert_eq!(err2.cancellation_reasons[0].code, "TransactionConflict");
        assert_eq!(err2.cancellation_reasons[1].code, "None");
        assert_eq!(err2.cancellation_reasons[2].code, "ConditionalCheckFailed");
        assert_eq!(
            cluster2.ports[&PartitionId(2)]
                .state
                .lock()
                .unwrap()
                .aborted
                .len(),
            1
        );
    }
}
