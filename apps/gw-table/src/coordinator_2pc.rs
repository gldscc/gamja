//! Multi-partition Two-Phase Commit (2PC) coordinator for `TransactWriteItems`.

use crate::{
    error::{CancellationReason, DynamoError, DynamoErrorMapper},
    gateway::gateway_backend::is_partition_retryable_error,
};
use contracts::table::{
    AbortTransactReq, CommitTransactReq, PartitionDirectorySnapshot, PartitionId, PartitionRange,
    PrepareTransactReq, TableId, TableKey, TablePort, TableSchema, TransactId, TransactWriteAction,
    TransactWriteReq, TransactWriteResp,
};
use model::Result;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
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
    ) -> std::result::Result<PartitionDirectorySnapshot, DynamoError>;
    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<PartitionDirectorySnapshot, DynamoError>;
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

#[derive(Default)]
struct TokenCache {
    entries: BTreeMap<String, CachedTokenOutcome>,
    order: VecDeque<String>,
}

impl TokenCache {
    fn get(&self, token: &str) -> Option<&CachedTokenOutcome> {
        self.entries.get(token)
    }

    fn insert(&mut self, token: String, outcome: CachedTokenOutcome) {
        if let std::collections::btree_map::Entry::Occupied(mut entry) =
            self.entries.entry(token.clone())
        {
            entry.insert(outcome);
            return;
        }
        if self.order.len() >= MAX_TOKEN_CACHE
            && let Some(evicted) = self.order.pop_front()
        {
            self.entries.remove(&evicted);
        }
        self.order.push_back(token.clone());
        self.entries.insert(token, outcome);
    }
}

/// Stateless 2PC coordinator using `TablePort::{prepare_transact_item, commit_transact, abort_transact}`.
pub struct TransactCoordinator {
    executor: Arc<dyn PartitionExecutor>,
    next_seq: AtomicU64,
    token_cache: Mutex<TokenCache>,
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

impl TransactCoordinator {
    pub fn new(executor: Arc<dyn PartitionExecutor>) -> Self {
        Self {
            executor,
            next_seq: AtomicU64::new(1),
            token_cache: Mutex::new(TokenCache::default()),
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
            let guard = self.token_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(token) {
                if cached.digest != req_digest {
                    return Err(DynamoError::new(
                        crate::error::DynamoErrorCode::IdempotentParameterMismatchException,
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
            let mut guard = self.token_cache.lock().unwrap_or_else(|e| e.into_inner());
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
        let mut prepared = Vec::with_capacity(resolved.len());

        for (item, meta) in req.items.iter().zip(&resolved) {
            let sub_tx = derive_sub_tx_id(base_tx, meta.index);
            let prep_req = PrepareTransactReq {
                tx_id: sub_tx,
                partition_id: meta.partition_id,
                action: item.clone(),
            };
            match meta.port.prepare_transact_item(&prep_req) {
                Ok(resp) if resp.prepared => {
                    prepared.push(PreparedEntry {
                        tx_id: sub_tx,
                        partition_id: meta.partition_id,
                        port: meta.port.clone(),
                    });
                }
                Ok(_) => {
                    abort_prepared(&prepared);
                    return Err(ExecOutcome::Error(build_canceled_error(
                        req.items.len(),
                        meta.index,
                        "ConditionalCheckFailed",
                        "Transaction item prepare returned false",
                    )));
                }
                Err(err) if is_partition_retryable_error(&err) => {
                    abort_prepared(&prepared);
                    let tables: Vec<TableId> = resolved
                        .iter()
                        .map(|r| r.table_id)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    return Err(ExecOutcome::PartitionMoved(tables));
                }
                Err(err) => {
                    abort_prepared(&prepared);
                    let (code, msg) = classify_cancel_reason(err);
                    return Err(ExecOutcome::Error(build_canceled_error(
                        req.items.len(),
                        meta.index,
                        code,
                        &msg,
                    )));
                }
            }
        }

        for entry in &prepared {
            let commit_req = CommitTransactReq {
                tx_id: entry.tx_id,
                partition_id: entry.partition_id,
            };
            if let Err(err) = entry.port.commit_transact(&commit_req) {
                return Err(ExecOutcome::Error(DynamoErrorMapper::from_model_error(err)));
            }
        }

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

fn abort_prepared(prepared: &[PreparedEntry]) {
    for entry in prepared.iter().rev() {
        let _ = entry.port.abort_transact(&AbortTransactReq {
            tx_id: entry.tx_id,
            partition_id: entry.partition_id,
        });
    }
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

fn build_canceled_error(
    total_items: usize,
    failed_idx: usize,
    code: &str,
    msg: &str,
) -> DynamoError {
    let mut reasons = Vec::with_capacity(total_items);
    for idx in 0..total_items {
        if idx == failed_idx {
            reasons.push(CancellationReason {
                code: code.to_owned(),
                message: Some(msg.to_owned()),
            });
        } else {
            reasons.push(CancellationReason {
                code: "None".to_owned(),
                message: None,
            });
        }
    }
    DynamoError::transaction_canceled(
        format!(
            "Transaction cancelled, please refer cancellation reasons for specific reasons [{code}: {msg}]"
        ),
        reasons,
    )
}

fn request_digest(req: &TransactWriteReq) -> std::result::Result<[u8; 32], DynamoError> {
    let bytes = serde_json::to_vec(req)
        .map_err(|e| DynamoError::validation(format!("invalid transaction payload: {e}")))?;
    Ok(Sha256::digest(&bytes).into())
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub fn prepare_result_check(res: Result<()>) -> Result<()> {
    res
}
