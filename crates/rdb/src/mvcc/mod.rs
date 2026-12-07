//! Interactive multi-statement distributed MVCC (`SI` & `SSI`) transaction manager
//! with `SAVEPOINT`, row-level `FOR UPDATE` / `FOR SHARE` locks, write-write & SSI
//! rw-antidependency conflict detection (`40001`), TOAST lifecycle, and transactional `aws_sqs` outbox.

use crate::storage::branch_io::{LogicalMutation, commit_branch_mutations};
use contracts::{
    rdb::{RdbError, RdbIsolationLevel, RdbOutboxMessage, RdbResult, RdbTxId},
    slab::{ExtentPtr, SlabPort},
    sqs::{SendMessageReq, SqsPort},
};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::Store;

const MAX_COMMIT_HISTORY: usize = 512;

/// Row lock mode requested by `SELECT ... FOR UPDATE` / `FOR SHARE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowLockMode {
    Share,
    Update,
}

/// Snapshot of a transaction's staged state for `SAVEPOINT <name>` / `ROLLBACK TO SAVEPOINT`.
#[derive(Clone, Debug)]
struct SavepointFrame {
    name: String,
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    allocated_toast: Vec<ExtentPtr>,
    retired_toast: Vec<ExtentPtr>,
    outbox: Vec<RdbOutboxMessage>,
}

/// Active interactive MVCC transaction state.
pub struct TxState {
    pub tx_id: RdbTxId,
    pub database: String,
    pub branch: Option<String>,
    pub isolation: RdbIsolationLevel,
    pub read_only: bool,
    pub start_seq: u64,
    pub store: Arc<Store>,
    /// Buffered KV writes (`Some(v)` = Put, `None` = Delete).
    pub writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Point keys read by this transaction (for SSI rw-antidependency detection).
    pub read_keys: BTreeSet<Vec<u8>>,
    /// Table prefixes scanned by this transaction (predicate read set for SSI).
    pub read_prefixes: BTreeSet<Vec<u8>>,
    /// Newly allocated TOAST pointers (released on rollback).
    pub allocated_toast: Vec<ExtentPtr>,
    /// Superseded/deleted TOAST pointers (released on commit).
    pub retired_toast: Vec<ExtentPtr>,
    /// Staged `aws_sqs.send_message(...)` outbox entries (dispatched on commit, dropped on rollback).
    pub outbox: Vec<RdbOutboxMessage>,
    /// Named savepoint stack.
    savepoints: Vec<SavepointFrame>,
}

impl TxState {
    pub fn record_read_key(&mut self, key: &[u8]) {
        self.read_keys.insert(key.to_vec());
    }

    pub fn record_read_prefix(&mut self, prefix: &[u8]) {
        self.read_prefixes.insert(prefix.to_vec());
    }

    pub fn stage_put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.writes.insert(key, Some(value));
    }

    pub fn stage_delete(&mut self, key: Vec<u8>) {
        self.writes.insert(key, None);
    }

    pub fn stage_outbox(&mut self, msg: RdbOutboxMessage) {
        self.outbox.push(msg);
    }

    pub fn create_savepoint(&mut self, name: &str) {
        self.savepoints.push(SavepointFrame {
            name: name.to_ascii_lowercase(),
            writes: self.writes.clone(),
            allocated_toast: self.allocated_toast.clone(),
            retired_toast: self.retired_toast.clone(),
            outbox: self.outbox.clone(),
        });
    }

    pub fn release_savepoint(&mut self, name: &str) -> RdbResult<()> {
        let target = name.to_ascii_lowercase();
        let pos = self
            .savepoints
            .iter()
            .rposition(|sp| sp.name == target)
            .ok_or_else(|| {
                RdbError::undefined_object(format!("savepoint \"{name}\" does not exist"))
            })?;
        self.savepoints.truncate(pos);
        Ok(())
    }

    /// Roll back to `name`, returning newly allocated TOAST pointers since that savepoint
    /// so the caller can release them immediately.
    pub fn rollback_to_savepoint(&mut self, name: &str) -> RdbResult<Vec<ExtentPtr>> {
        let target = name.to_ascii_lowercase();
        let pos = self
            .savepoints
            .iter()
            .rposition(|sp| sp.name == target)
            .ok_or_else(|| {
                RdbError::undefined_object(format!("savepoint \"{name}\" does not exist"))
            })?;
        let frame = self.savepoints[pos].clone();
        let prev_alloc_len = frame.allocated_toast.len();
        let excess_alloc = if self.allocated_toast.len() > prev_alloc_len {
            self.allocated_toast[prev_alloc_len..].to_vec()
        } else {
            Vec::new()
        };
        self.writes = frame.writes;
        self.allocated_toast = frame.allocated_toast;
        self.retired_toast = frame.retired_toast;
        self.outbox = frame.outbox;
        self.savepoints.truncate(pos + 1);
        Ok(excess_alloc)
    }
}

#[derive(Clone, Debug)]
struct CommittedTxRecord {
    commit_seq: u64,
    start_seq: u64,
    write_keys: BTreeSet<Vec<u8>>,
    read_keys: BTreeSet<Vec<u8>>,
    read_prefixes: BTreeSet<Vec<u8>>,
}

#[derive(Default)]
struct LockEntry {
    exclusive: Option<RdbTxId>,
    shared: BTreeSet<RdbTxId>,
}

struct TxManagerInner {
    active: BTreeMap<RdbTxId, TxState>,
    history: VecDeque<CommittedTxRecord>,
    locks: BTreeMap<Vec<u8>, LockEntry>,
}

/// Coordinates active MVCC transactions, row locks, SI/SSI conflict checks, and outbox delivery.
pub struct TxManager {
    next_tx_id: AtomicU64,
    commit_seq: AtomicU64,
    inner: Mutex<TxManagerInner>,
}

impl Default for TxManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TxManager {
    pub fn new() -> Self {
        Self {
            next_tx_id: AtomicU64::new(1),
            commit_seq: AtomicU64::new(1),
            inner: Mutex::new(TxManagerInner {
                active: BTreeMap::new(),
                history: VecDeque::with_capacity(MAX_COMMIT_HISTORY),
                locks: BTreeMap::new(),
            }),
        }
    }

    pub fn current_commit_seq(&self) -> u64 {
        self.commit_seq.load(Ordering::Acquire)
    }

    pub fn begin(
        &self,
        database: String,
        branch: Option<String>,
        isolation: RdbIsolationLevel,
        read_only: bool,
        store: Arc<Store>,
    ) -> RdbTxId {
        let tx_id = RdbTxId(self.next_tx_id.fetch_add(1, Ordering::AcqRel));
        let start_seq = self.commit_seq.load(Ordering::Acquire);
        let state = TxState {
            tx_id,
            database,
            branch,
            isolation,
            read_only,
            start_seq,
            store,
            writes: BTreeMap::new(),
            read_keys: BTreeSet::new(),
            read_prefixes: BTreeSet::new(),
            allocated_toast: Vec::new(),
            retired_toast: Vec::new(),
            outbox: Vec::new(),
            savepoints: Vec::new(),
        };
        self.inner.lock().active.insert(tx_id, state);
        tx_id
    }

    /// Execute `f` with mutable access to active transaction `tx_id`.
    pub fn with_tx_mut<T>(
        &self,
        tx_id: RdbTxId,
        f: impl FnOnce(&mut TxState) -> RdbResult<T>,
    ) -> RdbResult<T> {
        let mut guard = self.inner.lock();
        let tx = guard.active.get_mut(&tx_id).ok_or_else(|| {
            RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
        })?;
        f(tx)
    }

    /// Acquire a row-level lock (`FOR UPDATE` or `FOR SHARE`) for `tx_id`, failing closed with
    /// SQLSTATE `40001` (`serialization_failure`) if held incompatibly by another transaction.
    pub fn acquire_row_lock(&self, tx_id: RdbTxId, key: &[u8], mode: RowLockMode) -> RdbResult<()> {
        let mut guard = self.inner.lock();
        let entry = guard.locks.entry(key.to_vec()).or_default();
        match mode {
            RowLockMode::Share => {
                if let Some(holder) = entry.exclusive
                    && holder != tx_id
                {
                    return Err(RdbError::serialization_failure(
                        "could not serialize access due to concurrent FOR UPDATE lock",
                    ));
                }
                entry.shared.insert(tx_id);
            }
            RowLockMode::Update => {
                if let Some(holder) = entry.exclusive
                    && holder != tx_id
                {
                    return Err(RdbError::serialization_failure(
                        "could not serialize access due to concurrent update lock",
                    ));
                }
                if entry.shared.iter().any(|&h| h != tx_id) {
                    return Err(RdbError::serialization_failure(
                        "could not serialize access due to concurrent FOR SHARE lock",
                    ));
                }
                entry.exclusive = Some(tx_id);
            }
        }
        Ok(())
    }

    /// Commit `tx_id` with full SI write-write and SSI rw-antidependency validation, atomic
    /// `Store::commit_kv_ops`, TOAST reference release, and transactional `SqsPort` outbox delivery.
    pub async fn commit(
        &self,
        tx_id: RdbTxId,
        slab: &dyn SlabPort,
        sqs: Option<&Arc<dyn SqsPort>>,
    ) -> RdbResult<u64> {
        let (tx, new_seq) = {
            let mut guard = self.inner.lock();
            let tx = guard.active.remove(&tx_id).ok_or_else(|| {
                RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
            })?;
            release_locks_inner(&mut guard.locks, tx_id);

            if let Err(conflict) = validate_mvcc_conflicts(&tx, &guard.history) {
                if !tx.allocated_toast.is_empty() {
                    let _ = slab.release_batch(&tx.allocated_toast);
                }
                return Err(conflict);
            }

            let new_seq = if tx.writes.is_empty() {
                self.commit_seq.load(Ordering::Acquire)
            } else {
                self.commit_seq.fetch_add(1, Ordering::AcqRel) + 1
            };

            if !tx.writes.is_empty() || tx.isolation == RdbIsolationLevel::Serializable {
                let rec = CommittedTxRecord {
                    commit_seq: new_seq,
                    start_seq: tx.start_seq,
                    write_keys: tx.writes.keys().cloned().collect(),
                    read_keys: tx.read_keys.clone(),
                    read_prefixes: tx.read_prefixes.clone(),
                };
                if guard.history.len() >= MAX_COMMIT_HISTORY {
                    guard.history.pop_front();
                }
                guard.history.push_back(rec);
            }
            (tx, new_seq)
        };

        let mutations: Vec<LogicalMutation> = tx
            .writes
            .iter()
            .map(|(k, v)| match v {
                Some(bytes) => LogicalMutation::Put(k.clone(), bytes.clone()),
                None => LogicalMutation::Delete(k.clone()),
            })
            .collect();
        if let Err(err) =
            commit_branch_mutations(&tx.store, tx.branch.as_deref(), new_seq, &mutations)
        {
            if !tx.allocated_toast.is_empty() {
                let _ = slab.release_batch(&tx.allocated_toast);
            }
            return Err(RdbError::from_model_error(err));
        }

        if !tx.retired_toast.is_empty() {
            let _ = slab.release_batch(&tx.retired_toast);
        }

        // Dispatch staged `aws_sqs.send_message(...)` outbox atomically after durable KV commit.
        if !tx.outbox.is_empty() {
            let sqs_port = sqs.ok_or_else(|| {
                RdbError::feature_not_supported("aws_sqs extension requires SqsPort wiring")
            })?;
            for msg in &tx.outbox {
                dispatch_outbox_message(sqs_port.as_ref(), msg).await?;
            }
        }
        Ok(new_seq)
    }

    /// Roll back `tx_id`, discarding buffered writes & outbox messages and releasing allocated TOAST extents.
    pub fn rollback(&self, tx_id: RdbTxId, slab: &dyn SlabPort) -> RdbResult<()> {
        let tx = {
            let mut guard = self.inner.lock();
            release_locks_inner(&mut guard.locks, tx_id);
            guard.active.remove(&tx_id)
        };
        if let Some(state) = tx
            && !state.allocated_toast.is_empty()
        {
            let _ = slab.release_batch(&state.allocated_toast);
        }
        Ok(())
    }
}

fn release_locks_inner(locks: &mut BTreeMap<Vec<u8>, LockEntry>, tx_id: RdbTxId) {
    locks.retain(|_, entry| {
        if entry.exclusive == Some(tx_id) {
            entry.exclusive = None;
        }
        entry.shared.remove(&tx_id);
        entry.exclusive.is_some() || !entry.shared.is_empty()
    });
}

fn key_matches_reads(
    key: &[u8],
    read_keys: &BTreeSet<Vec<u8>>,
    read_prefixes: &BTreeSet<Vec<u8>>,
) -> bool {
    if read_keys.contains(key) {
        return true;
    }
    read_prefixes.iter().any(|pfx| key.starts_with(pfx))
}

fn validate_mvcc_conflicts(tx: &TxState, history: &VecDeque<CommittedTxRecord>) -> RdbResult<()> {
    if tx.writes.is_empty() {
        return Ok(());
    }
    for committed in history {
        if committed.commit_seq <= tx.start_seq {
            continue;
        }
        // Snapshot Isolation (RepeatableRead & Serializable): first-committer-wins write-write check.
        if matches!(
            tx.isolation,
            RdbIsolationLevel::RepeatableRead | RdbIsolationLevel::Serializable
        ) && tx.writes.keys().any(|k| committed.write_keys.contains(k))
        {
            return Err(RdbError::serialization_failure(
                "could not serialize access due to concurrent update (write-write conflict)",
            ));
        }

        // Serializable Snapshot Isolation (SSI): detect rw-antidependency cycles / write skew.
        if tx.isolation == RdbIsolationLevel::Serializable {
            let concurrent_overlap = committed.commit_seq > tx.start_seq;
            if concurrent_overlap {
                // Did `committed` overwrite anything `tx` read (predicate or point)?
                let tx_read_conflict = committed
                    .write_keys
                    .iter()
                    .any(|wk| key_matches_reads(wk, &tx.read_keys, &tx.read_prefixes));
                // Did `tx` overwrite anything `committed` read?
                let committed_read_conflict = tx.writes.keys().any(|wk| {
                    key_matches_reads(wk, &committed.read_keys, &committed.read_prefixes)
                });
                if tx_read_conflict
                    && (committed_read_conflict || committed.start_seq <= tx.start_seq)
                {
                    return Err(RdbError::serialization_failure(
                        "could not serialize access due to read/write dependencies among transactions (SSI)",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Dispatch one staged [`RdbOutboxMessage`] through [`SqsPort`].
pub async fn dispatch_outbox_message(
    sqs: &dyn SqsPort,
    msg: &RdbOutboxMessage,
) -> RdbResult<String> {
    let queue_url = resolve_queue_url(sqs, &msg.queue_url_or_arn).await?;
    let resp = sqs
        .send_message(&SendMessageReq {
            queue_url,
            message_body: msg.body.clone(),
            delay_seconds: None,
            message_attributes: BTreeMap::new(),
            message_system_attributes: BTreeMap::new(),
            message_deduplication_id: msg.message_deduplication_id.clone(),
            message_group_id: msg.message_group_id.clone(),
        })
        .await
        .map_err(|e| RdbError::internal(format!("aws_sqs.send_message failed: {e}")))?;
    Ok(resp.message_id)
}

async fn resolve_queue_url(sqs: &dyn SqsPort, queue_url_or_arn: &str) -> RdbResult<String> {
    if !queue_url_or_arn.starts_with("arn:") {
        return Ok(queue_url_or_arn.to_owned());
    }
    let (ns, name) = parse_sqs_arn_ns_name(queue_url_or_arn)?;
    let resp = sqs
        .get_queue_url(&contracts::sqs::GetQueueUrlReq {
            namespace: ns,
            queue_name: name,
            queue_owner_aws_account_id: None,
        })
        .await
        .map_err(|e| RdbError::undefined_object(format!("aws_sqs queue not found: {e}")))?;
    Ok(resp.queue_url)
}

fn parse_sqs_arn_ns_name(arn: &str) -> RdbResult<(String, String)> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    if parts.len() != 6 || parts[0] != "arn" || parts[2] != "sqs" || parts[5].is_empty() {
        return Err(RdbError::invalid_text_rep(format!(
            "invalid SQS queue ARN: {arn}"
        )));
    }
    let ns = if parts[4] == "000000000000" || parts[4].is_empty() {
        "root".to_owned()
    } else {
        parts[4].to_owned()
    };
    Ok((ns, parts[5].to_owned()))
}
