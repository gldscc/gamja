//! Interactive multi-statement distributed MVCC (`SI` & `SSI`) transaction manager
//! with `SAVEPOINT`, row-level `FOR UPDATE` / `FOR SHARE` locks, write-write & SSI
//! rw-antidependency conflict detection (`40001`), TOAST lifecycle, bounded active transactions +
//! idle-in-transaction TTL reaping, monotonic persisted `commit_seq`, and atomic KV-persisted
//! `aws_sqs` outbox delivery.

pub mod outbox;

pub use outbox::{
    RDB_OUTBOX_PREFIX, delete_outbox_key, dispatch_outbox_message, drain_outbox_for_store,
    list_persisted_outbox,
};

use crate::storage::branch_io::{
    LogicalMutation, commit_branch_mutations, read_persisted_commit_seq,
};
use contracts::{
    rdb::{RdbError, RdbIsolationLevel, RdbOutboxMessage, RdbResult, RdbTxId},
    slab::{ExtentPtr, SlabPort},
    sqs::SqsPort,
};
use model::{
    cache::ShardedCache,
    time::{Clock, SystemClock},
};
use outbox::{encode_outbox_key, encode_outbox_record};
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
const OBSERVED_STORES_CAP: usize = 1024;
/// Default maximum concurrent active MVCC transactions per engine.
pub const MAX_ACTIVE_TXS: usize = 4096;
/// Default idle-in-transaction session timeout (5 minutes).
pub const DEFAULT_IDLE_IN_TX_TIMEOUT_MS: u64 = 5 * 60 * 1000;

/// Row lock mode requested by `SELECT ... FOR UPDATE` / `FOR SHARE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowLockMode {
    Share,
    Update,
}

/// Parameters for opening a new MVCC transaction via [`TxManager::begin`].
pub struct BeginTxParams {
    pub database: String,
    pub branch: Option<String>,
    pub isolation: RdbIsolationLevel,
    pub read_only: bool,
    pub store: Arc<Store>,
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
    pub last_activity_ms: u64,
    pub store: Arc<Store>,
    /// Buffered KV writes (`Some(v)` = Put, `None` = Delete).
    pub writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Point keys read by this transaction (for SSI rw-antidependency detection).
    pub read_keys: BTreeSet<Vec<u8>>,
    /// Table prefixes scanned by this transaction (predicate read set for SSI).
    pub read_prefixes: BTreeSet<Vec<u8>>,
    /// Newly allocated TOAST pointers (released on rollback or idle reap).
    pub allocated_toast: Vec<ExtentPtr>,
    /// Superseded/deleted TOAST pointers (released on commit).
    pub retired_toast: Vec<ExtentPtr>,
    /// Staged `aws_sqs.send_message(...)` outbox entries (persisted atomically on commit, dropped on rollback).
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

/// Coordinates active MVCC transactions, row locks, SI/SSI conflict checks, idle reaping,
/// persisted monotonic `commit_seq`, and atomic KV-persisted SQS outbox delivery.
pub struct TxManager {
    next_tx_id: AtomicU64,
    commit_seq: AtomicU64,
    max_active_txs: usize,
    idle_timeout_ms: u64,
    clock: Arc<dyn Clock>,
    observed_stores: ShardedCache<usize, ()>,
    inner: Mutex<TxManagerInner>,
}

impl Default for TxManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TxManager {
    pub fn new() -> Self {
        Self::with_limits(
            MAX_ACTIVE_TXS,
            DEFAULT_IDLE_IN_TX_TIMEOUT_MS,
            Arc::new(SystemClock),
        )
    }

    pub fn with_limits(max_active_txs: usize, idle_timeout_ms: u64, clock: Arc<dyn Clock>) -> Self {
        Self {
            next_tx_id: AtomicU64::new(1),
            commit_seq: AtomicU64::new(1),
            max_active_txs: max_active_txs.max(1),
            idle_timeout_ms,
            clock,
            observed_stores: ShardedCache::new(OBSERVED_STORES_CAP),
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

    pub fn active_tx_count(&self) -> usize {
        self.inner.lock().active.len()
    }

    pub fn active_lock_count(&self) -> usize {
        self.inner.lock().locks.len()
    }

    /// Monotonically recover `commit_seq` from the persisted system metadata key across `stores`.
    pub fn recover_from_stores(&self, stores: &[Arc<Store>]) -> RdbResult<u64> {
        for store in stores {
            let persisted = read_persisted_commit_seq(store).map_err(RdbError::from_model_error)?;
            if persisted > 0 {
                self.commit_seq.fetch_max(persisted, Ordering::AcqRel);
            }
            self.observed_stores.insert(Arc::as_ptr(store) as usize, ());
        }
        Ok(self.current_commit_seq())
    }

    fn ensure_store_seq_recovered(&self, store: &Arc<Store>) -> RdbResult<()> {
        let ptr_key = Arc::as_ptr(store) as usize;
        if self.observed_stores.get(&ptr_key).is_some() {
            return Ok(());
        }
        let persisted = read_persisted_commit_seq(store).map_err(RdbError::from_model_error)?;
        if persisted > 0 {
            self.commit_seq.fetch_max(persisted, Ordering::AcqRel);
        }
        self.observed_stores.insert(ptr_key, ());
        Ok(())
    }

    /// Roll back all active transactions idle for at least `idle_timeout_ms`, releasing their
    /// row locks and freeing all staged `allocated_toast` extents.
    pub fn reap_idle_transactions(&self, slab: &dyn SlabPort) -> usize {
        if self.idle_timeout_ms == 0 {
            return 0;
        }
        let now = self.clock.now_ms();
        let (reaped_count, abandoned_toast) = {
            let mut guard = self.inner.lock();
            reap_idle_locked(&mut guard, now, self.idle_timeout_ms)
        };
        if !abandoned_toast.is_empty() {
            let _ = slab.release_batch(&abandoned_toast);
        }
        reaped_count
    }

    pub fn begin(&self, params: BeginTxParams, slab: &dyn SlabPort) -> RdbResult<RdbTxId> {
        self.ensure_store_seq_recovered(&params.store)?;
        let now = self.clock.now_ms();
        let (result, abandoned_toast) = {
            let mut guard = self.inner.lock();
            let (_, abandoned_toast) = if self.idle_timeout_ms > 0 {
                reap_idle_locked(&mut guard, now, self.idle_timeout_ms)
            } else {
                (0, Vec::new())
            };
            if guard.active.len() >= self.max_active_txs {
                (
                    Err(RdbError::internal(format!(
                        "maximum active transactions limit ({}) reached",
                        self.max_active_txs
                    ))),
                    abandoned_toast,
                )
            } else {
                let tx_id = RdbTxId(self.next_tx_id.fetch_add(1, Ordering::AcqRel));
                let start_seq = self.commit_seq.load(Ordering::Acquire);
                let state = TxState {
                    tx_id,
                    database: params.database,
                    branch: params.branch,
                    isolation: params.isolation,
                    read_only: params.read_only,
                    start_seq,
                    last_activity_ms: now,
                    store: params.store,
                    writes: BTreeMap::new(),
                    read_keys: BTreeSet::new(),
                    read_prefixes: BTreeSet::new(),
                    allocated_toast: Vec::new(),
                    retired_toast: Vec::new(),
                    outbox: Vec::new(),
                    savepoints: Vec::new(),
                };
                guard.active.insert(tx_id, state);
                (Ok(tx_id), abandoned_toast)
            }
        };
        if !abandoned_toast.is_empty() {
            let _ = slab.release_batch(&abandoned_toast);
        }
        result
    }

    /// Execute `f` with mutable access to active transaction `tx_id`, refreshing its idle timer.
    pub fn with_tx_mut<T>(
        &self,
        tx_id: RdbTxId,
        f: impl FnOnce(&mut TxState) -> RdbResult<T>,
    ) -> RdbResult<T> {
        let now = self.clock.now_ms();
        let mut guard = self.inner.lock();
        let tx = guard.active.get_mut(&tx_id).ok_or_else(|| {
            RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
        })?;
        tx.last_activity_ms = now;
        f(tx)
    }

    /// Acquire a row-level lock (`FOR UPDATE` or `FOR SHARE`) for `tx_id`, failing closed with
    /// SQLSTATE `40001` (`serialization_failure`) if held incompatibly by another transaction.
    pub fn acquire_row_lock(&self, tx_id: RdbTxId, key: &[u8], mode: RowLockMode) -> RdbResult<()> {
        let now = self.clock.now_ms();
        let mut guard = self.inner.lock();
        let tx = guard.active.get_mut(&tx_id).ok_or_else(|| {
            RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
        })?;
        tx.last_activity_ms = now;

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
    /// `Store::commit_kv_ops` (persisting user writes + monotonic `commit_seq` + SQS outbox
    /// records), TOAST reference release, and delete-on-confirmed-delivery SQS dispatch.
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

            if !tx.outbox.is_empty() && sqs.is_none() {
                if !tx.allocated_toast.is_empty() {
                    let _ = slab.release_batch(&tx.allocated_toast);
                }
                return Err(RdbError::feature_not_supported(
                    "aws_sqs extension requires SqsPort wiring",
                ));
            }

            if let Err(conflict) = validate_mvcc_conflicts(&tx, &guard.history) {
                if !tx.allocated_toast.is_empty() {
                    let _ = slab.release_batch(&tx.allocated_toast);
                }
                return Err(conflict);
            }

            let new_seq = if tx.writes.is_empty() && tx.outbox.is_empty() {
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

        let mut outbox_kv: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(tx.outbox.len());
        for (idx, msg) in tx.outbox.iter().enumerate() {
            let key = encode_outbox_key(new_seq, tx.tx_id.0, idx as u32);
            let encoded = encode_outbox_record(msg).map_err(|err| {
                if !tx.allocated_toast.is_empty() {
                    let _ = slab.release_batch(&tx.allocated_toast);
                }
                RdbError::from_model_error(err)
            })?;
            outbox_kv.push((key, encoded));
        }

        if let Err(err) = commit_branch_mutations(
            &tx.store,
            tx.branch.as_deref(),
            new_seq,
            &mutations,
            &outbox_kv,
        ) {
            if !tx.allocated_toast.is_empty() {
                let _ = slab.release_batch(&tx.allocated_toast);
            }
            return Err(RdbError::from_model_error(err));
        }

        if !tx.retired_toast.is_empty() {
            let _ = slab.release_batch(&tx.retired_toast);
        }

        // Deliver atomically persisted outbox records and delete each key only on confirmation.
        // Any transient SQS error leaves the durable outbox key in `tx.store` for startup/background drain.
        if let Some(sqs_port) = sqs {
            for ((outbox_key, _), msg) in outbox_kv.iter().zip(tx.outbox.iter()) {
                if dispatch_outbox_message(sqs_port.as_ref(), msg)
                    .await
                    .is_ok()
                {
                    let _ = delete_outbox_key(&tx.store, outbox_key);
                }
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

fn reap_idle_locked(
    guard: &mut TxManagerInner,
    now_ms: u64,
    idle_timeout_ms: u64,
) -> (usize, Vec<ExtentPtr>) {
    let expired_ids: Vec<RdbTxId> = guard
        .active
        .iter()
        .filter(|(_, tx)| now_ms.saturating_sub(tx.last_activity_ms) >= idle_timeout_ms)
        .map(|(&id, _)| id)
        .collect();
    if expired_ids.is_empty() {
        return (0, Vec::new());
    }
    let mut abandoned_toast = Vec::new();
    for id in &expired_ids {
        release_locks_inner(&mut guard.locks, *id);
        if let Some(tx) = guard.active.remove(id) {
            abandoned_toast.extend(tx.allocated_toast);
        }
    }
    (expired_ids.len(), abandoned_toast)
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
