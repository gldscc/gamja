//! Interactive multi-statement distributed MVCC (`SI` & `SSI`) transaction manager
//! with `SAVEPOINT`, row-level `FOR UPDATE` / `FOR SHARE` locks, write-write & SSI
//! rw-antidependency conflict detection (`40001`), `StagedExtents` RAII TOAST lifecycle,
//! bounded active transactions + idle-in-transaction TTL reaping, monotonic persisted
//! `commit_seq`, and atomic KV-persisted `aws_sqs` outbox delivery.

pub mod outbox;

pub use outbox::{
    RDB_OUTBOX_PREFIX, delete_outbox_key, dispatch_outbox_message, drain_outbox_for_store,
    list_persisted_outbox,
};

use crate::storage::{
    branch_io::{LogicalMutation, commit_branch_mutations, read_persisted_commit_seq},
    keys::is_rdb_row_key,
    tuple::collect_toast_ptrs_raw,
};
use contracts::{
    rdb::{RdbError, RdbIsolationLevel, RdbOutboxMessage, RdbResult, RdbTxId},
    slab::{ExtentPtr, SlabPort, StagedExtents},
    sqs::SqsPort,
};
use model::{
    cache::ShardedCache,
    time::{Clock, SystemClock},
};
use outbox::{encode_outbox_key, encode_outbox_record};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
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
    pub slab: Arc<dyn SlabPort>,
}

/// Snapshot of a transaction's staged state for `SAVEPOINT <name>` / `ROLLBACK TO SAVEPOINT`.
#[derive(Clone, Debug)]
struct SavepointFrame {
    name: String,
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    allocated_toast_len: usize,
    outbox: Vec<RdbOutboxMessage>,
}

/// Active interactive MVCC transaction state.
///
/// Newly allocated TOAST extents are owned by [`StagedExtents`], guaranteeing automatic
/// `SlabPort::release_batch` rollback on abort, conflict, idle reap, or KV commit failure.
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
    /// RAII guard owning newly allocated TOAST pointers (released automatically on drop).
    pub allocated_toast: StagedExtents,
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
            allocated_toast_len: self.allocated_toast.len(),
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

    /// Roll back to `name`, truncating and immediately releasing any TOAST extents allocated
    /// after that savepoint via [`StagedExtents::truncate_and_release`].
    pub fn rollback_to_savepoint(&mut self, name: &str) -> RdbResult<()> {
        let target = name.to_ascii_lowercase();
        let pos = self
            .savepoints
            .iter()
            .rposition(|sp| sp.name == target)
            .ok_or_else(|| {
                RdbError::undefined_object(format!("savepoint \"{name}\" does not exist"))
            })?;
        let frame = self.savepoints[pos].clone();
        self.allocated_toast
            .truncate_and_release(frame.allocated_toast_len);
        self.writes = frame.writes;
        self.outbox = frame.outbox;
        self.savepoints.truncate(pos + 1);
        Ok(())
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

    /// Allocate the next monotonic commit sequence for DDL mutations (`TRUNCATE`/`DROP` under branch pins).
    pub fn next_ddl_commit_seq(&self) -> u64 {
        self.commit_seq.fetch_add(1, Ordering::AcqRel) + 1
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
    /// row locks and automatically freeing all staged TOAST extents on `Drop`.
    pub fn reap_idle_transactions(&self) -> usize {
        if self.idle_timeout_ms == 0 {
            return 0;
        }
        let now = self.clock.now_ms();
        // Collect expired `TxState`s under lock and drop outside lock so `StagedExtents::drop`
        // releases TOAST extents without holding the MVCC mutex.
        let expired = {
            let mut guard = self.inner.lock();
            reap_idle_locked(&mut guard, now, self.idle_timeout_ms)
        };
        let count = expired.len();
        drop(expired);
        count
    }

    pub fn begin(&self, params: BeginTxParams) -> RdbResult<RdbTxId> {
        self.ensure_store_seq_recovered(&params.store)?;
        let now = self.clock.now_ms();
        let (result, expired) = {
            let mut guard = self.inner.lock();
            let expired = if self.idle_timeout_ms > 0 {
                reap_idle_locked(&mut guard, now, self.idle_timeout_ms)
            } else {
                Vec::new()
            };
            if guard.active.len() >= self.max_active_txs {
                (
                    Err(RdbError::internal(format!(
                        "maximum active transactions limit ({}) reached",
                        self.max_active_txs
                    ))),
                    expired,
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
                    allocated_toast: StagedExtents::new(params.slab),
                    outbox: Vec::new(),
                    savepoints: Vec::new(),
                };
                guard.active.insert(tx_id, state);
                (Ok(tx_id), expired)
            }
        };
        drop(expired);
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
    /// records), branch-safe TOAST reference release, and delete-on-confirmed-delivery SQS dispatch.
    ///
    /// Any error before KV commit succeeds drops `tx` and automatically releases all staged
    /// TOAST extents via [`StagedExtents`].
    pub async fn commit(
        &self,
        tx_id: RdbTxId,
        slab: &dyn SlabPort,
        sqs: Option<&Arc<dyn SqsPort>>,
    ) -> RdbResult<u64> {
        let (mut tx, new_seq) = {
            let mut guard = self.inner.lock();
            let tx = guard.active.remove(&tx_id).ok_or_else(|| {
                RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
            })?;
            release_locks_inner(&mut guard.locks, tx_id);

            if !tx.outbox.is_empty() && sqs.is_none() {
                drop(guard);
                drop(tx);
                return Err(RdbError::feature_not_supported(
                    "aws_sqs extension requires SqsPort wiring",
                ));
            }

            if let Err(conflict) = validate_mvcc_conflicts(&tx, &guard.history) {
                drop(guard);
                drop(tx);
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
            let encoded = encode_outbox_record(msg).map_err(RdbError::from_model_error)?;
            outbox_kv.push((key, encoded));
        }

        let outcome = commit_branch_mutations(
            &tx.store,
            tx.branch.as_deref(),
            new_seq,
            &mutations,
            &outbox_kv,
        )
        .map_err(RdbError::from_model_error)?;

        // KV commit succeeded: disarm the RAII guard and compute exact unreferenced TOAST
        // pointers (intra-tx superseded allocations + unpinned pre-image pointers).
        let committed_allocs = tx.allocated_toast.disarm_after_kv_commit();
        let mut to_release = outcome.retired_toast_to_release;
        if !committed_allocs.is_empty() {
            to_release.extend(superseded_intra_tx_toast(&tx.writes, &committed_allocs)?);
        }
        if !to_release.is_empty() {
            let _ = slab.release_batch(&to_release);
        }

        // Deliver atomically persisted outbox records and delete each key only on confirmation.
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

    /// Roll back `tx_id`, discarding buffered writes & outbox messages and automatically
    /// releasing allocated TOAST extents on `Drop`.
    pub fn rollback(&self, tx_id: RdbTxId) -> RdbResult<()> {
        let tx = {
            let mut guard = self.inner.lock();
            release_locks_inner(&mut guard.locks, tx_id);
            guard.active.remove(&tx_id)
        };
        drop(tx);
        Ok(())
    }
}

/// Multiset difference `committed_allocs \ live_in_writes`: releases any TOAST extent allocated
/// earlier in the transaction that was subsequently overwritten or deleted before `COMMIT`.
fn superseded_intra_tx_toast(
    writes: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    committed_allocs: &[ExtentPtr],
) -> RdbResult<Vec<ExtentPtr>> {
    let mut live_counts: HashMap<ExtentPtr, usize> = HashMap::new();
    for (k, v) in writes {
        if is_rdb_row_key(k)
            && let Some(raw) = v.as_deref()
        {
            for ptr in collect_toast_ptrs_raw(raw).map_err(RdbError::from_model_error)? {
                *live_counts.entry(ptr).or_insert(0) += 1;
            }
        }
    }
    let mut superseded = Vec::new();
    for &ptr in committed_allocs {
        if let Some(cnt) = live_counts.get_mut(&ptr)
            && *cnt > 0
        {
            *cnt -= 1;
        } else {
            superseded.push(ptr);
        }
    }
    Ok(superseded)
}

fn reap_idle_locked(guard: &mut TxManagerInner, now_ms: u64, idle_timeout_ms: u64) -> Vec<TxState> {
    let expired_ids: Vec<RdbTxId> = guard
        .active
        .iter()
        .filter(|(_, tx)| now_ms.saturating_sub(tx.last_activity_ms) >= idle_timeout_ms)
        .map(|(&id, _)| id)
        .collect();
    if expired_ids.is_empty() {
        return Vec::new();
    }
    let mut expired = Vec::with_capacity(expired_ids.len());
    for id in &expired_ids {
        release_locks_inner(&mut guard.locks, *id);
        if let Some(tx) = guard.active.remove(id) {
            expired.push(tx);
        }
    }
    expired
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
        if matches!(
            tx.isolation,
            RdbIsolationLevel::RepeatableRead | RdbIsolationLevel::Serializable
        ) && tx.writes.keys().any(|k| committed.write_keys.contains(k))
        {
            return Err(RdbError::serialization_failure(
                "could not serialize access due to concurrent update (write-write conflict)",
            ));
        }

        if tx.isolation == RdbIsolationLevel::Serializable {
            let concurrent_overlap = committed.commit_seq > tx.start_seq;
            if concurrent_overlap {
                let tx_read_conflict = committed
                    .write_keys
                    .iter()
                    .any(|wk| key_matches_reads(wk, &tx.read_keys, &tx.read_prefixes));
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
