//! Interactive multi-statement distributed MVCC (`SI` & `SSI`) transaction manager
//! with `SAVEPOINT`, row-level `FOR UPDATE` / `FOR SHARE` locks, write-write & SSI
//! rw-antidependency conflict detection (`40001`), `StagedExtents` RAII TOAST lifecycle,
//! bounded active transactions + idle-in-transaction TTL reaping, monotonic persisted
//! `commit_seq`, and atomic KV-persisted `aws_sqs` outbox delivery.

mod conflicts;
pub mod outbox;
mod tx_state;

use conflicts::{
    CommittedTxRecord, LockEntry, release_locks_inner, release_unique_reservations_keys,
    validate_mvcc_conflicts,
};

pub use outbox::{
    RDB_OUTBOX_PREFIX, delete_outbox_key, delete_outbox_key_durable, dispatch_outbox_message,
    drain_outbox_for_store, drain_outbox_for_store_durable, list_persisted_outbox,
};
pub use tx_state::{
    BeginTxParams, RowLockMode, StagedVectorOp, StatementCheckpoint, TxState, UniqueConflictPolicy,
    UniqueReservationKey,
};

use crate::{
    storage::branch_io::{
        BranchCommitRequest, CommitOutcome, LogicalMutation, StoreCommitGuard,
        commit_branch_mutations_locked, read_persisted_commit_seq, store_commit_lock,
        superseded_intra_tx_toast,
    },
    vector_idx::VectorIndexRegistry,
};
use contracts::{
    rdb::{RdbError, RdbIsolationLevel, RdbResult, RdbTxId},
    slab::SlabPort,
    sqs::SqsPort,
    storage::KvDurabilityPort,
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

struct TxManagerInner {
    active: BTreeMap<RdbTxId, TxState>,
    history: VecDeque<CommittedTxRecord>,
    locks: BTreeMap<Vec<u8>, LockEntry>,
    /// Exclusive transaction-scoped unique-key reservations held from DML check through
    /// durable KV commit completion (or rollback / statement restore / savepoint rollback / reap).
    unique_reservations: BTreeMap<UniqueReservationKey, RdbTxId>,
}

/// RAII guard releasing a committing transaction's unique-key reservations after durable KV
/// persistence completes (or immediately on KV commit error / unwind).
struct UniqueReservationGuard<'a> {
    inner: &'a Mutex<TxManagerInner>,
    tx_id: RdbTxId,
    keys: BTreeSet<UniqueReservationKey>,
}

impl Drop for UniqueReservationGuard<'_> {
    fn drop(&mut self) {
        if self.keys.is_empty() {
            return;
        }
        let mut guard = self.inner.lock();
        release_unique_reservations_keys(&mut guard.unique_reservations, self.tx_id, &self.keys);
    }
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
                unique_reservations: BTreeMap::new(),
            }),
        }
    }

    pub fn current_commit_seq(&self) -> u64 {
        self.commit_seq.load(Ordering::Acquire)
    }

    /// Atomically allocate the next monotonic DDL `commit_seq` and publish `mutations` to `store`
    /// under the authoritative per-store commit serialization boundary.
    pub fn commit_ddl_mutations(
        &self,
        store: &Arc<Store>,
        durability: &dyn KvDurabilityPort,
        scope_id: Option<u64>,
        branch_name: Option<&str>,
        mutations: &[LogicalMutation],
    ) -> RdbResult<CommitOutcome> {
        if mutations.is_empty() {
            return Ok(CommitOutcome::default());
        }
        let store_lock = store_commit_lock(store);
        let store_guard = store_lock.lock();
        self.ensure_store_seq_recovered(store)?;
        let seq = self.commit_seq.fetch_add(1, Ordering::AcqRel) + 1;
        commit_branch_mutations_locked(
            &store_guard,
            BranchCommitRequest {
                store,
                durability,
                scope_id: scope_id.unwrap_or(seq),
                branch_name,
                commit_seq: seq,
                mutations,
                outbox_records: &[],
            },
        )
        .map_err(RdbError::from_model_error)
    }

    pub fn active_tx_count(&self) -> usize {
        self.inner.lock().active.len()
    }

    pub fn active_lock_count(&self) -> usize {
        self.inner.lock().locks.len()
    }

    pub fn active_unique_reservation_count(&self) -> usize {
        self.inner.lock().unique_reservations.len()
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
                let state = TxState::new(tx_id, start_seq, now, params);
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

    /// Atomically acquire exclusive transaction-scoped reservations for `keys` in canonical
    /// lexicographical order. Re-entrant for keys already reserved by `tx_id`; all-or-nothing
    /// fail-closed (no partial reservations, zero blocking/deadlock) if any key is held by
    /// another active or committing transaction.
    pub fn reserve_unique_keys(
        &self,
        tx_id: RdbTxId,
        keys: &[(Vec<u8>, String)],
        policy: UniqueConflictPolicy,
    ) -> RdbResult<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut canonical: Vec<(&[u8], &str)> = keys
            .iter()
            .map(|(k, name)| (k.as_slice(), name.as_str()))
            .collect();
        canonical.sort_by(|a, b| a.0.cmp(b.0));
        canonical.dedup_by(|a, b| a.0 == b.0);

        let now = self.clock.now_ms();
        let mut guard = self.inner.lock();
        let branch = {
            let tx = guard.active.get_mut(&tx_id).ok_or_else(|| {
                RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
            })?;
            tx.last_activity_ms = now;
            tx.branch.clone()
        };

        let mut rkeys = Vec::with_capacity(canonical.len());
        for (raw_key, index_name) in canonical {
            let rkey = UniqueReservationKey {
                branch: branch.clone(),
                key: raw_key.to_vec(),
            };
            if let Some(&holder) = guard.unique_reservations.get(&rkey)
                && holder != tx_id
            {
                return Err(match policy {
                    UniqueConflictPolicy::UniqueViolation => RdbError::unique_violation(format!(
                        "duplicate key value violates unique index \"{index_name}\""
                    )),
                    UniqueConflictPolicy::SerializationFailure => RdbError::serialization_failure(
                        "could not serialize access due to concurrent unique key modification",
                    ),
                });
            }
            rkeys.push(rkey);
        }

        for rkey in &rkeys {
            guard.unique_reservations.insert(rkey.clone(), tx_id);
        }
        if let Some(tx) = guard.active.get_mut(&tx_id) {
            for rkey in rkeys {
                tx.unique_reservations.insert(rkey);
            }
        }
        Ok(())
    }

    /// Restore a statement-level checkpoint on mid-statement error, releasing any TOAST extents
    /// and unique-key reservations acquired during the failed statement.
    pub fn restore_statement(&self, tx_id: RdbTxId, cp: StatementCheckpoint) -> RdbResult<()> {
        let now = self.clock.now_ms();
        let mut guard = self.inner.lock();
        let released = {
            let tx = guard.active.get_mut(&tx_id).ok_or_else(|| {
                RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
            })?;
            tx.last_activity_ms = now;
            tx.restore_statement(cp)
        };
        release_unique_reservations_keys(&mut guard.unique_reservations, tx_id, &released);
        Ok(())
    }

    /// Roll back `tx_id` to `SAVEPOINT <name>`, releasing any TOAST extents and unique-key
    /// reservations acquired after that savepoint.
    pub fn rollback_to_savepoint(&self, tx_id: RdbTxId, name: &str) -> RdbResult<()> {
        let now = self.clock.now_ms();
        let mut guard = self.inner.lock();
        let released = {
            let tx = guard.active.get_mut(&tx_id).ok_or_else(|| {
                RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
            })?;
            tx.last_activity_ms = now;
            tx.rollback_to_savepoint(name)?
        };
        release_unique_reservations_keys(&mut guard.unique_reservations, tx_id, &released);
        Ok(())
    }

    /// Commit `tx_id` with full SI write-write and SSI rw-antidependency validation, atomic
    /// `Store::commit_kv_ops` (persisting user writes + monotonic `commit_seq` + SQS outbox
    /// records), branch-safe TOAST reference release, and delete-on-confirmed-delivery SQS dispatch.
    ///
    /// Exclusive unique-key reservations remain held across `commit_branch_mutations_durable` via
    /// [`UniqueReservationGuard`] so no concurrent transaction can observe an absent key before
    /// durable KV persistence finishes. Any error before KV commit succeeds drops `tx` and
    /// automatically releases all staged TOAST extents and unique-key reservations.
    pub async fn commit(
        &self,
        tx_id: RdbTxId,
        slab: &dyn SlabPort,
        sqs: Option<&Arc<dyn SqsPort>>,
        vector_indexes: &VectorIndexRegistry,
    ) -> RdbResult<u64> {
        // Peek the target store before acquiring the per-store commit lock so we always follow
        // canonical lock order: `StoreCommitGuard` (Level 1) -> `TxManager::inner` (Level 2)
        // -> `Store` / `KvDurabilityPort` (Level 3).
        let store = {
            let guard = self.inner.lock();
            let tx = guard.active.get(&tx_id).ok_or_else(|| {
                RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
            })?;
            Arc::clone(&tx.store)
        };

        // Synchronous store-serialized commit phase. `store_guard` is explicitly released before
        // `reservation_guard` (and before any error propagation / async SQS outbox dispatch),
        // while `reservation_guard` remains held across `publish_tx_locked` so no concurrent
        // transaction can observe an absent unique key before durable KV persistence completes.
        let (mut tx, new_seq, outbox_kv, outcome) = {
            let store_lock = store_commit_lock(&store);
            let store_guard = store_lock.lock();

            let (tx, new_seq, reservation_guard) = {
                let mut guard = self.inner.lock();
                let tx = guard.active.remove(&tx_id).ok_or_else(|| {
                    RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
                })?;
                release_locks_inner(&mut guard.locks, tx_id);

                if !tx.outbox.is_empty() && sqs.is_none() {
                    release_unique_reservations_keys(
                        &mut guard.unique_reservations,
                        tx_id,
                        &tx.unique_reservations,
                    );
                    drop(guard);
                    drop(store_guard);
                    drop(tx);
                    return Err(RdbError::feature_not_supported(
                        "aws_sqs extension requires SqsPort wiring",
                    ));
                }

                if let Err(conflict) = validate_mvcc_conflicts(&tx, &guard.history) {
                    release_unique_reservations_keys(
                        &mut guard.unique_reservations,
                        tx_id,
                        &tx.unique_reservations,
                    );
                    drop(guard);
                    drop(store_guard);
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
                let reservation_guard = UniqueReservationGuard {
                    inner: &self.inner,
                    tx_id,
                    keys: tx.unique_reservations.clone(),
                };
                (tx, new_seq, reservation_guard)
            };

            let publish_res = publish_tx_locked(&store_guard, &tx, new_seq);
            drop(store_guard);
            // Durable KV commit completed (or failed): release unique-key reservations now.
            drop(reservation_guard);
            let (outbox_kv, outcome) = publish_res?;
            (tx, new_seq, outbox_kv, outcome)
        };

        // KV commit succeeded: disarm the RAII guard and compute exact unreferenced TOAST
        // pointers (intra-tx superseded allocations + unpinned pre-image pointers).
        let committed_allocs = tx.allocated_toast.disarm_after_kv_commit();
        let mut to_release = outcome.retired_toast_to_release;
        if !committed_allocs.is_empty() {
            to_release.extend(
                superseded_intra_tx_toast(&tx.writes, &committed_allocs)
                    .map_err(RdbError::from_model_error)?,
            );
        }
        if !to_release.is_empty() {
            let _ = slab.release_batch(&to_release);
        }

        // Apply staged `pgvector` index mutations atomically only after durable KV commit.
        for op in &tx.staged_vector_ops {
            match op {
                StagedVectorOp::Upsert { key, pk, vec } => {
                    vector_indexes.upsert(*key, pk.clone(), vec.clone(), &tx.store, slab)?;
                }
                StagedVectorOp::Delete { key, pk } => {
                    vector_indexes.delete(*key, pk, &tx.store, slab)?;
                }
            }
        }

        // Deliver atomically persisted outbox records and delete each key only on confirmation.
        if let Some(sqs_port) = sqs {
            for ((outbox_key, _), msg) in outbox_kv.iter().zip(tx.outbox.iter()) {
                if dispatch_outbox_message(sqs_port.as_ref(), msg)
                    .await
                    .is_ok()
                {
                    let _ =
                        delete_outbox_key_durable(&tx.store, tx.durability.as_ref(), outbox_key);
                }
            }
        }
        Ok(new_seq)
    }

    /// Roll back `tx_id`, discarding buffered writes & outbox messages, releasing row locks and
    /// unique-key reservations, and automatically releasing allocated TOAST extents on `Drop`.
    pub fn rollback(&self, tx_id: RdbTxId) -> RdbResult<()> {
        let tx = {
            let mut guard = self.inner.lock();
            release_locks_inner(&mut guard.locks, tx_id);
            let tx = guard.active.remove(&tx_id);
            if let Some(ref state) = tx {
                release_unique_reservations_keys(
                    &mut guard.unique_reservations,
                    tx_id,
                    &state.unique_reservations,
                );
            }
            tx
        };
        drop(tx);
        Ok(())
    }
}

type OutboxKvRecords = Vec<(Vec<u8>, Vec<u8>)>;

fn publish_tx_locked(
    store_guard: &StoreCommitGuard<'_>,
    tx: &TxState,
    new_seq: u64,
) -> RdbResult<(OutboxKvRecords, CommitOutcome)> {
    if tx.writes.is_empty() && tx.outbox.is_empty() {
        return Ok((Vec::new(), CommitOutcome::default()));
    }
    let mutations: Vec<LogicalMutation> = tx
        .writes
        .iter()
        .map(|(k, v)| match v {
            Some(bytes) => LogicalMutation::Put(k.clone(), bytes.clone()),
            None => LogicalMutation::Delete(k.clone()),
        })
        .collect();

    let mut outbox_kv: OutboxKvRecords = Vec::with_capacity(tx.outbox.len());
    for (idx, msg) in tx.outbox.iter().enumerate() {
        let key = encode_outbox_key(new_seq, tx.tx_id.0, idx as u32);
        let encoded = encode_outbox_record(msg).map_err(RdbError::from_model_error)?;
        outbox_kv.push((key, encoded));
    }

    let outcome = commit_branch_mutations_locked(
        store_guard,
        BranchCommitRequest {
            store: &tx.store,
            durability: tx.durability.as_ref(),
            scope_id: tx.tx_id.0,
            branch_name: tx.branch.as_deref(),
            commit_seq: new_seq,
            mutations: &mutations,
            outbox_records: &outbox_kv,
        },
    )
    .map_err(RdbError::from_model_error)?;
    Ok((outbox_kv, outcome))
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
            release_unique_reservations_keys(
                &mut guard.unique_reservations,
                *id,
                &tx.unique_reservations,
            );
            expired.push(tx);
        }
    }
    expired
}
