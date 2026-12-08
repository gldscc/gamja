//! Per-transaction buffered state: KV write buffer, SSI read sets, RAII TOAST staging,
//! transactional `pgvector` ops, `SAVEPOINT` stack, and statement-level atomicity checkpoints.

use crate::vector_idx::VectorIndexKey;
use contracts::{
    rdb::{RdbError, RdbIsolationLevel, RdbOutboxMessage, RdbResult, RdbTxId},
    slab::{SlabPort, StagedExtents},
    storage::KvDurabilityPort,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use volume::Store;

/// Row lock mode requested by `SELECT ... FOR UPDATE` / `FOR SHARE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowLockMode {
    Share,
    Update,
}

/// Branch-scoped canonical key for exclusive transaction-scoped unique-key reservations.
/// Scoping by `(branch, key)` isolates independent COW branches from false conflicts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UniqueReservationKey {
    pub branch: Option<String>,
    pub key: Vec<u8>,
}

/// Error classification when a transaction attempts to reserve a unique key held by another
/// active or committing transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UniqueConflictPolicy {
    /// Claiming a unique value (`INSERT` / `UPDATE`) fails closed with SQLSTATE `23505`.
    UniqueViolation,
    /// Deleting a row whose unique key is reserved by another active transaction fails closed
    /// with SQLSTATE `40001`.
    SerializationFailure,
}

/// Staged `pgvector` index mutation buffered inside an active [`TxState`] and applied
/// atomically only upon `COMMIT` (cleanly discarded on `ROLLBACK`, conflict, or statement error).
#[derive(Clone, Debug)]
pub enum StagedVectorOp {
    Upsert {
        key: VectorIndexKey,
        pk: Vec<u8>,
        vec: Vec<f32>,
    },
    Delete {
        key: VectorIndexKey,
        pk: Vec<u8>,
    },
}

/// Parameters for opening a new MVCC transaction via [`super::TxManager::begin`].
pub struct BeginTxParams {
    pub database: String,
    pub branch: Option<String>,
    pub isolation: RdbIsolationLevel,
    pub read_only: bool,
    pub store: Arc<Store>,
    pub slab: Arc<dyn SlabPort>,
    pub durability: Arc<dyn KvDurabilityPort>,
}

/// Snapshot of a transaction's staged state for `SAVEPOINT <name>` / `ROLLBACK TO SAVEPOINT`.
#[derive(Clone, Debug)]
struct SavepointFrame {
    name: String,
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    allocated_toast_len: usize,
    outbox: Vec<RdbOutboxMessage>,
    staged_vector_ops_len: usize,
    unique_reservations: BTreeSet<UniqueReservationKey>,
}

/// Internal statement-level atomicity checkpoint so a mid-statement constraint violation inside
/// an explicit `BEGIN ... COMMIT` transaction never leaves partial KV writes, TOAST extents,
/// outbox entries, staged `pgvector` mutations, or leaked unique-key reservations behind.
#[derive(Clone, Debug)]
pub struct StatementCheckpoint {
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    allocated_toast_len: usize,
    outbox_len: usize,
    staged_vector_ops_len: usize,
    unique_reservations: BTreeSet<UniqueReservationKey>,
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
    pub durability: Arc<dyn KvDurabilityPort>,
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
    /// Staged `pgvector` index mutations (applied atomically on commit, discarded on rollback).
    pub staged_vector_ops: Vec<StagedVectorOp>,
    /// Exclusive unique-key reservations owned by this transaction until commit/rollback/restore.
    pub(super) unique_reservations: BTreeSet<UniqueReservationKey>,
    /// Named savepoint stack.
    savepoints: Vec<SavepointFrame>,
}

impl TxState {
    pub(super) fn new(tx_id: RdbTxId, start_seq: u64, now_ms: u64, params: BeginTxParams) -> Self {
        Self {
            tx_id,
            database: params.database,
            branch: params.branch,
            isolation: params.isolation,
            read_only: params.read_only,
            start_seq,
            last_activity_ms: now_ms,
            store: params.store,
            durability: params.durability,
            writes: BTreeMap::new(),
            read_keys: BTreeSet::new(),
            read_prefixes: BTreeSet::new(),
            allocated_toast: StagedExtents::new(params.slab),
            outbox: Vec::new(),
            staged_vector_ops: Vec::new(),
            unique_reservations: BTreeSet::new(),
            savepoints: Vec::new(),
        }
    }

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

    pub fn stage_vector_upsert(&mut self, key: VectorIndexKey, pk: Vec<u8>, vec: Vec<f32>) {
        self.staged_vector_ops
            .push(StagedVectorOp::Upsert { key, pk, vec });
    }

    pub fn stage_vector_delete(&mut self, key: VectorIndexKey, pk: Vec<u8>) {
        self.staged_vector_ops
            .push(StagedVectorOp::Delete { key, pk });
    }

    /// Capture a statement-level rollback checkpoint before executing a DML statement.
    pub fn checkpoint_statement(&self) -> StatementCheckpoint {
        StatementCheckpoint {
            writes: self.writes.clone(),
            allocated_toast_len: self.allocated_toast.len(),
            outbox_len: self.outbox.len(),
            staged_vector_ops_len: self.staged_vector_ops.len(),
            unique_reservations: self.unique_reservations.clone(),
        }
    }

    /// Restore a statement-level checkpoint on mid-statement error, immediately releasing
    /// any TOAST extents allocated by the failed statement, discarding its staged vector ops,
    /// and returning any unique-key reservations acquired during the failed statement.
    pub(super) fn restore_statement(
        &mut self,
        cp: StatementCheckpoint,
    ) -> Vec<UniqueReservationKey> {
        self.allocated_toast
            .truncate_and_release(cp.allocated_toast_len);
        self.writes = cp.writes;
        self.outbox.truncate(cp.outbox_len);
        self.staged_vector_ops.truncate(cp.staged_vector_ops_len);
        let released: Vec<UniqueReservationKey> = self
            .unique_reservations
            .difference(&cp.unique_reservations)
            .cloned()
            .collect();
        self.unique_reservations = cp.unique_reservations;
        released
    }

    pub fn create_savepoint(&mut self, name: &str) {
        self.savepoints.push(SavepointFrame {
            name: name.to_ascii_lowercase(),
            writes: self.writes.clone(),
            allocated_toast_len: self.allocated_toast.len(),
            outbox: self.outbox.clone(),
            staged_vector_ops_len: self.staged_vector_ops.len(),
            unique_reservations: self.unique_reservations.clone(),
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
    /// after that savepoint via [`StagedExtents::truncate_and_release`], discarding staged
    /// `pgvector` mutations, and returning unique-key reservations acquired after the savepoint.
    pub(super) fn rollback_to_savepoint(
        &mut self,
        name: &str,
    ) -> RdbResult<Vec<UniqueReservationKey>> {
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
        self.staged_vector_ops.truncate(frame.staged_vector_ops_len);
        let released: Vec<UniqueReservationKey> = self
            .unique_reservations
            .difference(&frame.unique_reservations)
            .cloned()
            .collect();
        self.unique_reservations = frame.unique_reservations;
        self.savepoints.truncate(pos + 1);
        Ok(released)
    }
}
