//! Durable `gamja-controller` state store:
//! - 64 MiB sparse `volume::Store` + `kv::Database` (`NAMESPACE = b"gamja-controller"`)
//! - Bounded 4 MiB local `CatchupLog` file (`catchup.log`) for Raft-lite quorum replication
//! - Wait-free `ArcSwap<ControllerReadSnapshot>` read projections separated from writer/WAL I/O
//! - Zero `pool` dependency, zero external database.

mod apply;
mod apply_agents;
mod apply_autopilot;
mod apply_autorag;
mod apply_branches;
mod apply_cluster;
mod apply_ops;
mod apply_pki;
mod apply_projections;
mod apply_shield;
mod apply_tables;
mod catchup;
mod commands;
mod queries;
mod queries_ops;
mod replication;
mod snapshot;

#[cfg(test)]
mod tests;

pub use commands::{
    AgentRoleUpdate, ApplyOutcome, CommandDomain, ControllerCommand, RaftMeta, RejectedKind,
    StoredExternalAuthConfig, StoredHookConfig,
};
pub use snapshot::{PartitionDirectory, TableCatalog, default_cluster_feature_gate};

use crate::config::{DEFAULT_STATE_CAPACITY_BYTES, MIN_STATE_CAPACITY_BYTES};
use arc_swap::ArcSwap;
use catchup::CatchupLog;
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use kv::{Database, Table, TableDefinition};
use model::{Error, Result};
use serde::Serialize;
use snapshot::{ControllerReadSnapshot, build_snapshot_from_db};
use std::{
    fs, io,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
};
use transport::control::Placement;
use volume::{Limits, Store, device::Group};

/// KV database namespace for `gamja-controller` state.
pub const NAMESPACE: &[u8] = b"gamja-controller";

/// Default sparse `volume::Store` backing capacity (64 MiB).
pub const STATE_CAPACITY_BYTES: u64 = DEFAULT_STATE_CAPACITY_BYTES;

/// Bounded `TopologyDelta` history ring buffer capacity.
pub const MAX_DELTA_RING: usize = 4096;

/// Bounded immutable audit ring buffer capacity.
pub const MAX_AUDIT_RING_ENTRIES: usize = contracts::controller::MAX_AUDIT_LOG_RING;

/// Bounded local catch-up log ceiling (4 MiB).
pub const MAX_CATCHUP_LOG_BYTES: usize = 4 * 1024 * 1024;

pub(super) const MAX_RECORDS: u64 = 65_536;
pub(super) const COMMAND_MUTATION_TAG: &[u8] = b"CTL1";

pub(super) const RAFT_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("raft_meta");
pub(super) const OWNERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("owners");
pub(super) const PLACEMENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("placements");
pub(super) const CLAIMS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("claims");
pub(super) const AGENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("agents");
pub(super) const REPLICA_GROUPS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("replica_groups");
pub(super) const CA_STATE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("ca_state");
pub(super) const ISSUED_CERTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("issued_certs");
pub(super) const JOIN_TOKENS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("join_tokens");
pub(super) const AUDIT_LOG: TableDefinition<&[u8], &[u8]> = TableDefinition::new("audit_log");
pub(super) const TABLE_CATALOG: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("table_catalog");
pub(super) const PARTITION_DIRECTORIES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("partition_directories");
pub(super) const PLACEMENT_POLICIES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("placement_policies");
pub(super) const OUTBOX_EVENTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("outbox_events");
pub(super) const HOOK_CONFIGS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("hook_configs");
pub(super) const HOOK_DLQ: TableDefinition<&[u8], &[u8]> = TableDefinition::new("hook_dlq");
pub(super) const TENANT_QUOTAS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("tenant_quotas");
pub(super) const ILM_POLICIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("ilm_policies");
pub(super) const SNAPSHOT_SCHEDULES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("snapshot_schedules");
pub(super) const OPS_STATE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("ops_state");

pub(super) const MAX_OUTBOX_EVENTS: usize = 4096;
pub(super) const META_KEY: &[u8] = b"meta";
pub(super) const CA_ROOT_KEY: &[u8] = b"root";
pub(super) const OPS_FEATURE_GATE_KEY: &[u8] = b"feature_gate";
pub(super) const OPS_EXTERNAL_AUTH_KEY: &[u8] = b"external_auth";

/// Durable controller storage engine (KV database + bounded 4 MiB catch-up log).
pub struct ControllerStore {
    pub(in crate::store) group_id: ReplicaGroupId,
    pub(in crate::store) replica_id: ReplicaId,
    pub(in crate::store) state_capacity_bytes: u64,
    pub(in crate::store) wal_syncs: Arc<AtomicU64>,
    pub(in crate::store) db: Database,
    pub(in crate::store) inner: Mutex<StoreInner>,
    pub(in crate::store) snapshot: ArcSwap<ControllerReadSnapshot>,
    pub(in crate::store) outbox_tx:
        tokio::sync::broadcast::Sender<contracts::events::OutboxEventRecord>,
    #[cfg(test)]
    pub(in crate::store) fail_persist_term: std::sync::atomic::AtomicBool,
}

pub(in crate::store) struct StoreInner {
    pub(in crate::store) meta: RaftMeta,
    pub(in crate::store) log: CatchupLog,
}

impl ControllerStore {
    /// Open or initialize the controller's default 64 MiB sparse `volume::Store` + KV tables + catch-up log.
    pub fn open(state_dir: &Path, group_id: ReplicaGroupId, replica_id: ReplicaId) -> Result<Self> {
        Self::open_with_capacity(state_dir, group_id, replica_id, STATE_CAPACITY_BYTES)
    }

    /// Open or initialize the controller's sparse `volume::Store` with configurable `state_capacity_bytes`.
    pub fn open_with_capacity(
        state_dir: &Path,
        group_id: ReplicaGroupId,
        replica_id: ReplicaId,
        state_capacity_bytes: u64,
    ) -> Result<Self> {
        if !state_dir.is_absolute() {
            return Err(Error::InvalidArgument(
                "controller state_dir must be absolute",
            ));
        }
        if state_capacity_bytes < MIN_STATE_CAPACITY_BYTES {
            return Err(Error::InvalidArgument(
                "controller state_capacity_bytes must be >= 4 MiB",
            ));
        }
        fs::create_dir_all(state_dir)?;
        let store_path = state_dir.join("controller.img");
        let log_path = state_dir.join("catchup.log");

        let db = Database::raw(
            open_or_create_store(&store_path, state_capacity_bytes)?,
            NAMESPACE,
        )?;
        let tx = db.begin_write()?;
        tx.open_table(RAFT_META)?;
        tx.open_table(OWNERS)?;
        tx.open_table(PLACEMENTS)?;
        tx.open_table(CLAIMS)?;
        tx.open_table(AGENTS)?;
        tx.open_table(REPLICA_GROUPS)?;
        tx.open_table(CA_STATE)?;
        tx.open_table(ISSUED_CERTS)?;
        tx.open_table(JOIN_TOKENS)?;
        tx.open_table(AUDIT_LOG)?;
        tx.open_table(TABLE_CATALOG)?;
        tx.open_table(PARTITION_DIRECTORIES)?;
        tx.open_table(PLACEMENT_POLICIES)?;
        tx.open_table(OUTBOX_EVENTS)?;
        tx.open_table(HOOK_CONFIGS)?;
        tx.open_table(HOOK_DLQ)?;
        tx.open_table(TENANT_QUOTAS)?;
        tx.open_table(ILM_POLICIES)?;
        tx.open_table(SNAPSHOT_SCHEDULES)?;
        tx.open_table(OPS_STATE)?;
        tx.commit()?;

        let meta = read_raft_meta(&db)?;
        let wal_syncs = Arc::new(AtomicU64::new(0));
        let log = CatchupLog::open_with_counter(log_path, wal_syncs.clone())?;
        let initial_snapshot = build_snapshot_from_db(&db, &meta, &log)?;
        let (outbox_tx, _) = tokio::sync::broadcast::channel(512);

        let store = Self {
            group_id,
            replica_id,
            state_capacity_bytes,
            wal_syncs,
            db,
            inner: Mutex::new(StoreInner { meta, log }),
            snapshot: ArcSwap::from_pointee(initial_snapshot),
            outbox_tx,
            #[cfg(test)]
            fail_persist_term: std::sync::atomic::AtomicBool::new(false),
        };

        // Replay any already-committed entries from catchup.log that had not yet applied to KV.
        let committed = store.raft_meta().committed_order;
        if committed > store.raft_meta().applied_order {
            let _ = store.apply_committed_up_to(committed)?;
        }
        Ok(store)
    }

    pub fn state_capacity_bytes(&self) -> u64 {
        self.state_capacity_bytes
    }

    pub fn wal_sync_count(&self) -> u64 {
        self.wal_syncs.load(Ordering::Relaxed)
    }

    /// Adjust the in-memory delta ring capacity (bounded to `[1, MAX_DELTA_RING]`).
    pub fn set_max_delta_ring(&self, cap: usize) -> Result<()> {
        let mut guard = self.lock_inner()?;
        let capped = cap.clamp(1, MAX_DELTA_RING);
        let mut next = (*self.snapshot.load_full()).clone();
        next.topology.delta_ring.max_entries = capped;
        if next.topology.delta_ring.entries.len() > capped {
            let ring = Arc::make_mut(&mut next.topology.delta_ring.entries);
            while ring.len() > capped {
                ring.pop_front();
            }
        }
        let _ = &mut guard;
        self.snapshot.store(Arc::new(next));
        Ok(())
    }

    pub fn group_id(&self) -> ReplicaGroupId {
        self.group_id
    }

    pub fn replica_id(&self) -> ReplicaId {
        self.replica_id
    }

    pub fn raft_meta(&self) -> RaftMeta {
        self.snapshot.load().topology.meta.clone()
    }

    pub fn last_log_cursor(&self) -> (u64, AuthorityTerm) {
        self.snapshot.load().topology.last_cursor
    }

    pub(in crate::store) fn lock_inner(&self) -> Result<MutexGuard<'_, StoreInner>> {
        self.inner
            .lock()
            .map_err(|_| Error::OutcomeUnknown("controller store mutex poisoned".into()))
    }

    pub(in crate::store) fn publish_cursor_snapshot(&self, guard: &StoreInner) {
        let next = self
            .snapshot
            .load()
            .with_cursor_and_meta(&guard.meta, &guard.log);
        self.snapshot.store(Arc::new(next));
    }

    #[cfg(test)]
    pub(crate) fn inject_persist_term_failure(&self, fail: bool) {
        self.fail_persist_term.store(fail, Ordering::SeqCst);
    }

    pub fn persist_term_and_vote(
        &self,
        new_term: u64,
        voted_for: Option<ReplicaId>,
    ) -> Result<RaftMeta> {
        let mut guard = self.lock_inner()?;
        if new_term < guard.meta.current_term {
            return Err(Error::Conflict("cannot regress persisted Raft term".into()));
        }
        #[cfg(test)]
        if self.fail_persist_term.load(Ordering::SeqCst) {
            return Err(Error::Io(io::Error::other(
                "injected persist_term_and_vote failure",
            )));
        }
        let mut next = guard.meta.clone();
        next.current_term = new_term;
        next.voted_for = voted_for;
        let tx = self.db.begin_write()?;
        save_raft_meta(&tx, &next)?;
        tx.commit()?;
        guard.meta = next.clone();
        self.publish_cursor_snapshot(&guard);
        Ok(next)
    }
}

fn open_or_create_store(path: &Path, capacity_bytes: u64) -> Result<Arc<Store>> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        && !parent.is_dir()
    {
        fs::create_dir_all(parent)?;
    }
    let group = match Group::open(&[path.to_path_buf()]) {
        Ok(group) => group,
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            match Group::create_image(path, capacity_bytes) {
                Ok(group) => group,
                Err(Error::Io(create_error))
                    if create_error.kind() == io::ErrorKind::AlreadyExists =>
                {
                    Group::open(&[path.to_path_buf()])?
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    Ok(Arc::new(Store::new(group, Limits::default())?))
}

fn read_raft_meta(db: &Database) -> Result<RaftMeta> {
    let tx = db.begin_read()?;
    read_raft_meta_in_read(&tx)
}

pub(super) fn read_raft_meta_in_read(tx: &kv::ReadTransaction) -> Result<RaftMeta> {
    let table = tx.open_table(RAFT_META)?;
    let Some(val) = table.get(META_KEY)? else {
        return Ok(RaftMeta::default());
    };
    serde_json::from_slice(val.value())
        .map_err(|_| Error::Corruption("corrupt raft_meta record".into()))
}

pub(super) fn save_raft_meta(tx: &kv::WriteTransaction<'_>, meta: &RaftMeta) -> Result<()> {
    let mut table = tx.open_table(RAFT_META)?;
    let bytes = encode(meta)?;
    table.insert(META_KEY, bytes.as_slice())?;
    Ok(())
}

pub(super) fn insert_bounded(
    table: &mut Table<'_, '_, &[u8], &[u8]>,
    key: &[u8],
    value: &[u8],
    max_records: u64,
) -> Result<()> {
    if let Some(saved) = table.get(key)? {
        return if saved.value() == value {
            Ok(())
        } else {
            Err(Error::Conflict(
                "control topology binding already exists".into(),
            ))
        };
    }
    if table.len()? >= max_records {
        return Err(Error::ResourceExhausted(
            "control topology record limit reached".into(),
        ));
    }
    table.insert(key, value)?;
    Ok(())
}

pub(super) fn placement_key(placement: &Placement) -> [u8; 28] {
    placement_key_parts(
        placement.gateway_pool,
        placement.owner.dataset,
        placement.shard,
    )
}

pub(super) fn placement_key_parts(gateway_pool: [u8; 16], dataset: u64, shard: u32) -> [u8; 28] {
    let mut key = [0; 28];
    key[..16].copy_from_slice(&gateway_pool);
    key[16..24].copy_from_slice(&dataset.to_be_bytes());
    key[24..].copy_from_slice(&shard.to_be_bytes());
    key
}

pub(super) fn decode_guard<T: serde::de::DeserializeOwned>(
    guard: Option<kv::AccessGuard<&[u8]>>,
    err_msg: &'static str,
) -> Result<Option<T>> {
    guard
        .map(|g| serde_json::from_slice(g.value()).map_err(|_| Error::Corruption(err_msg.into())))
        .transpose()
}

pub(super) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(backend)
}

pub(super) fn backend(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Backend(Box::new(error))
}
