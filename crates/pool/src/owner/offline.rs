//! Offline settled Pool facade keeping bound journal segment readers open.
use super::{Pool, SharedPool, checkpoint_batch_limit};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeSet,
    ops::Deref,
    path::{Path, PathBuf},
    time::Duration,
};
use volume::{Limits, device::Group};

const DRAIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Offline owner always backed by a bound `SharedPool`.
///
/// Pending approvals are checkpointed on open (or verified settled for zero-mutation
/// object owner copies) and the `SharedPool` remains alive so zero-copy journal
/// segment reads stay valid.
pub struct OfflinePool(pub(super) SharedPool<(), 1>);

impl OfflinePool {
    pub fn open(paths: &[PathBuf], approval_dir: Option<&Path>, limits: Limits) -> Result<Self> {
        Self::open_settled(paths, approval_dir, limits, true, None)
    }

    pub fn open_for_store_move(
        paths: &[PathBuf],
        approval_dir: Option<&Path>,
        limits: Limits,
        approved: Option<&BTreeSet<String>>,
    ) -> Result<Self> {
        Self::open_settled(paths, approval_dir, limits, true, approved)
    }

    pub fn open_for_maintenance(
        paths: &[PathBuf],
        approval_dir: Option<&Path>,
        limits: Limits,
    ) -> Result<Self> {
        let mut offline = Self::open_settled(paths, approval_dir, limits, false, None)?;
        offline.0.shared.executor.drain(DRAIN_TIMEOUT)?;
        Ok(offline)
    }

    pub fn open_for_physical_maintenance(
        paths: &[PathBuf],
        approval_dir: Option<&Path>,
        limits: Limits,
    ) -> Result<Self> {
        let mut offline = Self::open_settled(paths, approval_dir, limits, false, None)?;
        offline.0.shared.executor.drain(DRAIN_TIMEOUT)?;
        Ok(offline)
    }

    fn open_settled(
        paths: &[PathBuf],
        approval_dir: Option<&Path>,
        limits: Limits,
        reconcile_outbox: bool,
        approved: Option<&BTreeSet<String>>,
    ) -> Result<Self> {
        let store = Pool::open_store(Group::open(paths)?, limits)?;
        if let Some(approved) = approved {
            store.approve_backings(approved)?;
        }
        let bound = Pool::open_bound_shared::<(), 1>(store, approval_dir)?;
        let batch = checkpoint_batch_limit(&bound.pool.store);
        while bound.checkpoint(batch)?.count() != 0 {}
        if reconcile_outbox {
            bound.pool.reconcile_publication_outbox()?;
        }
        Ok(Self(bound))
    }

    pub fn pool(&self) -> &Pool {
        &self.0.pool
    }

    /// Offline settled user object service (stopped/maintenance Pool only).
    pub fn user_objects(&self) -> std::sync::Arc<dyn contracts::ObjectService> {
        self.pool().user_objects()
    }

    /// Offline settled block owner (stopped/maintenance Pool only).
    pub fn block_owner(
        &self,
        shard: contracts::routing::ShardId,
    ) -> crate::block::NativeBlockShard {
        self.pool().block_owner(shard)
    }

    pub(super) fn require_settled(&self) -> Result<()> {
        self.0.shared.executor.require_healthy()?;
        if !self.0.shared.executor.pending_status()?.is_empty() {
            return Err(Error::Conflict(
                "offline Pool still has uncheckpointed approvals".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_files_move(&self, target: &Self, dataset: DatasetId) -> Result<()> {
        self.require_settled()?;
        target.require_settled()?;
        self.pool()
            .validate_settled_files_move(target.pool(), dataset)
    }

    /// Cold-move a settled Files namespace between two offline Pools, transparently
    /// reading checkpointed zero-copy journal segments into COW chunks on `target`.
    pub fn move_files_to(&self, target: &Self, dataset: DatasetId) -> Result<()> {
        self.require_settled()?;
        target.require_settled()?;
        self.pool().move_settled_files_to(target.pool(), dataset)
    }

    /// Inspect persisted Tier 1 replication metadata from this settled offline pool.
    pub fn inspect_replication_meta(&self) -> Result<Option<replication::ReplMeta>> {
        replication::ReplState::new(self.raw_store()).load_meta()
    }
}

impl Deref for OfflinePool {
    type Target = Pool;

    fn deref(&self) -> &Pool {
        self.pool()
    }
}
