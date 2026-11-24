//! Offline settled Pool facade keeping bound journal segment readers open.
use super::{Pool, SharedPool, checkpoint_batch_limit};
use model::{DatasetId, Error, Result};
use std::{collections::BTreeSet, ops::Deref, path::PathBuf, time::Duration};
use volume::{Limits, device::Group};

const DRAIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Offline owner opened according to its durable binding.
///
/// When `BINDING` is present, pending approvals are checkpointed on open and the
/// `SharedPool` remains alive so zero-copy journal segment reads stay valid.
pub enum OfflinePool {
    Direct(Pool),
    Shared(Box<SharedPool<(), 1>>),
}

impl OfflinePool {
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::open_settled(paths, limits, true, None)
    }

    pub fn open_for_store_move(
        paths: &[PathBuf],
        limits: Limits,
        approved: Option<&BTreeSet<String>>,
    ) -> Result<Self> {
        Self::open_settled(paths, limits, true, approved)
    }

    pub fn open_for_maintenance(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        let mut offline = Self::open_settled(paths, limits, false, None)?;
        match &mut offline {
            Self::Direct(pool) => {
                pool.drain(DRAIN_TIMEOUT)?;
            }
            Self::Shared(bound) => {
                bound.shared.executor.drain(DRAIN_TIMEOUT)?;
            }
        }
        Ok(offline)
    }

    pub fn open_for_physical_maintenance(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        let mut offline = Self::open_settled(paths, limits, false, None)?;
        match &mut offline {
            Self::Direct(pool) => {
                pool.store.drain(DRAIN_TIMEOUT)?;
            }
            Self::Shared(bound) => {
                bound.shared.executor.drain(DRAIN_TIMEOUT)?;
            }
        }
        Ok(offline)
    }

    fn open_settled(
        paths: &[PathBuf],
        limits: Limits,
        reconcile_outbox: bool,
        approved: Option<&BTreeSet<String>>,
    ) -> Result<Self> {
        let store = Pool::open_store(Group::open(paths)?, limits)?;
        if let Some(approved) = approved {
            store.approve_backings(approved)?;
        }
        if Pool::has_shared_binding_in(&store)? {
            let bound = Pool::open_bound_shared::<(), 1>(store)?;
            let batch = checkpoint_batch_limit(&bound.pool.store);
            while bound.checkpoint(batch)?.count() != 0 {}
            if reconcile_outbox {
                bound.pool.reconcile_publication_outbox()?;
            }
            return Ok(Self::Shared(Box::new(bound)));
        }
        let pool = Pool::from_open_store(store)?;
        if reconcile_outbox {
            pool.reconcile_publication_outbox()?;
        }
        Ok(Self::Direct(pool))
    }

    pub fn pool(&self) -> &Pool {
        match self {
            Self::Direct(pool) => pool,
            Self::Shared(bound) => &bound.pool,
        }
    }

    pub fn is_shared(&self) -> bool {
        matches!(self, Self::Shared(_))
    }

    fn require_settled(&self) -> Result<()> {
        if let Self::Shared(bound) = self {
            bound.shared.executor.require_healthy()?;
            if !bound.shared.executor.pending_status()?.is_empty() {
                return Err(Error::Conflict(
                    "offline Pool still has uncheckpointed approvals".into(),
                ));
            }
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
}

impl Deref for OfflinePool {
    type Target = Pool;

    fn deref(&self) -> &Pool {
        self.pool()
    }
}
