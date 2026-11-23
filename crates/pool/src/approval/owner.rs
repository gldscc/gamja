//! Unified live serving owner facade (`Shared(Arc<Runtime>) | Direct(Arc<Pool>)`).
use super::{DrainedShared, Runtime};
use crate::{Files, Pool};
use contracts::{ObjectService, StateStore, block::BlockOwner, routing::ShardId};
use model::{DatasetId, Error, Result};
use std::{ops::Deref, path::PathBuf, sync::Arc, time::Duration};
use volume::{Limits, Store, device::Group};

/// Unified live serving owner for regular images (shared approval) and raw block devices / COW pools.
pub enum Owner {
    Shared(Arc<Runtime>),
    Direct(Arc<Pool>),
}

/// Guard keeping a drained owner (and its journal segments when bound) open during maintenance.
pub enum DrainedOwner {
    Shared(Box<DrainedShared>),
    Direct { pool: Pool, generation: u64 },
}

impl DrainedOwner {
    pub fn generation(&self) -> u64 {
        match self {
            Self::Shared(drained) => drained.generation(),
            Self::Direct { generation, .. } => *generation,
        }
    }

    pub fn pool(&self) -> &Pool {
        match self {
            Self::Shared(drained) => drained.pool(),
            Self::Direct { pool, .. } => pool,
        }
    }
}

impl Deref for DrainedOwner {
    type Target = Pool;

    fn deref(&self) -> &Pool {
        self.pool()
    }
}

impl Owner {
    /// Open a Pool for live serving in one exclusive `Group` open:
    /// 1. If `BINDING` is already present -> ALWAYS opens `Owner::Shared` (fail-closed).
    /// 2. Else if `bind_shared && control.image` -> reconciles outbox, binds shared approval, opens `Owner::Shared`.
    /// 3. Else (raw block device or `!bind_shared`) -> reconciles outbox, opens `Owner::Direct`.
    pub fn open_for_serving(paths: &[PathBuf], limits: Limits, bind_shared: bool) -> Result<Self> {
        let store = Pool::open_store(Group::open(paths)?, limits)?;
        if Pool::has_shared_binding_in(&store)? {
            let bound = Pool::open_bound_shared(store)?;
            bound.pool.reconcile_publication_outbox()?;
            return Ok(Self::Shared(Runtime::from_shared_pool(bound)?));
        }
        let pool = Pool::from_open_store(store)?;
        pool.reconcile_publication_outbox()?;
        let control_is_image = pool
            .stats()?
            .devices
            .into_iter()
            .find(|device| device.id == 0)
            .ok_or_else(|| Error::Corruption("missing native Pool control member".into()))?
            .image;
        if bind_shared && control_is_image {
            let bound = Pool::bind_and_open_shared(pool)?;
            return Ok(Self::Shared(Runtime::from_shared_pool(bound)?));
        }
        Ok(Self::Direct(Arc::new(pool)))
    }

    pub fn pool(&self) -> &Pool {
        match self {
            Self::Shared(runtime) => runtime.pool(),
            Self::Direct(pool) => pool,
        }
    }

    pub fn runtime(&self) -> Option<&Arc<Runtime>> {
        match self {
            Self::Shared(runtime) => Some(runtime),
            Self::Direct(_) => None,
        }
    }

    pub fn is_shared(&self) -> bool {
        matches!(self, Self::Shared(_))
    }

    pub fn id(&self) -> [u8; 16] {
        self.pool().id()
    }

    pub fn raw_store(&self) -> Arc<Store> {
        self.pool().raw_store()
    }

    pub fn stats(&self) -> Result<volume::device::Stats> {
        self.pool().stats()
    }

    pub fn validate_device_replacement(&self, device: u32) -> Result<()> {
        self.pool().validate_device_replacement(device)
    }

    pub fn contains_filesystem(&self, dataset: DatasetId) -> Result<bool> {
        self.pool().contains_filesystem(dataset)
    }

    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<Files>> {
        match self {
            Self::Shared(runtime) => runtime.filesystem(dataset, create),
            Self::Direct(pool) => pool.filesystem(dataset, create),
        }
    }

    pub fn user_objects(&self) -> Arc<dyn ObjectService> {
        match self {
            Self::Shared(runtime) => runtime.user_objects(),
            Self::Direct(pool) => pool.user_objects(),
        }
    }

    pub fn user_objects_with_threshold(&self, threshold: usize) -> Result<Arc<dyn ObjectService>> {
        match self {
            Self::Shared(runtime) => runtime.user_objects_with_threshold(threshold),
            Self::Direct(pool) => pool.user_objects_with_threshold(threshold),
        }
    }

    pub fn protocol_objects(&self, scope: &str) -> Result<Arc<dyn ObjectService>> {
        self.pool().protocol_objects(scope)
    }

    pub fn tenant_protocol_objects(&self, scope: &str) -> Result<Arc<dyn ObjectService>> {
        self.pool().tenant_protocol_objects(scope)
    }

    pub fn protocol_records(&self, scope: &str) -> Result<Arc<dyn StateStore>> {
        self.pool().protocol_records(scope)
    }

    pub fn block_owner(&self, shard: ShardId) -> Arc<dyn BlockOwner> {
        match self {
            Self::Shared(runtime) => Arc::new(runtime.block_owner(shard)),
            Self::Direct(pool) => Arc::new(pool.block_owner(shard)),
        }
    }

    /// Drain this owner after ingress and approval workers have stopped, returning a
    /// guard keeping `Pool` (and bound journal segments) open for maintenance operations.
    pub fn drain_for_maintenance(self, timeout: Duration) -> Result<DrainedOwner> {
        match self {
            Self::Shared(runtime) => {
                let runtime = Arc::try_unwrap(runtime).map_err(|_| {
                    Error::Conflict("shared approval Runtime still has active references".into())
                })?;
                Ok(DrainedOwner::Shared(Box::new(
                    runtime.drain_into_maintenance(timeout)?,
                )))
            }
            Self::Direct(pool) => {
                let pool = Arc::try_unwrap(pool)
                    .map_err(|_| Error::Conflict("Pool still has active references".into()))?;
                let generation = pool.drain(timeout)?;
                Ok(DrainedOwner::Direct { pool, generation })
            }
        }
    }

    /// Unwrap sole `Arc<Owner>` ownership and drain for maintenance.
    pub fn drain_arc_for_maintenance(owner: Arc<Self>, timeout: Duration) -> Result<DrainedOwner> {
        let owner = Arc::try_unwrap(owner)
            .map_err(|_| Error::Conflict("serving Owner still has active references".into()))?;
        owner.drain_for_maintenance(timeout)
    }

    pub fn drain(self, timeout: Duration) -> Result<u64> {
        Ok(self.drain_for_maintenance(timeout)?.generation())
    }
}
