//! Durable, exclusive binding of the common approval journal to a Pool root.
use super::{
    Pool,
    format::{self, FORMAT_KEY},
};
use crate::approval::Shared;
use model::{Error, Result};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use volume::{
    Limits, Store,
    device::Group,
    journal::{Shard, approval::Checkpoint},
};

const BINDING: &[u8] = b"\x80pool/shared-approval-instance";
const SHARDS: [u16; 2] = [0, 1];
const SIDECAR_SUFFIX: &str = ".store-approval";

fn decode_binding(bytes: &[u8]) -> Result<u128> {
    let bytes: &[u8; 16] = bytes.try_into().map_err(|_| invalid_binding())?;
    let instance = u128::from_be_bytes(*bytes);
    if instance == 0 {
        return Err(invalid_binding());
    }
    Ok(instance)
}

/// Owns the bound backend and its recovered execution state together.
pub struct SharedPool<D, const SLOTS: usize> {
    pub(crate) pool: Pool,
    pub(crate) shared: Shared<D, SLOTS>,
}

impl<D, const SLOTS: usize> SharedPool<D, SLOTS> {
    pub fn id(&self) -> [u8; 16] {
        self.pool.id()
    }

    pub fn checkpoint(&self, maximum: usize) -> Result<Checkpoint> {
        self.shared.checkpoint(&self.pool, maximum)
    }

    /// Collect a checkpointed Pool. Its approval admission stays closed until reopen.
    pub fn collect(
        &mut self,
        options: crate::gc::Options,
        timeout: std::time::Duration,
    ) -> Result<crate::gc::Stats> {
        crate::gc::collect_shared(&self.pool, &mut self.shared.executor, options, timeout)
    }
}

impl Pool {
    pub(crate) fn has_shared_binding_in(store: &Store) -> Result<bool> {
        Ok(store.get(BINDING)?.is_some())
    }

    pub(crate) fn has_shared_binding(&self) -> Result<bool> {
        if self.shared_bound.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(true);
        }
        if self.store.is_draining() {
            return Ok(false);
        }
        let bound = Self::has_shared_binding_in(&self.store)?;
        if bound {
            self.shared_bound
                .store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(bound)
    }

    pub(crate) fn check_no_existing_shard_bindings(&self) -> Result<()> {
        if Shard::has_binding(&self.store, SHARDS[0])?
            || Shard::has_binding(&self.store, SHARDS[1])?
        {
            return Err(Error::Conflict(
                "Pool already has existing approval shard bindings".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn require_unbound(store: &Store) -> Result<()> {
        if Self::has_shared_binding_in(store)? {
            return Err(Error::Conflict(
                "Pool requires its bound shared approval journal".into(),
            ));
        }
        Ok(())
    }

    /// Bind an unbound regular-image Pool to its shared approval journal pair.
    /// The Group owner lock excludes another writer for the binding commit.
    pub fn bind_shared_approval(paths: &[PathBuf], limits: Limits) -> Result<()> {
        let store = Self::open_store(Group::open(paths)?, limits)?;
        if Self::has_shared_binding_in(&store)? {
            // Previous publication may have returned OutcomeUnknown. Reopen
            // the exact pair and fail closed if either member is missing.
            let pool = Self::from_open_store(store)?;
            let instance = pool.shared_binding()?;
            pool.open_shared_lanes(instance)?;
            return Ok(());
        }
        let pool = Self::from_open_store(store)?;
        pool.check_no_existing_shard_bindings()?;
        pool.reconcile_publication_outbox()?;
        pool.bind_to_shared()?;
        Ok(())
    }

    pub(crate) fn bind_to_shared(&self) -> Result<[Shard; 2]> {
        let anchor = self.shared_anchor()?;
        let lanes = Shard::create_segmented_pair_with_binding(
            &anchor,
            self.store.clone(),
            SHARDS,
            |tx, directory| {
                let instance = instance_id(directory)?;
                format::check(tx.get(FORMAT_KEY)?.as_deref())?;
                if tx.get(BINDING)?.is_some() {
                    return Err(Error::Conflict("shared approval binding changed".into()));
                }
                tx.put(BINDING, &instance.to_be_bytes())
            },
        )?;
        self.shared_bound
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(lanes)
    }

    pub(crate) fn bind_and_open_shared<D, const SLOTS: usize>(
        pool: Pool,
    ) -> Result<SharedPool<D, SLOTS>> {
        pool.check_no_existing_shard_bindings()?;
        let lanes = pool.bind_to_shared()?;
        let shared = Shared::recover(&pool, lanes)?;
        Ok(SharedPool { pool, shared })
    }

    /// Open and replay a Pool with its committed shared approval binding.
    pub fn open_shared<D, const SLOTS: usize>(
        paths: &[PathBuf],
        limits: Limits,
    ) -> Result<SharedPool<D, SLOTS>> {
        let store = Self::open_store(Group::open(paths)?, limits)?;
        if !Self::has_shared_binding_in(&store)? {
            return Err(Error::Conflict(
                "Pool has no shared approval binding".into(),
            ));
        }
        Self::open_bound_shared(store)
    }

    /// Reopen the offline owner according to its durable binding, settle pending
    /// approvals, then run logical GC under the same exclusive Group lock.
    pub fn collect_offline(
        paths: &[PathBuf],
        limits: Limits,
        options: crate::gc::Options,
        timeout: std::time::Duration,
    ) -> Result<crate::gc::Stats> {
        crate::gc::validate_options(options)?;
        let store = Self::open_store(Group::open(paths)?, limits)?;
        if Self::has_shared_binding_in(&store)? {
            let mut bound = Self::open_bound_shared::<(), 1>(store)?;
            let batch = super::checkpoint_batch_limit(&bound.pool.store);
            while bound.checkpoint(batch)?.count() != 0 {}
            return bound.collect(options, timeout);
        }
        let pool = Self::from_open_store(store)?;
        pool.drain(timeout)?;
        crate::gc::collect(&pool, options)
    }

    pub(crate) fn open_bound_shared<D, const SLOTS: usize>(
        store: Arc<Store>,
    ) -> Result<SharedPool<D, SLOTS>> {
        let pool = Self::from_open_store(store)?;
        let instance = pool.shared_binding()?;
        let shared = Shared::recover(&pool, pool.open_shared_lanes(instance)?)?;
        Ok(SharedPool { pool, shared })
    }

    fn shared_anchor(&self) -> Result<PathBuf> {
        self.control_image_sidecar_path(
            SIDECAR_SUFFIX,
            "shared approval journal requires a regular control image",
        )
    }

    fn shared_binding(&self) -> Result<u128> {
        let value = self.store.get(BINDING)?.ok_or_else(invalid_binding)?;
        decode_binding(&value)
    }

    fn open_shared_lanes(&self, instance: u128) -> Result<[Shard; 2]> {
        let directory = Shard::instance_directory(&self.shared_anchor()?, instance);
        Ok([
            Shard::open(&directory.join("0"), self.store.clone(), SHARDS[0])?,
            Shard::open(&directory.join("1"), self.store.clone(), SHARDS[1])?,
        ])
    }
}

fn instance_id(directory: &Path) -> Result<u128> {
    directory
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("instance-"))
        .filter(|encoded| encoded.len() == 32)
        .and_then(|encoded| u128::from_str_radix(encoded, 16).ok())
        .filter(|&id| id != 0)
        .ok_or_else(invalid_binding)
}

fn invalid_binding() -> Error {
    Error::Corruption("invalid shared approval instance binding".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use volume::device::{FaultAction, FaultInjection};

    #[test]
    fn interrupted_binding_leaves_unbound_pool_authoritative_and_retry_ignores_orphans()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let paths = [image.clone()];
        let pool = Pool::create_image(&image, 256 << 20, Limits::default())?;
        let original_id = pool.id();
        let anchor = pool.shared_anchor()?;
        let mut writer = pool.store.begin_write()?;
        writer.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        writer.abort()?;
        assert!(pool.bind_to_shared().is_err());
        drop(pool);

        let orphan = std::fs::read_dir(&anchor)?
            .next()
            .expect("private attempt")?
            .path();
        assert!(matches!(
            Pool::open_shared::<(), 4>(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));
        let pool = Pool::open(&paths, Limits::default())?;
        assert_eq!(pool.id(), original_id);
        assert!(pool.store.get(BINDING)?.is_none());
        for shard in SHARDS {
            assert!(!Shard::has_binding(&pool.store, shard)?);
        }
        drop(pool);

        Pool::bind_shared_approval(&paths, Limits::default())?;
        Pool::bind_shared_approval(&paths, Limits::default())?;
        assert!(matches!(
            Pool::open(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            Pool::open_for_inspection(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            Pool::open_for_maintenance(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            Pool::open_for_physical_maintenance(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            Pool::open_for_object_owner_copy(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));

        let SharedPool { pool, shared } = Pool::open_shared::<(), 4>(&paths, Limits::default())?;
        assert_eq!(pool.id(), original_id);
        let bound = pool.store.get(BINDING)?.expect("published binding");
        assert_eq!(bound.len(), 16);
        let id = decode_binding(&bound)?;
        assert_ne!(Shard::instance_directory(&anchor, id), orphan);
        drop((shared, pool));

        Pool::collect_offline(
            &paths,
            Limits::default(),
            crate::gc::Options::default(),
            Duration::from_secs(2),
        )?;

        let bound_dir = Shard::instance_directory(&anchor, id);
        std::fs::rename(bound_dir.join("1"), bound_dir.join("missing-lane"))?;
        assert!(Pool::open_shared::<(), 4>(&paths, Limits::default()).is_err());
        assert!(Pool::bind_shared_approval(&paths, Limits::default()).is_err());
        assert!(!bound_dir.join("1").exists());
        assert!(orphan.exists());
        assert!(matches!(
            Pool::open_for_inspection(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }
}
