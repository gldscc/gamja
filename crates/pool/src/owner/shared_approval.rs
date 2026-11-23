//! Durable, exclusive binding of the common approval journal to a Pool root.
use super::{
    Pool,
    format::{FORMAT_KEY, PoolFormat},
};
use crate::{approval::Shared, block};
use model::{Error, Result};
use std::path::{Path, PathBuf};
use volume::{
    Limits, Store,
    device::Group,
    journal::{Record, Shard, approval::Checkpoint},
};

const BINDING: &[u8] = b"\x80pool/shared-approval-instance";
const SHARDS: [u16; 2] = [0, 1];
const SIDECAR_SUFFIX: &str = ".store-approval";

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
}

impl Pool {
    pub(super) fn require_legacy_open(format: PoolFormat) -> Result<()> {
        if format == PoolFormat::SharedApproval {
            return Err(Error::Conflict(
                "Pool requires its bound shared approval journal".into(),
            ));
        }
        Ok(())
    }

    /// Convert an offline Base Pool with no legacy journal bindings. The Group
    /// owner lock excludes another writer for the duration of the format change.
    pub fn bind_shared_approval(paths: &[PathBuf], limits: Limits) -> Result<()> {
        let (store, format) = Self::open_store(Group::open(paths)?, limits)?;
        if format == PoolFormat::SharedApproval {
            // Previous publication may have returned OutcomeUnknown. Reopen
            // the exact pair and fail closed if either member is missing.
            Self::from_open_store(store)?.open_shared_lanes()?;
            return Ok(());
        }
        if format != PoolFormat::Base
            || block::has_legacy_journal(&store)?
            || store.get(BINDING)?.is_some()
        {
            return Err(Error::Conflict(
                "legacy journal bindings require migration before shared approval".into(),
            ));
        }

        let pool = Self::from_open_store(store)?;
        pool.reconcile_publication_outbox()?;
        pool.bind_base_to_shared()
    }

    fn bind_base_to_shared(&self) -> Result<()> {
        let anchor = self.shared_anchor()?;
        Shard::create_segmented_pair_with_binding(
            &anchor,
            self.store.clone(),
            SHARDS,
            unframed_only,
            |tx, directory| {
                let instance = instance_id(directory)?;
                if PoolFormat::read(tx.get(FORMAT_KEY)?.as_deref())? != PoolFormat::Base
                    || tx.get(BINDING)?.is_some()
                {
                    return Err(Error::Conflict("shared approval binding changed".into()));
                }
                tx.put(BINDING, &instance.to_be_bytes())?;
                tx.put(FORMAT_KEY, PoolFormat::SharedApproval.encoded())
            },
        )?;
        Ok(())
    }

    /// Open and replay a Pool with its committed shared approval binding.
    pub fn open_shared<D, const SLOTS: usize>(
        paths: &[PathBuf],
        limits: Limits,
    ) -> Result<SharedPool<D, SLOTS>> {
        let (store, format) = Self::open_store(Group::open(paths)?, limits)?;
        if format != PoolFormat::SharedApproval {
            return Err(Error::Conflict(
                "Pool has no shared approval binding".into(),
            ));
        }
        let pool = Self::from_open_store(store)?;
        let shared = Shared::recover(&pool, pool.open_shared_lanes()?)?;
        Ok(SharedPool { pool, shared })
    }

    fn shared_anchor(&self) -> Result<PathBuf> {
        self.control_image_sidecar_path(
            SIDECAR_SUFFIX,
            "shared approval journal requires a regular control image",
        )
    }

    fn open_shared_lanes(&self) -> Result<[Shard; 2]> {
        let value = self.store.get(BINDING)?.ok_or_else(invalid_binding)?;
        let instance =
            u128::from_be_bytes(value.as_ref().try_into().map_err(|_| invalid_binding())?);
        if instance == 0 {
            return Err(invalid_binding());
        }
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

fn unframed_only(
    _: &Record,
    _: &Store,
    _: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<()> {
    Err(Error::Corruption(
        "unexpected framed shared approval record".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use volume::device::{FaultAction, FaultInjection};

    #[test]
    fn offline_binding_preserves_a_pool_with_a_legacy_journal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pool");
        let paths = [path.clone()];
        let mut pool = Pool::create_image(path, 64 << 20, Limits::default())?;
        pool.enable_object_journal()?;
        let generation = pool.store.generation()?;
        drop(pool);

        assert!(matches!(
            Pool::bind_shared_approval(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));
        let pool = Pool::open(&paths, Limits::default())?;
        assert_eq!(pool.store.generation()?, generation);
        assert!(pool.has_object_journal());
        assert!(pool.store.get(BINDING)?.is_none());
        assert!(!pool.shared_anchor()?.exists());
        Ok(())
    }

    #[test]
    fn interrupted_binding_leaves_base_authoritative_and_retry_ignores_orphans() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let paths = [image.clone()];
        let pool = Pool::create_image(&image, 64 << 20, Limits::default())?;
        let original_id = pool.id();
        let anchor = pool.shared_anchor()?;
        let mut writer = pool.store.begin_write()?;
        writer.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        writer.abort()?;
        assert!(pool.bind_base_to_shared().is_err());
        drop(pool);

        let orphan = std::fs::read_dir(&anchor)?
            .next()
            .expect("private attempt")?
            .path();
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
        let destination = dir.path().join("image-only-copy");
        assert!(matches!(
            crate::migration::manifest_image(&paths[0], &destination, Limits::default()),
            Err(Error::InvalidArgument(
                "image-only migration cannot copy a shared approval binding"
            ))
        ));
        assert!(!destination.exists());
        let SharedPool { pool, shared } = Pool::open_shared::<(), 4>(&paths, Limits::default())?;
        assert_eq!(pool.id(), original_id);
        let bound = pool.store.get(BINDING)?.expect("published binding");
        let id = u128::from_be_bytes(bound.as_ref().try_into().unwrap());
        assert_ne!(Shard::instance_directory(&anchor, id), orphan);
        drop((shared, pool));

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
