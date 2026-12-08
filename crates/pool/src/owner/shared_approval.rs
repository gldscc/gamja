//! Durable, exclusive binding of the common approval journal to a Pool root.
use super::{
    Pool,
    format::{self, FORMAT_KEY},
};
use crate::approval::Shared;
use model::{Error, Result};
use std::{
    fs,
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

fn decode_binding(bytes: &[u8]) -> Result<u128> {
    let bytes: &[u8; 16] = bytes.try_into().map_err(|_| invalid_binding())?;
    let instance = u128::from_be_bytes(*bytes);
    if instance == 0 {
        return Err(invalid_binding());
    }
    Ok(instance)
}

pub(crate) fn validate_explicit_approval_dir(dir: &Path, must_exist: bool) -> Result<PathBuf> {
    if dir.as_os_str().is_empty()
        || dir.as_os_str().len() > 4096
        || !dir.is_absolute()
        || is_dev_path(dir)
    {
        return Err(Error::InvalidArgument(
            "approval directory must be an explicit absolute persistent directory outside /dev"
                .into(),
        ));
    }
    let resolved = match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(Error::InvalidArgument(
                    "approval directory path must be a real directory".into(),
                ));
            }
            dir.canonicalize()?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !must_exist => {
            let parent = dir
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .ok_or(Error::InvalidArgument(
                    "approval directory must have a parent directory".into(),
                ))?;
            let parent_meta = fs::metadata(parent).map_err(|_| {
                Error::InvalidArgument("approval directory parent does not exist".into())
            })?;
            if !parent_meta.is_dir() {
                return Err(Error::InvalidArgument(
                    "approval directory parent is not a directory".into(),
                ));
            }
            let name = dir.file_name().ok_or(Error::InvalidArgument(
                "approval directory must have a valid directory name".into(),
            ))?;
            parent.canonicalize()?.join(name)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::InvalidArgument(
                "approval directory does not exist".into(),
            ));
        }
        Err(error) => return Err(error.into()),
    };
    if is_dev_path(&resolved) {
        return Err(Error::InvalidArgument(
            "approval directory must reside outside /dev".into(),
        ));
    }
    Ok(resolved)
}

fn is_dev_path(path: &Path) -> bool {
    path == Path::new("/dev")
        || path.starts_with("/dev")
        || path == Path::new("/private/dev")
        || path.starts_with("/private/dev")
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

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    pub fn checkpoint(&self, maximum: usize) -> Result<Checkpoint> {
        self.shared.checkpoint(&self.pool, maximum)
    }

    pub fn drain_for_maintenance(&mut self, timeout: std::time::Duration) -> Result<u64> {
        self.shared.executor.drain(timeout)
    }
}

impl Pool {
    pub(crate) fn has_shared_binding_in(store: &Store) -> Result<bool> {
        Ok(store.get(BINDING)?.is_some())
    }

    pub(crate) fn bind_to_shared(&self) -> Result<[Shard; 2]> {
        if Shard::has_binding(&self.store, SHARDS[0])?
            || Shard::has_binding(&self.store, SHARDS[1])?
        {
            return Err(Error::Conflict(
                "Pool already has existing approval shard bindings".into(),
            ));
        }
        Shard::create_embedded_pair_with_binding(
            self.store.block_container(),
            self.store.clone(),
            SHARDS,
            |tx, instance| {
                format::check(tx.get(FORMAT_KEY)?.as_deref())?;
                if tx.get(BINDING)?.is_some() {
                    return Err(Error::Conflict("shared approval binding changed".into()));
                }
                tx.put(BINDING, &instance.to_be_bytes())
            },
        )
    }

    /// Open and replay a Pool with its committed shared approval binding.
    pub fn open_shared<D, const SLOTS: usize>(
        paths: &[PathBuf],
        approval_dir: Option<&Path>,
        limits: Limits,
    ) -> Result<SharedPool<D, SLOTS>> {
        let store = Self::open_store(Group::open(paths)?, limits)?;
        super::lifecycle::approve_store_backings(&store)?;
        Self::open_bound_shared(store, approval_dir)
    }

    pub(crate) fn open_bound_shared<D, const SLOTS: usize>(
        store: Arc<Store>,
        approval_dir: Option<&Path>,
    ) -> Result<SharedPool<D, SLOTS>> {
        Self::open_bound_shared_with_fabric(store, approval_dir, None)
    }

    pub fn open_bound_shared_with_fabric<D, const SLOTS: usize>(
        store: Arc<Store>,
        approval_dir: Option<&Path>,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<SharedPool<D, SLOTS>> {
        if !Self::has_shared_binding_in(&store)? {
            return Err(Error::Conflict(
                "Pool has no shared approval binding".into(),
            ));
        }
        let pool = Self::from_open_store_with_slab(store, approval_dir, fabric)?;
        let instance = pool.shared_binding()?;
        let shared = Shared::recover(&pool, pool.open_shared_lanes(instance)?)?;
        Ok(SharedPool { pool, shared })
    }

    pub(crate) fn shared_binding(&self) -> Result<u128> {
        let value = self.store.get(BINDING)?.ok_or_else(invalid_binding)?;
        decode_binding(&value)
    }

    fn open_shared_lanes(&self, _instance: u128) -> Result<[Shard; 2]> {
        let container = self.store.block_container();
        Ok([
            Shard::open_embedded(container, self.store.clone(), SHARDS[0], true)?,
            Shard::open_embedded(container, self.store.clone(), SHARDS[1], true)?,
        ])
    }

    pub(crate) fn open_settled_lanes(&self, _instance: u128) -> Result<[Shard; 2]> {
        let container = self.store.block_container();
        Ok([
            Shard::open_embedded(container, self.store.clone(), SHARDS[0], false)?,
            Shard::open_embedded(container, self.store.clone(), SHARDS[1], false)?,
        ])
    }
}

fn invalid_binding() -> Error {
    Error::Corruption("invalid shared approval instance binding".into())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use volume::device::{FaultAction, FaultInjection};

    #[test]
    fn interrupted_binding_leaves_unbound_root_fail_closed_and_retry_succeeds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let paths = [image.clone()];
        let pool = Pool::initialize_store(
            Group::create_image(&image, 384 << 20)?,
            None,
            Limits::default(),
        )?;
        let original_id = pool.id();
        let mut writer = pool.store.begin_write()?;
        writer.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        writer.abort()?;
        assert!(pool.bind_to_shared().is_err());
        drop(pool);

        assert!(matches!(
            Pool::open_shared::<(), 4>(&paths, None, Limits::default()),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            Pool::open(&paths, Limits::default()),
            Err(Error::Conflict(_))
        ));

        let store = Pool::open_store(Group::open(&paths)?, Limits::default())?;
        assert!(
            store.get(BINDING)?.is_none()
                && SHARDS
                    .iter()
                    .all(|&s| !Shard::has_binding(&store, s).unwrap())
        );
        crate::owner::lifecycle::approve_store_backings(&store)?;
        let pool = Pool::from_open_store(store, None)?;
        let lanes = pool.bind_to_shared()?;
        drop((lanes, pool));

        let SharedPool { pool, shared } =
            Pool::open_shared::<(), 4>(&paths, None, Limits::default())?;
        assert_eq!(pool.id(), original_id);
        let bound = pool.store.get(BINDING)?.expect("published binding");
        assert_eq!(bound.len(), 16);
        let _id = decode_binding(&bound)?;
        drop((shared, pool));

        let bound = Pool::open_shared::<(), 1>(&paths, None, Limits::default())?;
        let batch = crate::owner::checkpoint_batch_limit(&bound.pool.store);
        while bound.checkpoint(batch)?.count() != 0 {}
        let engine =
            crate::gc::OnlineGcEngine::for_pool(&bound.pool, crate::gc::OnlineGcConfig::default())?;
        assert!(
            engine
                .run_once(contracts::agent::OnlineGcRequest::default())?
                .ran
        );
        drop((engine, bound));

        crate::owner::format::check(Some(crate::owner::format::FORMAT))?;
        for invalid in [
            None,
            Some(b"".as_slice()),
            Some(b"gamja-native-pool/v1".as_slice()),
            Some(b"gamja-native-pool/v6-shared-approval".as_slice()),
        ] {
            assert!(matches!(
                crate::owner::format::check(invalid),
                Err(Error::Corruption(_))
            ));
        }

        let (file, real_dir, link) = (
            dir.path().join("not-a-dir"),
            dir.path().join("approval"),
            dir.path().join("approval-link"),
        );
        fs::write(&file, b"file")?;
        fs::create_dir(&real_dir)?;
        std::os::unix::fs::symlink(&real_dir, &link)?;
        for (cand, must_exist) in [
            (Path::new("relative/approval"), false),
            (Path::new("/dev"), false),
            (Path::new("/dev/gamja-approval"), false),
            (file.as_path(), false),
            (link.as_path(), false),
            (dir.path().join("missing-parent/child").as_path(), false),
            (dir.path().join("not-yet-created").as_path(), true),
        ] {
            assert!(matches!(
                validate_explicit_approval_dir(cand, must_exist),
                Err(Error::InvalidArgument(_))
            ));
        }
        assert!(
            validate_explicit_approval_dir(&dir.path().join("not-yet-created"), false)?
                .is_absolute()
        );
        assert_eq!(
            validate_explicit_approval_dir(&real_dir, true)?,
            real_dir.canonicalize()?
        );
        Ok(())
    }

    #[test]
    fn generic_pool_open_remains_unapproved_until_explicit_or_serving_approval() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let paths = [image.clone()];
        let created = Pool::initialize_with_fabric(
            Group::create_image(&image, 384 << 20)?,
            None,
            Limits::default(),
            None,
        )?;
        let expected = created
            .store
            .stable_backing_ids()?
            .expect("image store has stable backing id");
        drop(created);

        // (a) Generic offline Pool::open_store leaves the Store unapproved so journal opens fail closed.
        let store = Pool::open_store(Group::open(&paths)?, Limits::default())?;
        assert!(matches!(
            Pool::open_bound_shared::<(), 4>(store.clone(), None),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            Shard::open_embedded(store.block_container(), store.clone(), SHARDS[0], false),
            Err(Error::Conflict(_))
        ));

        // (b) Caller-supplied mismatching expected set is rejected and leaves the Store unapproved.
        let mismatched = std::collections::BTreeSet::from(["wwid-wrong-device".to_owned()]);
        assert!(matches!(
            store.approve_backings(&mismatched),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            Pool::open_bound_shared::<(), 4>(store.clone(), None),
            Err(Error::Conflict(_))
        ));

        // Explicit caller approval with the matching expected set unlocks journal open cleanly.
        store.approve_backings(&expected)?;
        let bound = Pool::open_bound_shared::<(), 4>(store, None)?;
        drop(bound);

        // Generic Pool::open_store_with_profile also stays unapproved.
        let profiled = Pool::open_store_with_profile(
            Group::open(&paths)?,
            Limits::default(),
            &volume::StoreRuntimeProfile::from_limits(&Limits::default()),
        )?;
        assert!(matches!(
            Pool::open_bound_shared::<(), 4>(profiled, None),
            Err(Error::Conflict(_))
        ));

        // (c) Valid authorized serving / settled opens succeed cleanly.
        let shared = Pool::open_shared::<(), 4>(&paths, None, Limits::default())?;
        drop(shared);
        let settled = Pool::open(&paths, Limits::default())?;
        drop(settled);
        let owner = crate::approval::Owner::open_for_serving(&paths, None, Limits::default())?;
        drop(owner);
        Ok(())
    }
}
