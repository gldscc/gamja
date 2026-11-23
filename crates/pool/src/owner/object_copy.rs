//! Offline copy of a dedicated COW S3 Pool image.
use super::{
    Pool,
    format::{self, FORMAT_KEY},
    sparse_copy::{SparseCopy, WORKING_BYTES},
};
use model::{Error, Result};
use std::{
    ffi::OsStr,
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use volume::{Limits, device::Group};

const STORE_INSTANCE_KEY: &[u8] = b"\x80pool/object-store-instance";

impl Pool {
    /// The local Store incarnation remains stable across restarts and copy moves.
    pub fn object_store_instance(&self) -> Result<[u8; 16]> {
        let Some(bytes) = self.store.get(STORE_INSTANCE_KEY)? else {
            return Ok(self.id());
        };
        let invalid = || Error::Corruption("invalid object Store instance".into());
        let instance = <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| invalid())?;
        if instance == [0; 16] || instance == self.id() {
            return Err(invalid());
        }
        Ok(instance)
    }

    /// Acquire a stopped dedicated COW S3 owner without replay or repair.
    pub fn open_for_object_owner_copy(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::open_object_owner_image(paths, limits, Group::open_without_repair)
    }

    /// Repair control witnesses after an interrupted transfer before resuming verification.
    pub fn open_for_object_owner_transfer(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::open_object_owner_image(paths, limits, Group::open)
    }

    fn open_object_owner_image(
        paths: &[PathBuf],
        limits: Limits,
        open: impl FnOnce(&[PathBuf]) -> Result<Group>,
    ) -> Result<Self> {
        let [path] = paths else {
            return Err(Error::InvalidArgument(
                "owner copy requires a single member",
            ));
        };
        if !fs::metadata(path)?.is_file() {
            return Err(Error::InvalidArgument(
                "owner copy requires a regular image",
            ));
        }
        let store = Self::open_store(open(paths)?, limits)?;
        Self::require_unbound(&store)?;
        require_dedicated(&store)?;
        Self::from_open_store(store)
    }

    /// Verify and fsync a moved prepared image at its destination path.
    /// The caller must control the destination directory exclusively during this operation.
    pub fn rebase_object_owner_copy<T>(
        paths: &[PathBuf],
        limits: Limits,
        verify: impl FnOnce(&Pool) -> Result<T>,
    ) -> Result<T> {
        let [path] = paths else {
            return Err(Error::InvalidArgument(
                "owner rebase requires a single member",
            ));
        };
        if path.file_name() != Some(OsStr::new("pool.img"))
            || !fs::symlink_metadata(path)?.is_file()
        {
            return Err(Error::InvalidArgument(
                "owner rebase requires the copied pool.img",
            ));
        }
        let image = path.canonicalize()?;
        let parent = image
            .parent()
            .ok_or(Error::InvalidArgument("owner copy has no parent directory"))?;
        let pool =
            Self::open_object_owner_image(std::slice::from_ref(&image), limits, Group::open)?;
        let verified = verify(&pool)?;
        File::open(&image)?.sync_all()?;
        File::open(parent)?.sync_all()?;
        if let Some(directory) = parent.parent() {
            File::open(directory)?.sync_all()?;
        }
        Ok(verified)
    }

    /// Copy a stopped, exclusively held owner. The caller validates its source authority.
    /// Publish the new image only after the independent local copy has opened and passed validation.
    pub fn prepare_object_owner_copy(
        &self,
        destination: &Path,
        validate: impl FnOnce(&Pool) -> Result<()>,
    ) -> Result<PathBuf> {
        format::check(self.store.get(FORMAT_KEY)?.as_deref())?;
        Self::require_unbound(&self.store)?;
        require_dedicated(&self.store)?;
        let mut destination = NewDestination::create(destination)?;
        let staged = destination.path.join(".pool.stage");
        let limits = self.store.limits().clone();
        let mut instance = [0; 16];
        getrandom::fill(&mut instance).map_err(|error| Error::Backend(Box::new(error)))?;
        if instance == [0; 16]
            || instance == self.id()
            || instance == self.object_store_instance()?
        {
            return Err(Error::ResourceExhausted(
                "invalid new object Store instance".into(),
            ));
        }
        {
            let _memory = self.store.reserve_memory(WORKING_BYTES)?;
            let mut copier = SparseCopy::new();
            self.store.read_owned_image(|metadata, input| {
                copier.copy(input, &mut new_file(&staged)?, metadata.len())
            })?;
        }

        let paths = std::slice::from_ref(&staged);
        {
            let store = Self::open_store(Group::open_without_repair(paths)?, limits.clone())?;
            Self::require_unbound(&store)?;
            if store.id() != self.id() {
                return Err(Error::Corruption(
                    "copied object owner identity differs".into(),
                ));
            }
            store.transaction(|tx| tx.put(STORE_INSTANCE_KEY, &instance))?;
        }
        {
            let copied = Self::open_for_object_owner_copy(paths, limits)?;
            validate(&copied)?;
        }
        let final_image = destination.path.join("pool.img");
        File::open(&staged)?.sync_all()?;
        let directory = File::open(&destination.path)?;
        directory.sync_all()?;
        fs::hard_link(&staged, &final_image)?;
        fs::remove_file(&staged)?;
        directory.sync_all()?;
        destination.committed = true;
        Ok(final_image)
    }
}

fn require_dedicated(store: &volume::Store) -> Result<()> {
    let catalogue = crate::filesystem::CATALOGUE;
    if store.get(catalogue)?.is_some()
        || store
            .scan(Some(catalogue), 1)?
            .entries
            .first()
            .is_some_and(|(key, _)| key.starts_with(catalogue))
        || crate::block::has_owner_records(store)?
    {
        return Err(Error::InvalidArgument(
            "owner copy requires a dedicated COW S3 Pool",
        ));
    }
    Ok(())
}

struct NewDestination {
    path: PathBuf,
    committed: bool,
}

impl NewDestination {
    fn create(path: &Path) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        let name = path.file_name().ok_or(Error::InvalidArgument(
            "missing object owner destination directory",
        ))?;
        let path = parent.join(name);
        private_dir(&path)?;
        let destination = Self {
            path,
            committed: false,
        };
        File::open(parent)?.sync_all()?;
        Ok(destination)
    }
}

impl Drop for NewDestination {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

fn new_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{DatasetId, ObjectCondition};
    use std::os::unix::fs::PermissionsExt;

    const DATASET: DatasetId = DatasetId(7);

    fn image_hash(path: &Path) -> io::Result<blake3::Hash> {
        let mut hasher = blake3::Hasher::new();
        hasher.update_reader(File::open(path)?)?;
        Ok(hasher.finalize())
    }

    #[test]
    fn copy_validates_before_publication_and_reopens_independently() -> Result<()> {
        let root = tempfile::tempdir()?;
        let image = root.path().join("source.img");
        let limits = Limits::default();
        let source = Pool::create_image(&image, 16 << 20, limits.clone())?;
        let data = vec![7; 64 << 10];
        let object = source.user_objects().put_object_bytes(
            DATASET,
            "mango",
            &data,
            ObjectCondition::Missing,
            b"metadata",
        )?;
        let source_instance = source.object_store_instance()?;
        drop(source);

        let original = image_hash(&image)?;
        let source =
            Pool::open_for_object_owner_copy(std::slice::from_ref(&image), limits.clone())?;
        let verify = |copied: &Pool| {
            assert_eq!(copied.user_objects().head_object(DATASET, "mango")?, object);
            let mut readback = Vec::new();
            copied
                .user_objects()
                .get_range(&object, 0, object.size, &mut readback)?;
            assert_eq!(readback, data);
            Ok(())
        };

        let refused = root.path().join("refused");
        assert!(matches!(
            source.prepare_object_owner_copy(&refused, |copied| {
                verify(copied)?;
                assert!(!refused.join("pool.img").exists());
                Err(Error::Conflict("validation deliberately declined".into()))
            }),
            Err(Error::Conflict(_))
        ));
        assert!(!refused.exists());

        let existing = root.path().join("existing");
        fs::create_dir(&existing)?;
        fs::write(existing.join("pool.img"), b"leave untouched")?;
        assert!(
            source
                .prepare_object_owner_copy(&existing, |_| unreachable!())
                .is_err()
        );
        assert_eq!(fs::read(existing.join("pool.img"))?, b"leave untouched");

        let destination = root.path().join("target");
        let copied = source.prepare_object_owner_copy(&destination, |pool| {
            assert!(!destination.join("pool.img").exists());
            assert_ne!(pool.object_store_instance()?, source_instance);
            verify(pool)
        })?;
        assert_eq!(copied, destination.canonicalize()?.join("pool.img"));
        assert_eq!(fs::metadata(&destination)?.permissions().mode() & 0o077, 0);
        assert!(!destination.join(".pool.stage").exists());
        assert_eq!(image_hash(&image)?, original);
        drop(source);

        fs::remove_file(&image)?;
        let reopened = Pool::open_for_object_owner_copy(&[copied], limits)?;
        assert_ne!(reopened.object_store_instance()?, source_instance);
        verify(&reopened)?;
        Ok(())
    }

    #[test]
    fn rebase_verifies_moved_copy_without_mutating_on_validation_error() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source_path = root.path().join("source.img");
        let prepared = root.path().join("prepared");
        let moved = root.path().join("moved");
        let limits = Limits::default();
        let source = Pool::create_image(&source_path, 16 << 20, limits.clone())?;
        let body = vec![19; 64 << 10];
        let object = source.user_objects().put_object_bytes(
            DATASET,
            "move",
            &body,
            ObjectCondition::Missing,
            &[],
        )?;
        source.prepare_object_owner_copy(&prepared, |_| Ok(()))?;
        drop(source);

        fs::rename(&prepared, &moved)?;
        let image = moved.join("pool.img");
        let paths = std::slice::from_ref(&image);
        let before = image_hash(&image)?;
        let verify = |pool: &Pool| -> Result<()> {
            assert_eq!(pool.user_objects().head_object(DATASET, "move")?, object);
            let mut output = Vec::new();
            pool.user_objects()
                .get_range(&object, 0, object.size, &mut output)?;
            assert_eq!(output, body);
            Ok(())
        };
        assert!(matches!(
            Pool::rebase_object_owner_copy(paths, limits.clone(), |pool| {
                verify(pool)?;
                Err::<(), _>(Error::Conflict("test rejected owner validation".into()))
            }),
            Err(Error::Conflict(_))
        ));
        assert_eq!(image_hash(&image)?, before);

        let cut = Pool::rebase_object_owner_copy(paths, limits.clone(), |pool| {
            verify(pool)?;
            pool.raw_store().generation()
        })?;
        let reopened = Pool::open_for_object_owner_copy(paths, limits)?;
        assert_eq!(reopened.raw_store().generation()?, cut);
        verify(&reopened)?;
        Ok(())
    }

    #[test]
    fn strict_copy_rejects_other_bound_roles_and_shared_approval() -> Result<()> {
        use contracts::block::VolumeId;
        use contracts::routing::{OwnerEpoch, ShardId};

        let root = tempfile::tempdir()?;
        for files in [false, true] {
            let image = root
                .path()
                .join(if files { "files.img" } else { "block.img" });
            let limits = Limits::default();
            let source = Pool::create_image(&image, 16 << 20, limits.clone())?;
            if files {
                source.filesystem(DATASET, true)?;
            } else {
                crate::block::NativeBlockShard::new(source.raw_store(), ShardId(0)).create_volume(
                    VolumeId([1; 16]),
                    OwnerEpoch(1),
                    4096,
                )?;
            }
            let destination = root.path().join("reject");
            assert!(matches!(
                source.prepare_object_owner_copy(&destination, |_| unreachable!()),
                Err(Error::InvalidArgument(_))
            ));
            assert!(!destination.exists());
            drop(source);
            assert!(matches!(
                Pool::open_for_object_owner_copy(&[image], limits),
                Err(Error::InvalidArgument(_))
            ));
        }

        let shared = root.path().join("shared.img");
        let limits = Limits::default();
        drop(Pool::create_image(&shared, 16 << 20, limits.clone())?);
        Pool::bind_shared_approval(std::slice::from_ref(&shared), limits.clone())?;
        assert!(matches!(
            Pool::open_for_object_owner_copy(&[shared], limits),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }
}
