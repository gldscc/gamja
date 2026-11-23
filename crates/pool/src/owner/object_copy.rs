//! Offline copy of a dedicated direct S3 Pool and its immutable payload sidecar.
use super::{FORMAT_KEY, JOURNAL_PATH, Pool, PoolFormat};
use crate::migration::image::{SparseCopy, WORKING_BYTES};
use metadata::MetadataStore;
use model::{Error, Result};
use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, Dir, FileType, Mode, OFlags, fsync, open, openat, statat},
};
use std::{
    ffi::{CStr, OsStr},
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
};
use volume::{Limits, device::Group};

const STORE_INSTANCE_KEY: &[u8] = b"\x80pool/object-store-instance";

impl Pool {
    /// The local Store incarnation remains stable across restarts and sidecar rebases.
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

    /// Acquire a stopped, checkpointed direct S3 owner without replay or repair.
    pub fn open_for_object_owner_copy(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::open_checkpointed_object_owner(paths, limits, Group::open_without_repair)
    }

    /// Repair control witnesses after an interrupted transfer while leaving its journal cut fixed.
    pub fn open_for_object_owner_transfer(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::open_checkpointed_object_owner(paths, limits, Group::open)
    }

    fn open_checkpointed_object_owner(
        paths: &[PathBuf],
        limits: Limits,
        open: impl FnOnce(&[PathBuf]) -> Result<Group>,
    ) -> Result<Self> {
        let pool = Self::open_object_owner_image(paths, limits, open)?;
        pool.bind_checkpointed_object_journal(&pool.saved_journal_path()?)?;
        Ok(pool)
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
        let (store, format) = Self::open_store(open(paths)?, limits)?;
        require_dedicated(&store, format)?;
        Self::from_store_with_metadata(store, MetadataStore::open_database_without_repair)
    }

    fn bind_checkpointed_object_journal(&self, directory: &Path) -> Result<()> {
        open_sidecar(directory)?;
        self.install_journal(Arc::new(
            crate::objects::journal::Journal::open_checkpointed(
                directory,
                self.store.clone(),
                self.metadata.clone(),
                self.blob.clone(),
                self.objects.clone(),
            )?,
        ))
    }

    /// Rebind a moved prepared image to its local sidecar after verifying the frozen owner.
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
        let destination = parent.join("s3-journal");
        let pool =
            Self::open_object_owner_image(std::slice::from_ref(&image), limits, Group::open)?;
        let saved = pool.saved_journal_path()?;
        let moved = saved != destination;
        if moved {
            match fs::symlink_metadata(&saved) {
                Ok(_) => return Err(Error::Conflict("saved object journal still exists".into())),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }

        sync_sidecar(&open_sidecar(&destination)?)?;
        pool.bind_checkpointed_object_journal(&destination)?;
        let verified = verify(&pool)?;
        if moved {
            File::open(parent)?.sync_all()?;
            if let Some(directory) = parent.parent() {
                File::open(directory)?.sync_all()?;
            }
            pool.store.transaction(|tx| {
                if tx.get(JOURNAL_PATH)?.as_deref() != Some(saved.as_os_str().as_bytes()) {
                    return Err(Error::Conflict("saved object journal changed".into()));
                }
                tx.put(JOURNAL_PATH, destination.as_os_str().as_bytes())
            })?;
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
        require_dedicated(
            &self.store,
            PoolFormat::read(self.store.get(FORMAT_KEY)?.as_deref())?,
        )?;
        let journal = self
            .journal
            .get()
            .ok_or_else(|| Error::Corruption("direct S3 journal is not open".into()))?;
        let source = self.saved_journal_path()?;
        let mut destination = NewDestination::create(destination)?;
        let staged = destination.path.join(".pool.stage");
        let sidecar = destination.path.join("s3-journal");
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
            journal.inspect_checkpointed(|| {
                self.store.read_owned_image(|metadata, input| {
                    copier.copy(input, &mut new_file(&staged)?, metadata.len())?;
                    let source = open_sidecar(&source)?;
                    copy_directory(&source, &sidecar, &mut copier)
                })
            })?;
        }

        let paths = std::slice::from_ref(&staged);
        {
            let (store, format) =
                Self::open_store(Group::open_without_repair(paths)?, limits.clone())?;
            if format != PoolFormat::DirectS3 || store.id() != self.id() {
                return Err(Error::Corruption(
                    "copied object owner identity differs".into(),
                ));
            }
            store.transaction(|tx| {
                if tx.get(JOURNAL_PATH)?.as_deref() != Some(source.as_os_str().as_bytes()) {
                    return Err(Error::Corruption(
                        "copied object journal directory differs".into(),
                    ));
                }
                tx.put(STORE_INSTANCE_KEY, &instance)?;
                tx.put(JOURNAL_PATH, sidecar.as_os_str().as_bytes())
            })?;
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

fn require_dedicated(store: &volume::Store, format: PoolFormat) -> Result<()> {
    let catalogue = crate::filesystem::CATALOGUE;
    if format != PoolFormat::DirectS3
        || store.get(catalogue)?.is_some()
        || store
            .scan(Some(catalogue), 1)?
            .entries
            .first()
            .is_some_and(|(key, _)| key.starts_with(catalogue))
        || crate::block::has_owner_records(store)?
    {
        return Err(Error::InvalidArgument(
            "owner copy requires a dedicated direct S3 Pool",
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

fn open_sidecar(path: &Path) -> Result<OwnedFd> {
    Ok(open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?)
}

fn copy_directory(source: &OwnedFd, destination: &Path, copier: &mut SparseCopy) -> Result<()> {
    private_dir(destination)?;
    visit_directory(source, |name, kind, file| {
        let target = destination.join(OsStr::from_bytes(name.to_bytes()));
        if kind == FileType::Directory {
            return copy_directory(&file, &target, copier);
        }
        let mut input = File::from(file);
        let length = input.metadata()?.len();
        copier.copy(&mut input, &mut new_file(&target)?, length)?;
        if input.metadata()?.len() != length {
            return Err(Error::Conflict("object journal entry size changed".into()));
        }
        Ok(())
    })?;
    File::open(destination)?.sync_all()?;
    Ok(())
}

fn sync_sidecar(directory: &OwnedFd) -> Result<()> {
    visit_directory(directory, |_, kind, file| {
        if kind == FileType::Directory {
            visit_directory(&file, |_, kind, member| {
                if kind != FileType::RegularFile {
                    return Err(Error::InvalidArgument(
                        "unexpected nested object journal directory",
                    ));
                }
                Ok(fsync(&member).map_err(io::Error::from)?)
            })?;
        }
        Ok(fsync(&file).map_err(io::Error::from)?)
    })?;
    Ok(fsync(directory).map_err(io::Error::from)?)
}

fn visit_directory(
    source: &OwnedFd,
    mut visit: impl FnMut(&CStr, FileType, OwnedFd) -> Result<()>,
) -> Result<()> {
    let cursor = rustix::io::dup(source).map_err(io::Error::from)?;
    let mut directory = Dir::new(cursor).map_err(io::Error::from)?;
    while let Some(entry) = directory.read() {
        let entry = entry.map_err(io::Error::from)?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let status = statat(source, name, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from)?;
        let kind = FileType::from_raw_mode(status.st_mode);
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let flags = match kind {
            FileType::Directory => flags | OFlags::DIRECTORY,
            FileType::RegularFile => flags,
            _ => {
                return Err(Error::InvalidArgument(
                    "object journal contains a non-regular entry",
                ));
            }
        };
        let file = openat(source, name, flags, Mode::empty()).map_err(io::Error::from)?;
        if FileType::from_raw_mode(rustix::fs::fstat(&file).map_err(io::Error::from)?.st_mode)
            != kind
        {
            return Err(Error::Conflict("object journal entry type changed".into()));
        }
        visit(name, kind, file)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{DatasetId, ObjectCondition};
    use std::os::unix::fs::{PermissionsExt, symlink};

    const DATASET: DatasetId = DatasetId(7);

    fn image_hash(path: &Path) -> io::Result<blake3::Hash> {
        let mut hasher = blake3::Hasher::new();
        hasher.update_reader(File::open(path)?)?;
        Ok(hasher.finalize())
    }

    #[test]
    fn fresh_direct_journal_does_not_adopt_a_bound_legacy_half() -> Result<()> {
        use volume::journal::Shard;

        let root = tempfile::tempdir()?;
        let image = root.path().join("source.img");
        let mut pool = Pool::create_image(&image, 16 << 20, Limits::default())?;
        let store = pool.raw_store();
        let anchor = image
            .canonicalize()?
            .with_file_name("source.img.s3-journal");
        fs::create_dir(&anchor)?;
        let old_lane = anchor.join("0");
        let shard = Shard::create_segmented(&old_lane, store.clone(), 2)?;
        let before = store.generation()?;
        assert!(matches!(
            pool.enable_object_journal(),
            Err(Error::Conflict(_))
        ));
        assert!(!pool.has_object_journal());
        assert!(store.get(JOURNAL_PATH)?.is_none());
        assert_eq!(store.generation()?, before);
        assert!(Shard::has_binding(&store, 2)? && !Shard::has_binding(&store, 3)?);
        assert_eq!(fs::read_dir(&anchor)?.count(), 1);
        assert!(old_lane.join("publication").is_file() && shard.is_unused());
        Ok(())
    }

    #[test]
    fn copy_validates_before_publication_and_reopens_without_the_source_sidecar() -> Result<()> {
        let root = tempfile::tempdir()?;
        let image = root.path().join("source.img");
        let limits = Limits::default();
        let mut source = Pool::create_image(&image, 16 << 20, limits.clone())?;
        let before = source.raw_store().generation()?;
        let anchor = image
            .canonicalize()?
            .with_file_name("source.img.s3-journal");
        fs::create_dir(&anchor)?;
        let orphan = anchor.join("interrupted");
        fs::create_dir(&orphan)?;
        fs::write(orphan.join("publication"), b"unowned bytes")?;
        source.enable_object_journal()?;
        assert_eq!(source.raw_store().generation()?, before + 1);
        let journal = source.saved_journal_path()?;
        assert_eq!(journal.parent(), Some(anchor.as_path()));
        assert_ne!(journal, orphan);
        assert_eq!(fs::read(orphan.join("publication"))?, b"unowned bytes");
        let data = vec![7; 64 << 10];
        let object = source.user_objects().put_object_bytes(
            DATASET,
            "mango",
            &data,
            ObjectCondition::Missing,
            b"metadata",
        )?;
        let pending = root.path().join("pending");
        assert!(matches!(
            source.prepare_object_owner_copy(&pending, |_| unreachable!()),
            Err(Error::Conflict(_))
        ));
        assert!(!pending.exists());
        assert_eq!(source.checkpoint_object_journal()?, 1);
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

        let link = journal.join("0/unexpected-link");
        symlink(&image, &link)?;
        let rejected = root.path().join("linked");
        assert!(matches!(
            source.prepare_object_owner_copy(&rejected, |_| unreachable!()),
            Err(Error::InvalidArgument(_))
        ));
        assert!(!rejected.exists());
        fs::remove_file(link)?;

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
            verify(pool)
        })?;
        assert_eq!(copied, destination.canonicalize()?.join("pool.img"));
        assert_eq!(fs::metadata(&destination)?.permissions().mode() & 0o077, 0);
        assert!(!destination.join(".pool.stage").exists());
        assert_eq!(source.saved_journal_path()?, journal);
        assert_eq!(image_hash(&image)?, original);
        drop(source);
        fs::rename(journal, root.path().join("hidden-source-journal"))?;
        let reopened = Pool::open_for_object_owner_copy(&[copied], limits)?;
        assert_eq!(
            reopened.saved_journal_path()?,
            destination.canonicalize()?.join("s3-journal")
        );
        verify(&reopened)?;
        Ok(())
    }

    #[test]
    fn rebase_publishes_only_the_verified_local_sidecar() -> Result<()> {
        use volume::device::{FaultAction, FaultInjection};

        let root = tempfile::tempdir()?;
        let source_path = root.path().join("source.img");
        let prepared = root.path().join("prepared");
        let moved = root.path().join("moved");
        let limits = Limits::default();
        let mut source = Pool::create_image(&source_path, 16 << 20, limits.clone())?;
        source.enable_object_journal()?;
        let body = vec![19; 64 << 10];
        let object = source.user_objects().put_object_bytes(
            DATASET,
            "move",
            &body,
            ObjectCondition::Missing,
            &[],
        )?;
        assert_eq!(source.checkpoint_object_journal()?, 1);
        source.prepare_object_owner_copy(&prepared, |_| Ok(()))?;
        let original_journal = prepared.canonicalize()?.join("s3-journal");
        fs::rename(&prepared, &moved)?;
        let image = moved.join("pool.img");
        let paths = std::slice::from_ref(&image);
        let before = image_hash(&image)?;
        let rebase = |verify: &mut dyn FnMut(&Pool) -> Result<()>| {
            Pool::rebase_object_owner_copy(paths, limits.clone(), verify)
        };
        assert!(Pool::open_for_object_owner_copy(paths, limits.clone()).is_err());

        fs::create_dir(&prepared)?;
        fs::create_dir(&original_journal)?;
        assert!(matches!(
            rebase(&mut |_| unreachable!()),
            Err(Error::Conflict(_))
        ));
        fs::remove_dir(&original_journal)?;
        fs::remove_dir(&prepared)?;

        let link = moved.join("s3-journal/0/link");
        symlink(&source_path, &link)?;
        assert!(matches!(
            rebase(&mut |_| unreachable!()),
            Err(Error::InvalidArgument(_))
        ));
        fs::remove_file(&link)?;

        let verify = |pool: &Pool| {
            assert_eq!(pool.user_objects().head_object(DATASET, "move")?, object);
            let mut output = Vec::new();
            pool.user_objects()
                .get_range(&object, 0, object.size, &mut output)?;
            assert_eq!(output, body);
            Ok(())
        };
        assert!(matches!(
            rebase(&mut |pool| {
                verify(pool)?;
                Err(Error::Conflict("test rejected owner validation".into()))
            }),
            Err(Error::Conflict(_))
        ));
        assert_eq!(image_hash(&image)?, before);

        assert!(
            rebase(&mut |pool| {
                assert_eq!(pool.saved_journal_path()?, original_journal);
                let store = pool.raw_store();
                let mut tx = store.begin_write()?;
                tx.inject_fault(Some(FaultInjection {
                    event: 1,
                    action: FaultAction::FailBefore,
                }))?;
                tx.abort()
            })
            .is_err()
        );
        assert_eq!(image_hash(&image)?, before);

        let cut = Pool::rebase_object_owner_copy(paths, limits.clone(), |pool| {
            assert_eq!(pool.saved_journal_path()?, original_journal);
            verify(pool)?;
            pool.raw_store().generation()
        })?;
        let journal = moved.canonicalize()?.join("s3-journal");
        let reopened = Pool::open_for_object_owner_copy(paths, limits.clone())?;
        assert_eq!(reopened.saved_journal_path()?, journal);
        assert_eq!(reopened.raw_store().generation()?, cut + 1);
        verify(&reopened)?;
        drop(reopened);
        rebase(&mut |pool| {
            assert_eq!(pool.raw_store().generation()?, cut + 1);
            verify(pool)
        })?;
        let reopened = Pool::open_for_object_owner_copy(paths, limits)?;
        assert_eq!(reopened.raw_store().generation()?, cut + 1);
        Ok(())
    }

    #[test]
    fn strict_source_open_neither_replays_approvals_nor_removes_orphan_sidecar_files() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let image = root.path().join("source.img");
        let paths = std::slice::from_ref(&image);
        let limits = Limits::default();
        let mut source = Pool::create_image(&image, 16 << 20, limits.clone())?;
        source.enable_object_journal()?;
        source.user_objects().put_object_bytes(
            DATASET,
            "pending",
            b"accepted",
            ObjectCondition::Any,
            &[],
        )?;
        let journal = source.saved_journal_path()?;
        drop(source);
        let before = image_hash(&image)?;
        assert!(matches!(
            Pool::open_for_object_owner_copy(paths, limits.clone()),
            Err(Error::Conflict(_))
        ));
        assert_eq!(image_hash(&image)?, before);

        drop(Pool::open(paths, limits.clone())?);
        let orphan = journal.join("0/.new-payload");
        fs::write(&orphan, b"unapproved temp")?;
        let before = image_hash(&image)?;
        assert!(matches!(
            Pool::open_for_object_owner_copy(paths, limits),
            Err(Error::Conflict(_))
        ));
        assert_eq!(fs::read(orphan)?, b"unapproved temp");
        assert_eq!(image_hash(&image)?, before);
        Ok(())
    }

    #[test]
    fn strict_copy_rejects_other_bound_roles() -> Result<()> {
        use contracts::block::VolumeId;
        use contracts::routing::{OwnerEpoch, ShardId};

        let root = tempfile::tempdir()?;
        for files in [false, true] {
            let image = root
                .path()
                .join(if files { "files.img" } else { "block.img" });
            let limits = Limits::default();
            let mut source = Pool::create_image(&image, 16 << 20, limits.clone())?;
            source.enable_object_journal()?;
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
        Ok(())
    }
}
