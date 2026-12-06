//! Offline copy of a settled, dedicated COW S3 Pool image and its bound approval journal.
use super::{
    OfflinePool, Pool, checkpoint_batch_limit,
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
use volume::{Limits, device::Group, journal::Shard};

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
}

impl OfflinePool {
    /// Acquire a stopped, settled dedicated COW S3 owner without replay or repair.
    /// Fails closed if control witnesses need repair or any uncheckpointed approval remains.
    pub fn open_for_object_owner_copy(
        paths: &[PathBuf],
        approval_dir: Option<&Path>,
        limits: Limits,
    ) -> Result<Self> {
        let store = open_dedicated_store(paths, limits, Group::open_without_repair)?;
        let bound = Pool::open_bound_settled::<(), 1>(store, approval_dir)?;
        Ok(Self(bound))
    }

    /// Repair control witnesses and settle pending approvals after an interrupted transfer
    /// before resuming verification.
    pub fn open_for_object_owner_transfer(
        paths: &[PathBuf],
        approval_dir: Option<&Path>,
        limits: Limits,
    ) -> Result<Self> {
        let store = open_dedicated_store(paths, limits, Group::open)?;
        let bound = Pool::open_bound_shared::<(), 1>(store, approval_dir)?;
        let batch = checkpoint_batch_limit(&bound.pool.store);
        while bound.checkpoint(batch)?.count() != 0 {}
        Ok(Self(bound))
    }

    /// Verify and fsync a moved prepared image and its approval journal at its destination path.
    /// The caller must control the destination directory exclusively during this operation.
    pub fn rebase_object_owner_copy<T>(
        paths: &[PathBuf],
        approval_dir: Option<&Path>,
        limits: Limits,
        verify: impl FnOnce(&Pool) -> Result<T>,
    ) -> Result<T> {
        let [path] = paths else {
            return Err(Error::InvalidArgument(
                "owner rebase requires a single member".into(),
            ));
        };
        if path.file_name() != Some(OsStr::new("pool.img"))
            || !fs::symlink_metadata(path)?.is_file()
        {
            return Err(Error::InvalidArgument(
                "owner rebase requires the copied pool.img".into(),
            ));
        }
        let image = path.canonicalize()?;
        let parent = image.parent().ok_or(Error::InvalidArgument(
            "owner copy has no parent directory".into(),
        ))?;
        let pool = Self::open_for_object_owner_transfer(
            std::slice::from_ref(&image),
            approval_dir,
            limits,
        )?;
        let anchor = pool.shared_anchor()?;
        let binding = pool.shared_binding()?;
        let verified = verify(&pool)?;
        File::open(&image)?.sync_all()?;
        fsync_approval_tree(&anchor, binding)?;
        File::open(parent)?.sync_all()?;
        if let Some(directory) = parent.parent() {
            File::open(directory)?.sync_all()?;
        }
        Ok(verified)
    }

    /// Copy a stopped, settled, exclusively held owner. The caller validates its source authority.
    /// Publish the new image only after the independent local copy has opened and passed validation.
    pub fn prepare_object_owner_copy(
        &self,
        destination: &Path,
        validate: impl FnOnce(&Pool) -> Result<()>,
    ) -> Result<PathBuf> {
        self.require_settled()?;
        format::check(self.store.get(FORMAT_KEY)?.as_deref())?;
        require_dedicated(&self.store)?;
        let binding = self.shared_binding()?;
        let src_anchor = self.shared_anchor()?;
        let mut destination = NewDestination::create(destination)?;
        let staged = destination.path.join(".pool.stage");
        let staged_slab = destination.path.join(".pool.stage.slab");
        let dst_anchor = destination.path.join("pool.img.store-approval");
        let dst_slab = destination.path.join("pool.img.slab");
        let src_slab = self
            .control_image_sidecar_path(".slab", "object owner copy requires regular image")
            .ok();
        let src_wal = self
            .control_image_sidecar_path(".overlay.wal", "object owner copy requires regular image")
            .ok();
        let staged_wal = destination.path.join(".pool.stage.overlay.wal");
        let limits = self.store.limits().clone();
        let mut instance = [0; 16];
        getrandom::fill(&mut instance).map_err(Error::backend)?;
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
            copy_settled_approval(&src_anchor, &dst_anchor, binding, &mut copier)?;
            if let Some(src_wal) = &src_wal
                && src_wal.is_file()
            {
                let len = fs::metadata(src_wal)?.len();
                copier.copy(&mut File::open(src_wal)?, &mut new_file(&staged_wal)?, len)?;
            }
            if let Some(src_slab) = &src_slab
                && src_slab.is_dir()
            {
                copy_dir_recursive(src_slab, &staged_slab, &mut copier)?;
            }
        }

        let paths = std::slice::from_ref(&staged);
        {
            let store = Pool::open_store(Group::open_without_repair(paths)?, limits.clone())?;
            if !Pool::has_shared_binding_in(&store)? {
                return Err(Error::Conflict(
                    "copied object owner lost its shared approval binding".into(),
                ));
            }
            if store.id() != self.id() {
                return Err(Error::Corruption(
                    "copied object owner identity differs".into(),
                ));
            }
            store.flush_delta_overlay()?;
            store.transaction(|tx| tx.put(STORE_INSTANCE_KEY, &instance))?;
        }
        {
            let copied = Self::open_for_object_owner_copy(paths, Some(&dst_anchor), limits)?;
            validate(&copied)?;
        }
        if staged_wal.exists() {
            fs::remove_file(&staged_wal)?;
        }
        let final_image = destination.path.join("pool.img");
        File::open(&staged)?.sync_all()?;
        fsync_approval_tree(&dst_anchor, binding)?;
        let directory = File::open(&destination.path)?;
        directory.sync_all()?;
        fs::hard_link(&staged, &final_image)?;
        fs::remove_file(&staged)?;
        if staged_slab.is_dir() {
            model::fs::atomic_rename(&staged_slab, &dst_slab)?;
        }
        directory.sync_all()?;
        destination.committed = true;
        Ok(final_image)
    }
}

fn open_dedicated_store(
    paths: &[PathBuf],
    limits: Limits,
    open: impl FnOnce(&[PathBuf]) -> Result<Group>,
) -> Result<std::sync::Arc<volume::Store>> {
    let [path] = paths else {
        return Err(Error::InvalidArgument(
            "owner copy requires a single member".into(),
        ));
    };
    if !fs::metadata(path)?.is_file() {
        return Err(Error::InvalidArgument(
            "owner copy requires a regular image".into(),
        ));
    }
    let store = Pool::open_store(open(paths)?, limits)?;
    require_dedicated(&store)?;
    Ok(store)
}

fn copy_settled_approval(
    src_anchor: &Path,
    dst_anchor: &Path,
    binding: u128,
    copier: &mut SparseCopy,
) -> Result<()> {
    let src_instance = Shard::instance_directory(src_anchor, binding);
    let dst_instance = Shard::instance_directory(dst_anchor, binding);
    private_dir(dst_anchor)?;
    private_dir(&dst_instance)?;
    for lane in ["0", "1"] {
        let src_lane = src_instance.join(lane);
        let dst_lane = dst_instance.join(lane);
        if !fs::symlink_metadata(&src_lane)?.is_dir() {
            return Err(Error::Corruption(
                "source approval lane is not a directory".into(),
            ));
        }
        private_dir(&dst_lane)?;
        copy_regular_file(
            &src_lane.join("publication"),
            &dst_lane.join("publication"),
            copier,
        )?;
        for entry in fs::read_dir(&src_lane)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(text) = name.to_str() else {
                continue;
            };
            let Some(ordinal) = text.strip_prefix("payload-") else {
                continue;
            };
            if ordinal.len() != 16 || u64::from_str_radix(ordinal, 16).is_err() {
                return Err(Error::Corruption("invalid journal segment name".into()));
            }
            copy_regular_file(&entry.path(), &dst_lane.join(&name), copier)?;
        }
        File::open(&dst_lane)?.sync_all()?;
    }
    File::open(&dst_instance)?.sync_all()?;
    File::open(dst_anchor)?.sync_all()?;
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path, copier: &mut SparseCopy) -> Result<()> {
    private_dir(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst.join(name);
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.is_dir() {
            copy_dir_recursive(&src_path, &dst_path, copier)?;
        } else if meta.is_file() {
            copy_regular_file(&src_path, &dst_path, copier)?;
        }
    }
    Ok(())
}

fn copy_regular_file(src: &Path, dst: &Path, copier: &mut SparseCopy) -> Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if !meta.is_file() {
        return Err(Error::Corruption(
            "approval journal artifact is not a regular file".into(),
        ));
    }
    let mut input = File::open(src)?;
    let mut output = new_file(dst)?;
    copier.copy(&mut input, &mut output, meta.len())?;
    output.sync_all()?;
    Ok(())
}

fn fsync_approval_tree(anchor: &Path, binding: u128) -> Result<()> {
    let instance = Shard::instance_directory(anchor, binding);
    for lane in ["0", "1"] {
        let lane_dir = instance.join(lane);
        File::open(lane_dir.join("publication"))?.sync_all()?;
        for entry in fs::read_dir(&lane_dir)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("payload-"))
            {
                if !entry.file_type()?.is_file() {
                    return Err(Error::Corruption(
                        "approval journal segment is not a regular file".into(),
                    ));
                }
                File::open(entry.path())?.sync_all()?;
            }
        }
        File::open(&lane_dir)?.sync_all()?;
    }
    File::open(&instance)?.sync_all()?;
    File::open(anchor)?.sync_all()?;
    Ok(())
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
            "owner copy requires a dedicated COW S3 Pool".into(),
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
            "missing object owner destination directory".into(),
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
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::approval::Owner;
    use model::{DatasetId, ObjectCondition};
    use std::{
        os::unix::fs::PermissionsExt,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::Duration,
    };

    const DATASET: DatasetId = DatasetId(7);

    fn image_hash(path: &Path) -> io::Result<blake3::Hash> {
        let mut hasher = blake3::Hasher::new();
        hasher.update_reader(File::open(path)?)?;
        Ok(hasher.finalize())
    }

    #[test]
    fn object_owner_copy_rebase_and_strict_role_settlement_rules() -> Result<()> {
        use contracts::{
            block::VolumeId,
            routing::{OwnerEpoch, ShardId},
        };
        let root = tempfile::tempdir()?;
        let image = root.path().join("source.img");
        let limits = Limits::default;
        let source = Pool::create_image(&image, 16 << 20, limits())?;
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
            OfflinePool::open_for_object_owner_copy(std::slice::from_ref(&image), None, limits())?;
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
        assert_eq!(
            model::fs::read_bounded(&existing.join("pool.img"), 64)?,
            b"leave untouched"
        );

        let destination = root.path().join("target");
        let copied = source.prepare_object_owner_copy(&destination, |pool| {
            assert!(
                !destination.join("pool.img").exists()
                    && pool.object_store_instance()? != source_instance
            );
            verify(pool)
        })?;
        assert_eq!(
            (
                copied,
                fs::metadata(&destination)?.permissions().mode() & 0o077,
                destination.join(".pool.stage").exists(),
                image_hash(&image)?
            ),
            (
                destination.canonicalize()?.join("pool.img"),
                0,
                false,
                original
            )
        );
        let source_approval = source.shared_anchor()?;
        drop(source);
        fs::remove_file(&image)?;
        fs::remove_dir_all(&source_approval)?;

        let moved = root.path().join("moved");
        fs::rename(&destination, &moved)?;
        let moved_img = moved.join("pool.img");
        let moved_paths = std::slice::from_ref(&moved_img);
        let before_rebase = image_hash(&moved_img)?;
        assert!(matches!(
            OfflinePool::rebase_object_owner_copy(moved_paths, None, limits(), |pool| {
                verify(pool)?;
                Err::<(), _>(Error::Conflict("rejected".into()))
            }),
            Err(Error::Conflict(_))
        ));
        assert_eq!(image_hash(&moved_img)?, before_rebase);
        let cut = OfflinePool::rebase_object_owner_copy(moved_paths, None, limits(), |pool| {
            verify(pool)?;
            pool.raw_store().generation()
        })?;
        let reopened = OfflinePool::open_for_object_owner_copy(moved_paths, None, limits())?;
        assert_ne!(reopened.object_store_instance()?, source_instance);
        assert_eq!(reopened.raw_store().generation()?, cut);
        verify(&reopened)?;
        drop(reopened);

        for files in [false, true] {
            let role_img = root
                .path()
                .join(if files { "files.img" } else { "block.img" });
            let s = Pool::create_image(&role_img, 16 << 20, limits())?;
            if files {
                s.filesystem(DATASET, true)?;
            } else {
                crate::block::NativeBlockShard::new(s.raw_store(), ShardId(0)).create_volume(
                    VolumeId([1; 16]),
                    OwnerEpoch(1),
                    4096,
                )?;
            }
            drop(s);
            assert!(matches!(
                OfflinePool::open_for_object_owner_copy(&[role_img], None, limits()),
                Err(Error::InvalidArgument(_))
            ));
        }

        let shared = root.path().join("shared.img");
        drop(Pool::create_image(&shared, 16 << 20, limits())?);
        let owner = Owner::open_for_serving(std::slice::from_ref(&shared), None, limits())?;
        let (runtime, stop) = (owner.runtime(), Arc::new(AtomicBool::new(false)));
        let dispatch = thread::spawn({
            let (rt, stop) = (Arc::clone(runtime), Arc::clone(&stop));
            move || {
                while !stop.load(Ordering::Acquire) {
                    let _ = rt.dispatch_batch(Duration::from_millis(5));
                }
            }
        });
        let payload = vec![0x5Au8; 32 * 1024];
        let journaled = owner.user_objects().put_object_bytes(
            DATASET,
            "journaled-s3",
            &payload,
            ObjectCondition::Missing,
            b"zero-copy",
        )?;
        assert_eq!(runtime.pending_status()?.total, 1);
        stop.store(true, Ordering::Release);
        let _ = runtime.close_admission();
        dispatch.join().unwrap();
        drop(owner);

        let before = image_hash(&shared)?;
        assert!(matches!(
            OfflinePool::open_for_object_owner_copy(std::slice::from_ref(&shared), None, limits()),
            Err(Error::Conflict(_))
        ));
        assert_eq!(image_hash(&shared)?, before);

        let settled = OfflinePool::open(std::slice::from_ref(&shared), None, limits())?;
        let src_approval = settled.shared_anchor()?;
        drop(settled);
        let source =
            OfflinePool::open_for_object_owner_copy(std::slice::from_ref(&shared), None, limits())?;
        let copied_dir = root.path().join("copied-bound-s3");
        let copied_img = source.prepare_object_owner_copy(&copied_dir, |pool| {
            let mut out = Vec::new();
            pool.user_objects()
                .get_range(&journaled, 0, journaled.size, &mut out)?;
            assert_eq!(out, payload);
            Ok(())
        })?;
        drop(source);
        fs::remove_file(&shared)?;
        fs::remove_dir_all(&src_approval)?;
        let reopened = OfflinePool::open_for_object_owner_copy(&[copied_img], None, limits())?;
        let mut out = Vec::new();
        reopened
            .user_objects()
            .get_range(&journaled, 0, journaled.size, &mut out)?;
        assert_eq!(out, payload);
        Ok(())
    }
}
