//! Multi-share [`MountRouter`] backed remotely by `Directory` and `FilesPort`.

use super::{RemoteExport, map_model_error};
use crate::{
    filesystem::{
        Attributes, DirectoryEntry, DirectoryPage, FileSystem, Kind, Time,
        routing::{Access, EXPORT_ROOT, InodeAddress, MountRouter, RoutedFileSystem},
    },
    wire::{DELAY, NOENT, NfsError, ROFS, Result, STALE},
};
use arc_swap::ArcSwap;
use contracts::{
    containers::{Container, Directory, Kind as ContainerKind},
    files::FilesPort,
    routing::ShardId,
};
use model::{DatasetId, MutexExt};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

const VIRTUAL_COOKIE: u64 = 1 << 63;
const MAX_CACHED_EXPORTS: usize = 256;

/// Factory creating or selecting a [`FilesPort`] for a catalog share's [`DatasetId`].
pub type RemoteFilesFactory = dyn Fn(DatasetId) -> model::Result<Arc<dyn FilesPort>> + Send + Sync;

/// Multi-share `MountRouter` backed remotely by `Directory` (`/v1/catalog`) and `FilesPort` (`/v1/files*`).
pub struct RemoteMountRouter {
    export_id: [u8; 16],
    directory: Arc<dyn Directory>,
    root_export: Option<Arc<RemoteExport>>,
    open_files: Arc<RemoteFilesFactory>,
    exports: ArcSwap<BTreeMap<u64, Arc<RemoteExport>>>,
    exports_write: Mutex<()>,
}

/// Routed multi-share NFSv4 `FileSystem` over remote `Directory` + `FilesPort` RPCs.
pub type RemoteExports = RoutedFileSystem<RemoteMountRouter>;

impl RemoteMountRouter {
    /// Construct a [`RemoteExports`] routing NFS shares discovered from `directory`.
    ///
    /// - When `root_files` is `Some`, slot 0 serves that root export alongside virtual share
    ///   mountpoints (matching native `Exports` behavior).
    /// - When `root_files` is `None`, the export root is a virtual read-only `0o555` directory
    ///   listing shares from `directory`.
    pub fn into_routed(
        export_id: [u8; 16],
        directory: Arc<dyn Directory>,
        root_files: Option<Arc<dyn FilesPort>>,
        open_files: Arc<RemoteFilesFactory>,
    ) -> model::Result<RemoteExports> {
        let root_export = match root_files {
            Some(port) => {
                let export = RemoteExport::new(port).map_err(|_| {
                    model::Error::Io(std::io::Error::other(
                        "failed to query root FilesPort export_info",
                    ))
                })?;
                Some(Arc::new(export))
            }
            None => None,
        };
        let effective_id = if export_id != [0; 16] {
            export_id
        } else if let Some(root) = &root_export {
            root.export_id()
        } else {
            return Err(model::Error::InvalidArgument(
                "remote NFS mount router requires a nonzero export_id",
            ));
        };
        Ok(RoutedFileSystem::from_router(Self {
            export_id: effective_id,
            directory,
            root_export,
            open_files,
            exports: ArcSwap::from_pointee(BTreeMap::new()),
            exports_write: Mutex::new(()),
        }))
    }

    fn share_by_slot(&self, slot: u32) -> Result<Container> {
        self.directory
            .containers(ContainerKind::Share)
            .map_err(map_model_error)?
            .into_iter()
            .find(|c| c.slot == slot)
            .ok_or(NfsError(STALE))
    }

    fn export_for_dataset(&self, dataset: DatasetId) -> Result<Arc<RemoteExport>> {
        if let Some(cached) = self.exports.load().get(&dataset.0).cloned() {
            return Ok(cached);
        }
        let port = (self.open_files)(dataset).map_err(map_model_error)?;
        let export = Arc::new(RemoteExport::new(port)?);
        let _write = self.exports_write.lock_or_recover();
        let current = self.exports.load_full();
        if let Some(existing) = current.get(&dataset.0) {
            return Ok(existing.clone());
        }
        let mut next = if current.len() >= MAX_CACHED_EXPORTS {
            BTreeMap::new()
        } else {
            (*current).clone()
        };
        next.insert(dataset.0, export.clone());
        self.exports.store(Arc::new(next));
        Ok(export)
    }
}

impl MountRouter for RemoteMountRouter {
    type Lease = Box<dyn Send + Sync>;

    fn export_id(&self) -> [u8; 16] {
        self.export_id
    }

    fn root_attributes(&self) -> Result<Attributes> {
        let shares = self
            .directory
            .containers(ContainerKind::Share)
            .map_err(map_model_error)?;
        if let Some(root) = &self.root_export {
            let mut attrs = root.getattr(EXPORT_ROOT)?;
            let max_rev = shares.iter().map(|c| c.revision).max().unwrap_or(0);
            attrs.change = attrs.change.saturating_add(max_rev);
            return Ok(attrs);
        }
        let max_rev = shares.iter().map(|c| c.revision).max().unwrap_or(1);
        Ok(Attributes {
            inode: EXPORT_ROOT,
            generation: 1,
            kind: Kind::Directory,
            size: 0,
            mode: 0o555,
            uid: 0,
            gid: 0,
            nlink: 2 + shares.len() as u32,
            change: max_rev,
            atime: Time::default(),
            mtime: Time::default(),
            ctime: Time::default(),
            exclusive_verifier: None,
        })
    }

    fn root_lookup(&self, name: &str) -> Result<Option<u64>> {
        let shares = self
            .directory
            .containers(ContainerKind::Share)
            .map_err(map_model_error)?;
        for share in shares {
            if share.slot != 0 && share.name == name {
                let export = self.export_for_dataset(DatasetId(share.dataset))?;
                return InodeAddress::encode(ShardId(share.slot), export.root()).map(Some);
            }
        }
        Ok(None)
    }

    fn root_readdir(&self, after: u64, limit: usize) -> Result<DirectoryPage> {
        let mut page = DirectoryPage {
            entries: Vec::new(),
            eof: true,
        };
        if after < VIRTUAL_COOKIE && self.root_export.is_some() {
            page = self.with_owner(ShardId(0), Access::Observe, |owner, _lease| {
                owner.readdir(EXPORT_ROOT, after, limit)
            })?;
            if !page.eof || page.entries.len() == limit {
                page.eof = false;
                return Ok(page);
            }
        }
        let mut shares = self
            .directory
            .containers(ContainerKind::Share)
            .map_err(map_model_error)?;
        shares.sort_unstable_by_key(|c| c.slot);
        for share in shares
            .into_iter()
            .filter(|c| c.slot != 0 && VIRTUAL_COOKIE + u64::from(c.slot) > after)
        {
            if page.entries.len() == limit {
                page.eof = false;
                break;
            }
            let export = self.export_for_dataset(DatasetId(share.dataset))?;
            page.entries.push(DirectoryEntry {
                cookie: VIRTUAL_COOKIE + u64::from(share.slot),
                name: share.name,
                inode: InodeAddress::encode(ShardId(share.slot), export.root())?,
            });
        }
        Ok(page)
    }

    fn with_owner<T>(
        &self,
        shard: ShardId,
        access: Access,
        run: impl FnOnce(&dyn FileSystem, Self::Lease) -> Result<T>,
    ) -> Result<T> {
        if shard.0 == 0 {
            let Some(root) = &self.root_export else {
                return Err(NfsError(match access {
                    Access::Observe => NOENT,
                    Access::Modify => ROFS,
                }));
            };
            let lease: Self::Lease = match self.directory.enter(root.dataset()) {
                Ok(lease) => lease,
                Err(model::Error::NotFound) => Box::new(()),
                Err(err) => return Err(map_model_error(err)),
            };
            return run(root.as_ref(), lease);
        }
        let share = self.share_by_slot(shard.0)?;
        if access == Access::Modify && share.read_only {
            return Err(NfsError(ROFS));
        }
        let lease = self
            .directory
            .enter(DatasetId(share.dataset))
            .map_err(map_model_error)?;
        let export = self.export_for_dataset(DatasetId(share.dataset))?;
        run(export.as_ref(), lease)
    }

    fn check_create_name(&self, directory: u64, name: &str) -> Result<()> {
        if directory == EXPORT_ROOT {
            let shares = self
                .directory
                .containers(ContainerKind::Share)
                .map_err(map_model_error)?;
            if shares.iter().any(|c| c.slot != 0 && c.name == name) {
                return Err(NfsError(DELAY));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        containers::Create,
        files::{
            DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
            FilesError, FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort,
            FilesResult, FilesTreePort, PropertyChange, TreeEditRequest,
            WriteGroupError as PortWriteGroupError, WriteOp,
        },
    };
    use std::{
        io::Read,
        sync::{
            Barrier,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread,
    };

    struct StubDirectory;
    impl Directory for StubDirectory {
        fn containers(&self, _kind: ContainerKind) -> model::Result<Vec<Container>> {
            Ok(Vec::new())
        }
        fn create(&self, _request: Create) -> model::Result<Container> {
            Err(model::Error::InvalidArgument("unused in router test"))
        }
        fn delete(&self, _kind: ContainerKind, _name: &str, _revision: u64) -> model::Result<()> {
            Err(model::Error::InvalidArgument("unused in router test"))
        }
        fn enter(&self, _dataset: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
            Ok(Box::new(()))
        }
    }

    struct StubPort(FilesExportInfo);
    impl StubPort {
        fn new(dataset: u64) -> Self {
            Self(FilesExportInfo {
                export_id: [dataset as u8; 16],
                root: 1,
                dataset,
                write_batch_limit: None,
            })
        }
    }
    impl FilesMetaPort for StubPort {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            Ok(self.0)
        }
        fn getattr(&self, _inode: u64) -> FilesResult<FileAttributes> {
            Err(FilesError::invalid("unused"))
        }
        fn lookup(&self, _directory: u64, _name: &str) -> FilesResult<u64> {
            Err(FilesError::invalid("unused"))
        }
        fn parent(&self, _inode: u64) -> FilesResult<u64> {
            Err(FilesError::invalid("unused"))
        }
        fn readdir(&self, _d: u64, _c: u64, _l: usize) -> FilesResult<DirPage> {
            Err(FilesError::invalid("unused"))
        }
        fn readdir_names(&self, _d: u64, _n: Option<&str>, _l: usize) -> FilesResult<DirPage> {
            Err(FilesError::invalid("unused"))
        }
        fn create(
            &self,
            _d: u64,
            _n: &str,
            _k: FileKind,
            _a: &FileSetAttributes,
            _e: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            Err(FilesError::invalid("unused"))
        }
        fn remove(&self, _d: u64, _n: &str) -> FilesResult<()> {
            Err(FilesError::invalid("unused"))
        }
        fn remove_checked(&self, _d: u64, _n: &str, _c: EntryCondition) -> FilesResult<()> {
            Err(FilesError::invalid("unused"))
        }
        fn rename(&self, _sd: u64, _s: &str, _td: u64, _t: &str) -> FilesResult<()> {
            Err(FilesError::invalid("unused"))
        }
        fn rename_checked(
            &self,
            _sd: u64,
            _s: &str,
            _td: u64,
            _t: &str,
            _sc: EntryCondition,
            _tc: EntryCondition,
        ) -> FilesResult<()> {
            Err(FilesError::invalid("unused"))
        }
        fn setattr(&self, _inode: u64, _a: &FileSetAttributes) -> FilesResult<()> {
            Err(FilesError::invalid("unused"))
        }
        fn readlink(&self, _inode: u64) -> FilesResult<String> {
            Err(FilesError::invalid("unused"))
        }
        fn link(&self, _inode: u64, _directory: u64, _name: &str) -> FilesResult<()> {
            Err(FilesError::invalid("unused"))
        }
        fn open(&self, _inode: u64) -> FilesResult<()> {
            Err(FilesError::invalid("unused"))
        }
        fn close(&self, _inode: u64) -> FilesResult<()> {
            Err(FilesError::invalid("unused"))
        }
    }
    impl FilesIoPort for StubPort {
        fn commit(&self, _inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
            Err(FilesError::invalid("unused"))
        }
        fn read(&self, _inode: u64, _offset: u64, _output: &mut [u8]) -> FilesResult<usize> {
            Err(FilesError::invalid("unused"))
        }
        fn read_version(
            &self,
            _i: u64,
            _g: u64,
            _c: u64,
            _o: u64,
            _out: &mut [u8],
        ) -> FilesResult<usize> {
            Err(FilesError::invalid("unused"))
        }
        fn write(&self, _inode: u64, _offset: u64, _input: &[u8]) -> FilesResult<usize> {
            Err(FilesError::invalid("unused"))
        }
        fn write_checked(
            &self,
            _i: u64,
            _g: u64,
            _c: u64,
            _o: u64,
            _in: &[u8],
        ) -> FilesResult<usize> {
            Err(FilesError::invalid("unused"))
        }
        fn replace_file(
            &self,
            _p: u64,
            _n: &str,
            _c: EntryCondition,
            _m: &[u8],
            _props: Option<&[FileProperty]>,
            _input: &mut dyn Read,
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::invalid("unused"))
        }
        fn write_group(
            &self,
            _ops: &[WriteOp],
        ) -> std::result::Result<Vec<usize>, PortWriteGroupError> {
            Err(PortWriteGroupError::Failed {
                error: FilesError::invalid("unused"),
            })
        }
    }
    impl FilesPropertyPort for StubPort {
        fn properties_get(&self, _inode: u64) -> FilesResult<Vec<FileProperty>> {
            Err(FilesError::invalid("unused"))
        }
        fn properties_patch(
            &self,
            _p: u64,
            _n: &str,
            _c: EntryCondition,
            _ch: &[PropertyChange],
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::invalid("unused"))
        }
        fn metadata_for_version(
            &self,
            _i: u64,
            _g: u64,
            _c: u64,
        ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
            Err(FilesError::invalid("unused"))
        }
    }
    impl FilesTreePort for StubPort {
        fn tree_epoch(&self) -> FilesResult<u64> {
            Err(FilesError::invalid("unused"))
        }
        fn tree_edit(&self, _r: &TreeEditRequest, _c: &AtomicBool) -> FilesResult<FileAttributes> {
            Err(FilesError::invalid("unused"))
        }
    }

    fn test_router(open_files: Arc<RemoteFilesFactory>) -> RemoteMountRouter {
        RemoteMountRouter {
            export_id: [1; 16],
            directory: Arc::new(StubDirectory),
            root_export: None,
            open_files,
            exports: ArcSwap::from_pointee(BTreeMap::new()),
            exports_write: Mutex::new(()),
        }
    }

    #[test]
    fn concurrent_double_miss_converges_on_single_cached_export() {
        const THREADS: usize = 8;
        let miss_barrier = Arc::new(Barrier::new(THREADS));
        let open_calls = Arc::new(AtomicUsize::new(0));
        let barrier_clone = miss_barrier.clone();
        let calls_clone = open_calls.clone();

        let router = Arc::new(test_router(Arc::new(move |ds| {
            calls_clone.fetch_add(1, Ordering::Relaxed);
            barrier_clone.wait();
            Ok(Arc::new(StubPort::new(ds.0)))
        })));

        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let router = router.clone();
                thread::spawn(move || router.export_for_dataset(DatasetId(7)).unwrap())
            })
            .collect();
        let exports: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();

        assert_eq!(open_calls.load(Ordering::Relaxed), THREADS);
        assert_eq!(router.exports.load().len(), 1);
        for export in &exports {
            assert!(Arc::ptr_eq(&exports[0], export));
        }

        let cached_hit = router.export_for_dataset(DatasetId(7)).unwrap();
        assert!(Arc::ptr_eq(&exports[0], &cached_hit));
        assert_eq!(open_calls.load(Ordering::Relaxed), THREADS);
    }

    #[test]
    fn concurrent_wait_free_lookups_and_eviction_at_max_cached_exports() {
        let open_calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = open_calls.clone();
        let router = Arc::new(test_router(Arc::new(move |ds| {
            calls_clone.fetch_add(1, Ordering::Relaxed);
            Ok(Arc::new(StubPort::new(ds.0)))
        })));

        for id in 1..=(MAX_CACHED_EXPORTS as u64) {
            let export = router.export_for_dataset(DatasetId(id)).unwrap();
            assert_eq!(export.dataset(), DatasetId(id));
        }
        assert_eq!(router.exports.load().len(), MAX_CACHED_EXPORTS);
        assert_eq!(open_calls.load(Ordering::Relaxed), MAX_CACHED_EXPORTS);

        let start = Arc::new(Barrier::new(5));
        let stop = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        for t in 0..4u64 {
            let router = router.clone();
            let start = start.clone();
            let stop = stop.clone();
            readers.push(thread::spawn(move || {
                start.wait();
                let mut i = t;
                while !stop.load(Ordering::Relaxed) {
                    let id = (i % (MAX_CACHED_EXPORTS as u64)) + 1;
                    let export = router.export_for_dataset(DatasetId(id)).unwrap();
                    assert_eq!(export.dataset(), DatasetId(id));
                    assert!(router.exports.load().len() <= MAX_CACHED_EXPORTS);
                    i += 1;
                }
            }));
        }

        start.wait();
        let overflow_id = (MAX_CACHED_EXPORTS as u64) + 1;
        let overflow = router.export_for_dataset(DatasetId(overflow_id)).unwrap();
        assert_eq!(overflow.dataset(), DatasetId(overflow_id));
        stop.store(true, Ordering::Relaxed);
        for reader in readers {
            reader.join().unwrap();
        }
        assert!(router.exports.load().len() <= MAX_CACHED_EXPORTS);
        assert!(router.exports.load().contains_key(&overflow_id));
    }
}
