use arc_swap::{ArcSwap, ArcSwapOption};
use auth::user::storage::{Node, Reader, validate_path};
use contracts::{
    containers::{Container, Directory as ContainerDirectory, Kind as ContainerKind},
    files::{FileAttributes, FileKind, FilesError, FilesExportInfo, FilesPort},
};
use model::{DatasetId, Error, MutexExt, Result};
use std::{
    collections::HashMap,
    io::Read,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub(super) const CONTAINER_CACHE_TTL: Duration = Duration::from_secs(3);

pub type FilesPortFactory = dyn Fn(DatasetId) -> Arc<dyn FilesPort> + Send + Sync;

struct CachedContainerList {
    items: Arc<[Container]>,
    cached_at: Instant,
}

pub(super) struct ContainerListCache {
    kind: ContainerKind,
    ttl_ms: AtomicU64,
    epoch: AtomicU64,
    entry: ArcSwapOption<CachedContainerList>,
    write_lock: Mutex<()>,
}

impl ContainerListCache {
    pub(super) fn new(kind: ContainerKind, ttl: Duration) -> Self {
        Self {
            kind,
            ttl_ms: AtomicU64::new(ttl.as_millis() as u64),
            epoch: AtomicU64::new(0),
            entry: ArcSwapOption::empty(),
            write_lock: Mutex::new(()),
        }
    }

    pub(super) fn get_or_load(
        &self,
        catalog: &dyn ContainerDirectory,
    ) -> Result<(Arc<[Container]>, bool)> {
        let ttl = Duration::from_millis(self.ttl_ms.load(Ordering::Acquire));
        if !ttl.is_zero() {
            let guard = self.entry.load();
            if let Some(cached) = guard.as_ref().filter(|c| c.cached_at.elapsed() < ttl) {
                return Ok((Arc::clone(&cached.items), true));
            }
        }
        let start_epoch = self.epoch.load(Ordering::Acquire);
        let items: Arc<[Container]> = catalog.containers(self.kind)?.into();
        let _guard = self.write_lock.lock_or_recover();
        if self.epoch.load(Ordering::Acquire) == start_epoch {
            self.entry.store(Some(Arc::new(CachedContainerList {
                items: Arc::clone(&items),
                cached_at: Instant::now(),
            })));
        }
        Ok((items, false))
    }

    pub(super) fn invalidate(&self) {
        let _guard = self.write_lock.lock_or_recover();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.entry.store(None);
    }

    pub(super) fn refresh(&self, catalog: &dyn ContainerDirectory) -> Result<Arc<[Container]>> {
        self.invalidate();
        let (items, _) = self.get_or_load(catalog)?;
        Ok(items)
    }

    #[cfg(test)]
    pub(super) fn set_ttl(&self, ttl: Duration) {
        self.ttl_ms.store(ttl.as_millis() as u64, Ordering::Release);
    }
}

pub struct RemoteFileShareStorage {
    pub(super) catalog: Arc<dyn ContainerDirectory>,
    pub(super) open_files: Arc<FilesPortFactory>,
    pub(super) public_host: String,
    pub(super) public_port: u16,
    pub(super) shares_cache: ContainerListCache,
    export_info_cache: ArcSwap<HashMap<DatasetId, FilesExportInfo>>,
    export_info_lock: Mutex<()>,
}

pub(super) struct EnteredShare {
    pub(super) container: Container,
    pub(super) shares: Arc<[Container]>,
    pub(super) lease: Box<dyn Send + Sync>,
    from_cache: bool,
}

struct OpenedShare {
    container: Container,
    shares: Arc<[Container]>,
    _lease: Box<dyn Send + Sync>,
    adapter: SingleShareAdapter,
}

impl RemoteFileShareStorage {
    pub fn new(
        catalog: Arc<dyn ContainerDirectory>,
        open_files: Arc<FilesPortFactory>,
        public_host: String,
        public_port: u16,
    ) -> Self {
        Self {
            catalog,
            open_files,
            public_host,
            public_port,
            shares_cache: ContainerListCache::new(ContainerKind::Share, CONTAINER_CACHE_TTL),
            export_info_cache: ArcSwap::from_pointee(HashMap::new()),
            export_info_lock: Mutex::new(()),
        }
    }

    /// Invalidates cached share metadata so the next lookup refreshes from the catalog.
    pub fn invalidate_cache(&self) {
        self.shares_cache.invalidate();
    }

    pub(super) fn cached_shares(&self) -> Result<(Arc<[Container]>, bool)> {
        self.shares_cache.get_or_load(self.catalog.as_ref())
    }

    pub(super) fn lookup_share(&self, share: &str) -> Result<(Container, Arc<[Container]>, bool)> {
        let (shares, from_cache) = self.cached_shares()?;
        if let Some(found) = shares
            .iter()
            .find(|c| c.id == share || c.name == share)
            .cloned()
        {
            return Ok((found, shares, from_cache));
        }
        if from_cache {
            let fresh = self.shares_cache.refresh(self.catalog.as_ref())?;
            if let Some(found) = fresh
                .iter()
                .find(|c| c.id == share || c.name == share)
                .cloned()
            {
                return Ok((found, fresh, false));
            }
        }
        Err(Error::NotFound)
    }

    pub(super) fn enter_share(&self, share: &str) -> Result<EnteredShare> {
        let (container, shares, from_cache) = self.lookup_share(share)?;
        match self.catalog.enter(DatasetId(container.dataset)) {
            Ok(lease) => Ok(EnteredShare {
                container,
                shares,
                lease,
                from_cache,
            }),
            Err(Error::NotFound | Error::Conflict(_)) if from_cache => {
                self.shares_cache.invalidate();
                let (fresh, fresh_shares, _) = self.lookup_share(share)?;
                let lease = self.catalog.enter(DatasetId(fresh.dataset))?;
                Ok(EnteredShare {
                    container: fresh,
                    shares: fresh_shares,
                    lease,
                    from_cache: false,
                })
            }
            Err(err) => Err(err),
        }
    }

    fn export_info(
        &self,
        dataset: DatasetId,
        files: &Arc<dyn FilesPort>,
    ) -> Result<FilesExportInfo> {
        if let Some(info) = self.export_info_cache.load().get(&dataset).copied() {
            return Ok(info);
        }
        let info = files.export_info().map_err(map_files_error)?;
        let _guard = self.export_info_lock.lock_or_recover();
        let current = self.export_info_cache.load();
        if let Some(existing) = current.get(&dataset).copied() {
            return Ok(existing);
        }
        let mut next = (**current).clone();
        next.insert(dataset, info);
        self.export_info_cache.store(Arc::new(next));
        Ok(info)
    }

    fn open_share_adapter(&self, share: &str) -> Result<OpenedShare> {
        let entered = self.enter_share(share)?;
        let dataset = DatasetId(entered.container.dataset);
        let files = (self.open_files)(dataset);
        match self.export_info(dataset, &files) {
            Ok(info) => {
                let read_only = entered.container.read_only;
                Ok(OpenedShare {
                    container: entered.container,
                    shares: entered.shares,
                    _lease: entered.lease,
                    adapter: SingleShareAdapter {
                        files,
                        root: info.root,
                        read_only,
                    },
                })
            }
            Err(Error::NotFound | Error::Conflict(_)) if entered.from_cache => {
                drop(entered.lease);
                {
                    let _guard = self.export_info_lock.lock_or_recover();
                    let current = self.export_info_cache.load();
                    if current.contains_key(&dataset) {
                        let mut next = (**current).clone();
                        next.remove(&dataset);
                        self.export_info_cache.store(Arc::new(next));
                    }
                }
                self.shares_cache.invalidate();
                let fresh = self.enter_share(share)?;
                let fresh_dataset = DatasetId(fresh.container.dataset);
                let fresh_files = (self.open_files)(fresh_dataset);
                let info = self.export_info(fresh_dataset, &fresh_files)?;
                let read_only = fresh.container.read_only;
                Ok(OpenedShare {
                    container: fresh.container,
                    shares: fresh.shares,
                    _lease: fresh.lease,
                    adapter: SingleShareAdapter {
                        files: fresh_files,
                        root: info.root,
                        read_only,
                    },
                })
            }
            Err(err) => Err(err),
        }
    }

    pub(super) fn with_share<T>(
        &self,
        share: &str,
        run: impl FnOnce(&SingleShareAdapter, &Container, &[Container]) -> Result<T>,
    ) -> Result<T> {
        let opened = self.open_share_adapter(share)?;
        let result = run(&opened.adapter, &opened.container, &opened.shares);
        if matches!(result, Err(Error::Conflict(_))) {
            self.shares_cache.invalidate();
        }
        result
    }

    pub(super) fn check_writable_path(
        &self,
        current: &Container,
        all_shares: &[Container],
        path: &str,
    ) -> Result<()> {
        if current.read_only {
            return Err(Error::Unauthorized);
        }
        if current.slot == 0 {
            let first = path.split('/').next().unwrap_or("");
            if !first.is_empty() && all_shares.iter().any(|s| s.slot != 0 && s.name == first) {
                let fresh = self.shares_cache.refresh(self.catalog.as_ref())?;
                if fresh.iter().any(|s| s.slot != 0 && s.name == first) {
                    return Err(Error::Conflict("path is an NFS share mountpoint".into()));
                }
            }
        }
        Ok(())
    }
}

pub(super) struct SingleShareAdapter {
    pub(super) files: Arc<dyn FilesPort>,
    pub(super) root: u64,
    pub(super) read_only: bool,
}

impl SingleShareAdapter {
    pub(super) fn writable(&self) -> Result<()> {
        if self.read_only {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    pub(super) fn resolve(&self, path: &str) -> Result<u64> {
        validate_path(path)?;
        let mut inode = self.root;
        if !path.is_empty() {
            for name in path.split('/') {
                if self.files.getattr(inode).map_err(map_files_error)?.kind != FileKind::Directory {
                    return Err(Error::InvalidArgument("symlinks are not traversed"));
                }
                inode = self.files.lookup(inode, name).map_err(map_files_error)?;
            }
        }
        Ok(inode)
    }

    pub(super) fn parent(&self, path: &str) -> Result<(u64, String)> {
        validate_path(path)?;
        if path.is_empty() {
            return Err(Error::InvalidArgument("root cannot be replaced"));
        }
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        Ok((self.resolve(parent)?, name.to_owned()))
    }

    pub(super) fn version(&self, path: &str, expected: &str) -> Result<FileAttributes> {
        let inode = self.resolve(path)?;
        let attrs = self.files.getattr(inode).map_err(map_files_error)?;
        if format_file_version(&attrs) != expected {
            return Err(Error::Conflict("file changed".into()));
        }
        Ok(attrs)
    }
}

pub(super) struct RemoteFileVersionReader<'a> {
    pub(super) cancel: &'a AtomicBool,
    pub(super) files: &'a dyn FilesPort,
    pub(super) attributes: FileAttributes,
    pub(super) offset: u64,
}

impl Read for RemoteFileVersionReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "copy canceled",
            ));
        }
        let n = self
            .files
            .read_version(
                self.attributes.inode,
                self.attributes.generation,
                self.attributes.change,
                self.offset,
                out,
            )
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.offset += n as u64;
        Ok(n)
    }
}

pub(super) struct RemotePinnedReader {
    pub(super) files: Arc<dyn FilesPort>,
    pub(super) attributes: FileAttributes,
}

impl Reader for RemotePinnedReader {
    fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize> {
        let a = &self.attributes;
        if offset > a.size {
            return Err(Error::InvalidArgument("range outside file"));
        }
        let count = output.len().min((a.size - offset) as usize);
        self.files
            .read_version(
                a.inode,
                a.generation,
                a.change,
                offset,
                &mut output[..count],
            )
            .map_err(map_files_error)
    }
}

impl Drop for RemotePinnedReader {
    fn drop(&mut self) {
        let _ = self.files.close(self.attributes.inode);
    }
}

pub(super) fn format_file_version(a: &FileAttributes) -> String {
    format!("{}:{}:{}", a.inode, a.generation, a.change)
}

pub(super) fn file_node(name: String, a: FileAttributes) -> Node {
    let version = format_file_version(&a);
    Node {
        name,
        kind: match a.kind {
            FileKind::File => "file",
            FileKind::Directory => "directory",
            FileKind::Symlink => "symlink",
        }
        .into(),
        size: a.size,
        modified_unix_seconds: a.mtime.seconds,
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        version,
    }
}

pub(super) fn map_files_error(error: FilesError) -> Error {
    match error {
        FilesError::NotFound | FilesError::Stale => Error::NotFound,
        FilesError::Exists | FilesError::Conflict { .. } => {
            Error::Conflict("file or directory changed or already exists".into())
        }
        FilesError::Invalid { .. } | FilesError::NotDirectory | FilesError::IsDirectory => {
            Error::InvalidArgument("invalid file operation")
        }
        FilesError::Permission | FilesError::Access | FilesError::ReadOnly => Error::Unauthorized,
        FilesError::NotEmpty => Error::Conflict("directory is not empty".into()),
        FilesError::NoSpace | FilesError::Resource { .. } => {
            Error::ResourceExhausted(error.to_string())
        }
        FilesError::Io { message } => Error::Io(std::io::Error::other(message)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth::user::storage::Storage;
    use contracts::{
        FileProperty,
        containers::Create,
        files::{
            DirPage, EntryCondition, FileSetAttributes, FilesIoPort, FilesMetaPort,
            FilesPropertyPort, FilesResult, FilesTreePort, PropertyChange, TreeEditRequest,
            WriteGroupError, WriteOp,
        },
    };
    use model::RwLockExt;
    use std::sync::{RwLock, atomic::AtomicUsize};

    struct CountingShareCatalog {
        shares: RwLock<Vec<Container>>,
        enter_conflicts: RwLock<Vec<u64>>,
        calls: AtomicUsize,
    }

    impl CountingShareCatalog {
        fn new(shares: Vec<Container>) -> Self {
            Self {
                shares: RwLock::new(shares),
                enter_conflicts: RwLock::new(Vec::new()),
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::Acquire)
        }
    }

    impl ContainerDirectory for CountingShareCatalog {
        fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            Ok(match kind {
                ContainerKind::Share => self.shares.read_or_recover().clone(),
                ContainerKind::Bucket => Vec::new(),
            })
        }

        fn create(&self, _: Create) -> Result<Container> {
            Err(Error::Unauthorized)
        }

        fn delete(&self, _: ContainerKind, _: &str, _: u64) -> Result<()> {
            Err(Error::Unauthorized)
        }

        fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
            if self.enter_conflicts.read_or_recover().contains(&dataset.0) {
                return Err(Error::Conflict("dataset closing".into()));
            }
            if !self
                .shares
                .read_or_recover()
                .iter()
                .any(|c| c.dataset == dataset.0)
            {
                return Err(Error::NotFound);
            }
            Ok(Box::new(()))
        }
    }

    struct CountingShareFiles {
        dataset: u64,
        export_calls: AtomicUsize,
    }

    impl CountingShareFiles {
        fn new(dataset: u64) -> Self {
            Self {
                dataset,
                export_calls: AtomicUsize::new(0),
            }
        }

        fn export_calls(&self) -> usize {
            self.export_calls.load(Ordering::Acquire)
        }
    }

    impl FilesMetaPort for CountingShareFiles {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            self.export_calls.fetch_add(1, Ordering::AcqRel);
            Ok(FilesExportInfo {
                export_id: [2; 16],
                root: 1,
                dataset: self.dataset,
                write_batch_limit: None,
            })
        }

        fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
            if inode == 1 {
                Ok(FileAttributes {
                    inode: 1,
                    generation: 1,
                    kind: FileKind::Directory,
                    size: 0,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    nlink: 2,
                    change: 1,
                    atime: Default::default(),
                    mtime: Default::default(),
                    ctime: Default::default(),
                    exclusive_verifier: None,
                })
            } else {
                Err(FilesError::NotFound)
            }
        }

        fn lookup(&self, _: u64, _: &str) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }

        fn parent(&self, _: u64) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }

        fn readdir(&self, _: u64, _: u64, _: usize) -> FilesResult<DirPage> {
            Ok(DirPage {
                entries: Vec::new(),
                eof: true,
            })
        }

        fn readdir_names(&self, _: u64, _: Option<&str>, _: usize) -> FilesResult<DirPage> {
            Ok(DirPage {
                entries: Vec::new(),
                eof: true,
            })
        }

        fn create(
            &self,
            _: u64,
            _: &str,
            _: FileKind,
            _: &FileSetAttributes,
            _: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            Ok(2)
        }

        fn remove(&self, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::NotFound)
        }

        fn remove_checked(&self, _: u64, _: &str, _: EntryCondition) -> FilesResult<()> {
            Err(FilesError::NotFound)
        }

        fn rename(&self, _: u64, _: &str, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::NotFound)
        }

        fn rename_checked(
            &self,
            _: u64,
            _: &str,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: EntryCondition,
        ) -> FilesResult<()> {
            Err(FilesError::NotFound)
        }

        fn setattr(&self, _: u64, _: &FileSetAttributes) -> FilesResult<()> {
            Ok(())
        }

        fn readlink(&self, _: u64) -> FilesResult<String> {
            Err(FilesError::NotFound)
        }

        fn link(&self, _: u64, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::NotFound)
        }

        fn open(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }

        fn close(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
    }

    impl FilesIoPort for CountingShareFiles {
        fn commit(&self, _: u64, _: u64, _: u32) -> FilesResult<()> {
            Ok(())
        }

        fn read(&self, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Ok(0)
        }

        fn read_version(&self, _: u64, _: u64, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Ok(0)
        }

        fn write(&self, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Ok(0)
        }

        fn write_checked(&self, _: u64, _: u64, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Ok(0)
        }

        fn replace_file(
            &self,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: &[u8],
            _: Option<&[FileProperty]>,
            _: &mut dyn Read,
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::NotFound)
        }

        fn write_group(&self, _: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
            Ok(Vec::new())
        }
    }

    impl FilesPropertyPort for CountingShareFiles {
        fn properties_get(&self, _: u64) -> FilesResult<Vec<FileProperty>> {
            Ok(Vec::new())
        }

        fn properties_patch(
            &self,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: &[PropertyChange],
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::NotFound)
        }

        fn metadata_for_version(
            &self,
            _: u64,
            _: u64,
            _: u64,
        ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
            Err(FilesError::NotFound)
        }
    }

    impl FilesTreePort for CountingShareFiles {
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(1)
        }

        fn tree_edit(&self, _: &TreeEditRequest, _: &AtomicBool) -> FilesResult<FileAttributes> {
            Err(FilesError::NotFound)
        }
    }

    fn share(name: &str, dataset: u64, slot: u32) -> Container {
        Container {
            kind: ContainerKind::Share,
            name: name.into(),
            id: format!("share-{name}"),
            dataset,
            revision: 1,
            slot,
            read_only: false,
        }
    }

    #[test]
    fn share_storage_caches_containers_and_export_info_with_invalidation() {
        let catalog = Arc::new(CountingShareCatalog::new(vec![share("docs", 10, 1)]));
        let files10 = Arc::new(CountingShareFiles::new(10));
        let files11 = Arc::new(CountingShareFiles::new(11));
        let (f10, f11) = (Arc::clone(&files10), Arc::clone(&files11));
        let factory: Arc<FilesPortFactory> = Arc::new(move |ds| match ds.0 {
            10 => Arc::clone(&f10) as Arc<dyn FilesPort>,
            _ => Arc::clone(&f11) as Arc<dyn FilesPort>,
        });
        let storage = RemoteFileShareStorage::new(
            Arc::clone(&catalog) as Arc<dyn ContainerDirectory>,
            factory,
            "127.0.0.1".into(),
            2049,
        );

        assert_eq!(storage.shares().len(), 1);
        let _b = storage.bind("docs").unwrap();
        assert_eq!(storage.stat("docs", "").unwrap().kind, "directory");
        assert!(
            storage
                .list("docs", "", None, 32)
                .unwrap()
                .entries
                .is_empty()
        );
        assert_eq!(catalog.calls(), 1);
        assert_eq!(files10.export_calls(), 1);

        // Explicit invalidation + TTL expiration force refresh on next read.
        storage.invalidate_cache();
        assert_eq!(storage.shares().len(), 1);
        assert_eq!(catalog.calls(), 2);

        storage.shares_cache.set_ttl(Duration::ZERO);
        assert_eq!(storage.stat("docs", "").unwrap().kind, "directory");
        assert_eq!(catalog.calls(), 3);
        storage.shares_cache.set_ttl(CONTAINER_CACHE_TTL);

        // New share missing from warm cache triggers immediate refresh.
        catalog
            .shares
            .write_or_recover()
            .push(share("media", 11, 2));
        assert_eq!(storage.stat("media", "").unwrap().kind, "directory");
        assert_eq!(catalog.calls(), 4);
        assert_eq!(files11.export_calls(), 1);

        // Conflict on enter invalidates stale cache and returns NotFound once removed.
        catalog.enter_conflicts.write_or_recover().push(11);
        catalog
            .shares
            .write_or_recover()
            .retain(|c| c.name != "media");
        assert!(matches!(storage.stat("media", ""), Err(Error::NotFound)));
        assert_eq!(catalog.calls(), 5);
    }
}
