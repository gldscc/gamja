//! Remote `auth::user::storage::Storage` adapter over `contracts::files::FilesPort` +
//! `contracts::containers::Directory` (with ZERO `pool`, `filesystem`, or `s3` dependency).

mod io;

use arc_swap::{ArcSwap, ArcSwapOption};
use auth::user::storage::{
    Binding, Collection, CollectionStorage, Directory as ListingDir, MoveOutcome, Node,
    PropertyStorage, Reader, Share, Storage,
};
use contracts::{
    FileProperty,
    containers::{Container, Directory as CatalogDirectory, Kind as ContainerKind},
    files::{
        EntryCondition, FileKind, FileSetAttributes, FilesError, FilesExportInfo, FilesPort,
        PropertyChange, TreeEditKind, TreeEditRequest, TreeEntrySpec,
    },
    object_meta::encode_upload_metadata,
};
use io::{
    RemotePinnedReader, RemoteVersionReader, SingleShareAdapter, format_version, map_files_error,
    to_node,
};
use model::{DatasetId, Error, MutexExt, Result};
use std::{
    collections::HashMap,
    io::{Read, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const SHARE_CACHE_TTL: Duration = Duration::from_secs(3);

/// Factory producing a [`FilesPort`] scoped to a share's [`DatasetId`].
pub type FilesPortFactory = dyn Fn(DatasetId) -> Arc<dyn FilesPort> + Send + Sync;

struct CachedShares {
    shares: Arc<[Container]>,
    cached_at: Instant,
}

struct SharesCache {
    ttl_ms: AtomicU64,
    epoch: AtomicU64,
    entry: ArcSwapOption<CachedShares>,
    write_lock: Mutex<()>,
}

impl SharesCache {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl_ms: AtomicU64::new(ttl.as_millis() as u64),
            epoch: AtomicU64::new(0),
            entry: ArcSwapOption::empty(),
            write_lock: Mutex::new(()),
        }
    }

    fn get_or_load(&self, catalog: &dyn CatalogDirectory) -> Result<(Arc<[Container]>, bool)> {
        let ttl = Duration::from_millis(self.ttl_ms.load(Ordering::Acquire));
        if !ttl.is_zero() {
            let guard = self.entry.load();
            if let Some(cached) = guard.as_ref().filter(|c| c.cached_at.elapsed() < ttl) {
                return Ok((Arc::clone(&cached.shares), true));
            }
        }
        let start_epoch = self.epoch.load(Ordering::Acquire);
        let shares: Arc<[Container]> = catalog.containers(ContainerKind::Share)?.into();
        let _guard = self.write_lock.lock_or_recover();
        if self.epoch.load(Ordering::Acquire) == start_epoch {
            self.entry.store(Some(Arc::new(CachedShares {
                shares: Arc::clone(&shares),
                cached_at: Instant::now(),
            })));
        }
        Ok((shares, false))
    }

    fn invalidate(&self) {
        let _guard = self.write_lock.lock_or_recover();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.entry.store(None);
    }

    #[cfg(test)]
    fn set_ttl(&self, ttl: Duration) {
        self.ttl_ms.store(ttl.as_millis() as u64, Ordering::Release);
    }
}

/// Remote file-share adapter bridging `CatalogClient` + `FilesClient` into `webdav::Gateway`.
pub struct RemoteFilesStorage {
    catalog: Arc<dyn CatalogDirectory>,
    open_files: Arc<FilesPortFactory>,
    public_host: String,
    public_port: u16,
    read_only: bool,
    shares_cache: SharesCache,
    export_info_cache: ArcSwap<HashMap<DatasetId, FilesExportInfo>>,
    export_info_lock: Mutex<()>,
}

struct EnteredShare {
    container: Container,
    shares: Arc<[Container]>,
    lease: Box<dyn Send + Sync>,
    from_cache: bool,
}

struct OpenedShare {
    container: Container,
    shares: Arc<[Container]>,
    _lease: Box<dyn Send + Sync>,
    adapter: SingleShareAdapter,
}

impl RemoteFilesStorage {
    pub fn new(
        catalog: Arc<dyn CatalogDirectory>,
        open_files: Arc<FilesPortFactory>,
        public_host: String,
        public_port: u16,
        read_only: bool,
    ) -> Self {
        Self {
            catalog,
            open_files,
            public_host,
            public_port,
            read_only,
            shares_cache: SharesCache::new(SHARE_CACHE_TTL),
            export_info_cache: ArcSwap::from_pointee(HashMap::new()),
            export_info_lock: Mutex::new(()),
        }
    }

    /// Invalidates the cached share list so the next lookup refreshes from the catalog.
    pub fn invalidate_cache(&self) {
        self.shares_cache.invalidate();
    }

    fn refresh_shares(&self) -> Result<Arc<[Container]>> {
        self.shares_cache.invalidate();
        let (shares, _) = self.shares_cache.get_or_load(self.catalog.as_ref())?;
        Ok(shares)
    }

    fn lookup_share(&self, share: &str) -> Result<(Container, Arc<[Container]>, bool)> {
        let (shares, from_cache) = self.shares_cache.get_or_load(self.catalog.as_ref())?;
        if let Some(found) = shares
            .iter()
            .find(|c| c.id == share || c.name == share)
            .cloned()
        {
            return Ok((found, shares, from_cache));
        }
        if from_cache {
            let fresh = self.refresh_shares()?;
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

    fn enter_share(&self, share: &str) -> Result<EnteredShare> {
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
                let read_only = self.read_only || entered.container.read_only;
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
                let read_only = self.read_only || fresh.container.read_only;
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

    fn with_share<T>(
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

    fn check_writable_path(
        &self,
        current: &Container,
        all_shares: &[Container],
        path: &str,
    ) -> Result<()> {
        if self.read_only || current.read_only {
            return Err(Error::Unauthorized);
        }
        if current.slot == 0 {
            let first = path.split('/').next().unwrap_or("");
            if !first.is_empty() && all_shares.iter().any(|s| s.slot != 0 && s.name == first) {
                let fresh = self.refresh_shares()?;
                if fresh.iter().any(|s| s.slot != 0 && s.name == first) {
                    return Err(Error::Conflict("path is an NFS share mountpoint".into()));
                }
            }
        }
        Ok(())
    }
}

impl CollectionStorage for RemoteFilesStorage {
    fn tree_epoch(&self, share: &str) -> Result<u64> {
        self.with_share(share, |a, _, _| {
            a.files.tree_epoch().map_err(map_files_error)
        })
    }

    fn copy_collection(&self, edit: Collection<'_>, cancel: &AtomicBool) -> Result<Node> {
        self.with_share(edit.share, |a, c, shares| {
            self.check_writable_path(c, shares, edit.target)?;
            a.writable()?;
            let source = a.version(edit.source, edit.source_version)?;
            let target_cond = a.target_condition(edit.target, edit.target_version)?;
            let (from, name) = a.parent(edit.source)?;
            let (to, target) = a.parent(edit.target)?;
            let kind = if !edit.recursive && edit.target_version.is_some() {
                TreeEditKind::CopyDirectoryProperties
            } else {
                TreeEditKind::CopyTree
            };
            let attrs = a
                .files
                .tree_edit(
                    &TreeEditRequest {
                        kind,
                        source: TreeEntrySpec {
                            parent: from,
                            name,
                            condition: EntryCondition::Version {
                                inode: source.inode,
                                generation: source.generation,
                                change: source.change,
                            },
                        },
                        target: TreeEntrySpec {
                            parent: to,
                            name: target.clone(),
                            condition: target_cond,
                        },
                        epoch: edit.epoch,
                        recursive: edit.recursive,
                    },
                    cancel,
                )
                .map_err(map_files_error)?;
            Ok(to_node(target, attrs))
        })
    }

    fn move_collection(&self, edit: Collection<'_>, cancel: &AtomicBool) -> Result<MoveOutcome> {
        self.with_share(edit.share, |a, c, shares| {
            self.check_writable_path(c, shares, edit.source)?;
            self.check_writable_path(c, shares, edit.target)?;
            a.writable()?;
            if cancel.load(Ordering::Acquire) {
                return Err(Error::Conflict("move cancelled".into()));
            }
            let source = a.version(edit.source, edit.source_version)?;
            let target_cond = a.target_condition(edit.target, edit.target_version)?;
            let (from, name) = a.parent(edit.source)?;
            let (to, target) = a.parent(edit.target)?;
            a.files
                .tree_edit(
                    &TreeEditRequest {
                        kind: TreeEditKind::MoveTree,
                        source: TreeEntrySpec {
                            parent: from,
                            name,
                            condition: EntryCondition::Version {
                                inode: source.inode,
                                generation: source.generation,
                                change: source.change,
                            },
                        },
                        target: TreeEntrySpec {
                            parent: to,
                            name: target,
                            condition: target_cond,
                        },
                        epoch: edit.epoch,
                        recursive: true,
                    },
                    cancel,
                )
                .map_err(map_files_error)?;
            Ok(MoveOutcome {
                source_removed: true,
            })
        })
    }
}

impl PropertyStorage for RemoteFilesStorage {
    fn properties(&self, share: &str, path: &str) -> Result<Vec<FileProperty>> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            a.files.properties_get(inode).map_err(map_files_error)
        })
    }

    fn patch_properties(
        &self,
        share: &str,
        path: &str,
        version: &str,
        changes: &[(bool, FileProperty)],
    ) -> Result<Node> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            let (parent, name) = if path.is_empty() {
                (a.root, ".".to_owned())
            } else {
                a.parent(path)?
            };
            let wire_changes: Vec<PropertyChange> = changes
                .iter()
                .map(|(set, prop)| PropertyChange {
                    set: *set,
                    property: prop.clone(),
                })
                .collect();
            let next = a
                .files
                .properties_patch(
                    parent,
                    &name,
                    EntryCondition::Version {
                        inode: attrs.inode,
                        generation: attrs.generation,
                        change: attrs.change,
                    },
                    &wire_changes,
                )
                .map_err(map_files_error)?;
            Ok(to_node(name, next))
        })
    }
}

impl Storage for RemoteFilesStorage {
    fn as_collection(&self) -> Option<&dyn CollectionStorage> {
        Some(self)
    }

    fn as_properties(&self) -> Option<&dyn PropertyStorage> {
        Some(self)
    }

    fn bind(&self, share: &str) -> Result<Binding> {
        let entered = self.enter_share(share)?;
        Ok(Binding {
            id: entered.container.dataset.to_string(),
            lease: Arc::from(entered.lease),
        })
    }

    fn open_read(&self, share: &str, path: &str, version: &str) -> Result<Box<dyn Reader>> {
        self.with_share(share, |a, _, _| {
            let attrs = a.version(path, version)?;
            if attrs.kind != FileKind::File {
                return Err(Error::InvalidArgument("only regular files can be read"));
            }
            a.files.open(attrs.inode).map_err(map_files_error)?;
            Ok(Box::new(RemotePinnedReader {
                files: a.files.clone(),
                attributes: attrs,
            }) as Box<dyn Reader>)
        })
    }

    fn copy_conditional(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target: &str,
        target_version: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, target)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            if attrs.kind != FileKind::File {
                return Err(Error::InvalidArgument("only regular files can be copied"));
            }
            let condition = a.target_condition(target, target_version)?;
            let props = a
                .files
                .properties_get(attrs.inode)
                .map_err(map_files_error)?;
            let (_, metadata) = a
                .files
                .metadata_for_version(attrs.inode, attrs.generation, attrs.change)
                .map_err(map_files_error)?;
            let (parent, name) = a.parent(target)?;
            let mut input = RemoteVersionReader {
                cancel,
                files: a.files.as_ref(),
                attributes: attrs,
                offset: 0,
            };
            let next = a
                .files
                .replace_file(
                    parent,
                    &name,
                    condition,
                    &metadata,
                    Some(&props),
                    &mut input,
                )
                .map_err(map_files_error)?;
            Ok(to_node(name, next))
        })
    }

    fn move_conditional(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target: &str,
        target_version: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            self.check_writable_path(c, shares, target)?;
            a.writable()?;
            if cancel.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted("move canceled".into()));
            }
            let src = a.version(path, version)?;
            let target_cond = a.target_condition(target, target_version)?;
            let (from, name) = a.parent(path)?;
            let (to, new_name) = a.parent(target)?;
            a.files
                .rename_checked(
                    from,
                    &name,
                    to,
                    &new_name,
                    EntryCondition::Version {
                        inode: src.inode,
                        generation: src.generation,
                        change: src.change,
                    },
                    target_cond,
                )
                .map_err(map_files_error)?;
            Ok(MoveOutcome {
                source_removed: true,
            })
        })
    }

    fn shares(&self) -> Vec<Share> {
        self.shares_cache
            .get_or_load(self.catalog.as_ref())
            .map(|(shares, _)| {
                shares
                    .iter()
                    .map(|c| Share {
                        id: c.id.clone(),
                        name: c.name.clone(),
                        host: self.public_host.clone(),
                        port: self.public_port,
                        read_only: c.read_only || self.read_only,
                        export_path: if c.slot == 0 {
                            "/".into()
                        } else {
                            format!("/{}", c.name)
                        },
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn list(
        &self,
        share: &str,
        path: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ListingDir> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            let before = a.files.getattr(inode).map_err(map_files_error)?;
            let page = a
                .files
                .readdir_names(inode, after, limit)
                .map_err(map_files_error)?;
            let next_cursor = if page.eof {
                None
            } else {
                page.entries.last().map(|e| e.name.clone())
            };
            let entries = page
                .entries
                .into_iter()
                .map(|e| {
                    Ok(to_node(
                        e.name,
                        a.files.getattr(e.inode).map_err(map_files_error)?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let after_attrs = a.files.getattr(inode).map_err(map_files_error)?;
            if before.change != after_attrs.change {
                return Err(Error::Conflict("directory changed while listing".into()));
            }
            Ok(ListingDir {
                version: format_version(&before),
                entries,
                next_cursor,
            })
        })
    }

    fn stat(&self, share: &str, path: &str) -> Result<Node> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            let attrs = a.files.getattr(inode).map_err(map_files_error)?;
            Ok(to_node(path.rsplit('/').next().unwrap_or("").into(), attrs))
        })
    }

    fn download(
        &self,
        share: &str,
        path: &str,
        version: &str,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            let attrs = a.files.getattr(inode).map_err(map_files_error)?;
            if attrs.kind != FileKind::File || format_version(&attrs) != version {
                return Err(Error::Conflict("file changed before download".into()));
            }
            a.files.open(inode).map_err(map_files_error)?;
            let res = a
                .files
                .read_stream(
                    inode,
                    Some((attrs.generation, attrs.change)),
                    0,
                    attrs.size,
                    output,
                )
                .map_err(map_files_error)
                .and_then(|copied| {
                    if copied != attrs.size {
                        Err(Error::Conflict("file changed while downloading".into()))
                    } else {
                        Ok(())
                    }
                });
            let closed = a.files.close(inode).map_err(map_files_error);
            res.and(closed)
        })
    }

    fn upload(&self, share: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
        self.upload_typed(share, path, input, "application/octet-stream")
    }

    fn upload_typed(
        &self,
        share: &str,
        path: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let metadata = encode_upload_metadata(content_type)?;
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let (parent, name) = a.parent(path)?;
            match a.files.lookup(parent, &name) {
                Ok(_) => return Err(Error::Conflict("file already exists".into())),
                Err(FilesError::NotFound) => {}
                Err(e) => return Err(map_files_error(e)),
            }
            let attrs = a
                .files
                .replace_file(
                    parent,
                    &name,
                    EntryCondition::Missing,
                    &metadata,
                    None,
                    input,
                )
                .map_err(map_files_error)?;
            Ok(to_node(name, attrs))
        })
    }

    fn replace(
        &self,
        share: &str,
        path: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let metadata = encode_upload_metadata(content_type)?;
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            let (parent, name) = a.parent(path)?;
            let next = a
                .files
                .replace_file(
                    parent,
                    &name,
                    EntryCondition::Version {
                        inode: attrs.inode,
                        generation: attrs.generation,
                        change: attrs.change,
                    },
                    &metadata,
                    None,
                    input,
                )
                .map_err(map_files_error)?;
            Ok(to_node(name, next))
        })
    }

    fn mkdir(&self, share: &str, path: &str) -> Result<()> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let (parent, name) = a.parent(path)?;
            let parent_attrs = a.files.getattr(parent).map_err(map_files_error)?;
            a.files
                .create(
                    parent,
                    &name,
                    FileKind::Directory,
                    &FileSetAttributes {
                        mode: Some(0o755),
                        uid: Some(parent_attrs.uid),
                        gid: Some(parent_attrs.gid),
                        ..Default::default()
                    },
                    None,
                )
                .map_err(map_files_error)?;
            Ok(())
        })
    }

    fn delete(&self, share: &str, path: &str, version: &str) -> Result<()> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            let (parent, name) = a.parent(path)?;
            a.files
                .remove_checked(
                    parent,
                    &name,
                    EntryCondition::Version {
                        inode: attrs.inode,
                        generation: attrs.generation,
                        change: attrs.change,
                    },
                )
                .map_err(map_files_error)
        })
    }

    fn copy(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        if share != target_share {
            return Err(Error::InvalidArgument(
                "cross-share WebDAV copy is unsupported",
            ));
        }
        self.copy_conditional(share, path, version, target, None, cancel)
    }

    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        if share != target_share {
            return Err(Error::InvalidArgument(
                "cross-share WebDAV move is unsupported",
            ));
        }
        self.move_conditional(share, path, version, target, None, cancel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        containers::Create,
        files::{
            DirPage, FileAttributes, FileTime, FilesIoPort, FilesMetaPort, FilesPropertyPort,
            FilesResult, FilesTreePort, WriteGroupError, WriteOp,
        },
    };
    use model::RwLockExt;
    use std::sync::{RwLock, atomic::AtomicUsize};

    struct CountingCatalog {
        shares: RwLock<Vec<Container>>,
        enter_conflicts: RwLock<Vec<u64>>,
        container_calls: AtomicUsize,
    }

    impl CountingCatalog {
        fn new(shares: Vec<Container>) -> Self {
            Self {
                shares: RwLock::new(shares),
                enter_conflicts: RwLock::new(Vec::new()),
                container_calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.container_calls.load(Ordering::Acquire)
        }
    }

    impl CatalogDirectory for CountingCatalog {
        fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
            self.container_calls.fetch_add(1, Ordering::AcqRel);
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

    struct CountingFiles {
        dataset: u64,
        root: u64,
        export_calls: AtomicUsize,
        mkdir_calls: AtomicUsize,
    }

    impl CountingFiles {
        fn new(dataset: u64, root: u64) -> Self {
            Self {
                dataset,
                root,
                export_calls: AtomicUsize::new(0),
                mkdir_calls: AtomicUsize::new(0),
            }
        }

        fn export_calls(&self) -> usize {
            self.export_calls.load(Ordering::Acquire)
        }
    }

    fn dir_attrs(inode: u64) -> FileAttributes {
        FileAttributes {
            inode,
            generation: 1,
            kind: FileKind::Directory,
            size: 0,
            mode: 0o755,
            uid: 0,
            gid: 0,
            nlink: 2,
            change: 1,
            atime: FileTime::default(),
            mtime: FileTime::default(),
            ctime: FileTime::default(),
            exclusive_verifier: None,
        }
    }

    impl FilesMetaPort for CountingFiles {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            self.export_calls.fetch_add(1, Ordering::AcqRel);
            Ok(FilesExportInfo {
                export_id: [1; 16],
                root: self.root,
                dataset: self.dataset,
                write_batch_limit: None,
            })
        }

        fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
            if inode == self.root {
                Ok(dir_attrs(self.root))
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
            self.mkdir_calls.fetch_add(1, Ordering::AcqRel);
            Ok(self.root + 1)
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

    impl FilesIoPort for CountingFiles {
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

    impl FilesPropertyPort for CountingFiles {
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

    impl FilesTreePort for CountingFiles {
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(1)
        }

        fn tree_edit(&self, _: &TreeEditRequest, _: &AtomicBool) -> FilesResult<FileAttributes> {
            Err(FilesError::NotFound)
        }
    }

    fn share_container(name: &str, dataset: u64, slot: u32) -> Container {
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
    fn share_and_export_info_caches_eliminate_redundant_rpcs_and_respect_ttl() {
        let catalog = Arc::new(CountingCatalog::new(vec![share_container("docs", 30, 1)]));
        let files30 = Arc::new(CountingFiles::new(30, 100));
        let f30 = Arc::clone(&files30);
        let factory: Arc<FilesPortFactory> =
            Arc::new(move |_| Arc::clone(&f30) as Arc<dyn FilesPort>);
        let storage = RemoteFilesStorage::new(
            Arc::clone(&catalog) as Arc<dyn CatalogDirectory>,
            factory,
            "localhost".into(),
            2049,
            false,
        );

        assert_eq!(storage.shares().len(), 1);
        let _binding = storage.bind("docs").unwrap();
        let node = storage.stat("docs", "").unwrap();
        assert_eq!(node.kind, "directory");
        let listing = storage.list("docs", "", None, 64).unwrap();
        assert!(listing.entries.is_empty());
        assert_eq!(catalog.calls(), 1);
        assert_eq!(files30.export_calls(), 1);

        // Explicit invalidation refreshes shares on next access while export_info remains cached.
        storage.invalidate_cache();
        assert_eq!(storage.stat("docs", "").unwrap().kind, "directory");
        assert_eq!(catalog.calls(), 2);
        assert_eq!(files30.export_calls(), 1);

        // TTL expiration refreshes shares without invalidating immutable export_info.
        storage.shares_cache.set_ttl(Duration::ZERO);
        assert_eq!(storage.shares().len(), 1);
        assert_eq!(catalog.calls(), 3);
        storage.shares_cache.set_ttl(SHARE_CACHE_TTL);
        assert_eq!(storage.stat("docs", "").unwrap().kind, "directory");
        assert_eq!(catalog.calls(), 3);
        assert_eq!(files30.export_calls(), 1);
    }

    #[test]
    fn share_cache_invalidates_and_retries_on_not_found_and_conflict() {
        let catalog = Arc::new(CountingCatalog::new(vec![
            share_container("root", 10, 0),
            share_container("docs", 30, 1),
        ]));
        let files10 = Arc::new(CountingFiles::new(10, 1));
        let files30 = Arc::new(CountingFiles::new(30, 100));
        let files31 = Arc::new(CountingFiles::new(31, 200));
        let files32 = Arc::new(CountingFiles::new(32, 300));
        let (f10, f30, f31, f32) = (
            Arc::clone(&files10),
            Arc::clone(&files30),
            Arc::clone(&files31),
            Arc::clone(&files32),
        );
        let factory: Arc<FilesPortFactory> = Arc::new(move |ds| match ds.0 {
            10 => Arc::clone(&f10) as Arc<dyn FilesPort>,
            30 => Arc::clone(&f30) as Arc<dyn FilesPort>,
            31 => Arc::clone(&f31) as Arc<dyn FilesPort>,
            _ => Arc::clone(&f32) as Arc<dyn FilesPort>,
        });
        let storage = RemoteFilesStorage::new(
            Arc::clone(&catalog) as Arc<dyn CatalogDirectory>,
            factory,
            "localhost".into(),
            2049,
            false,
        );

        // Warm cache with root + docs.
        assert_eq!(storage.shares().len(), 2);
        assert_eq!(catalog.calls(), 1);

        // Newly added share misses warm cache -> forced refresh finds it immediately.
        catalog
            .shares
            .write_or_recover()
            .push(share_container("media", 31, 2));
        assert_eq!(storage.stat("media", "").unwrap().kind, "directory");
        assert_eq!(catalog.calls(), 2);
        assert_eq!(files31.export_calls(), 1);

        // Share dataset reassigned while cached -> enter(30) returns NotFound -> invalidates + retries once with dataset 32.
        {
            let mut shares = catalog.shares.write_or_recover();
            shares[1] = share_container("docs", 32, 1);
        }
        assert_eq!(storage.stat("docs", "").unwrap().kind, "directory");
        assert_eq!(catalog.calls(), 3);
        assert_eq!(files32.export_calls(), 1);

        // Mountpoint conflict in root share re-checks fresh catalog before rejecting.
        assert!(matches!(
            storage.mkdir("root", "docs"),
            Err(Error::Conflict(_))
        ));
        assert_eq!(catalog.calls(), 4);

        // Once the non-root share is removed, writing that top-level name in root succeeds after refresh.
        catalog
            .shares
            .write_or_recover()
            .retain(|c| c.name != "media");
        storage.mkdir("root", "media").unwrap();
        assert_eq!(files10.mkdir_calls.load(Ordering::Acquire), 1);
        assert_eq!(catalog.calls(), 5);

        // Conflict on enter(32) while cached -> invalidates + retries once and surfaces NotFound if share removed.
        catalog.enter_conflicts.write_or_recover().push(32);
        catalog
            .shares
            .write_or_recover()
            .retain(|c| c.name != "docs");
        let err = storage.stat("docs", "").unwrap_err();
        assert!(matches!(err, Error::NotFound));
        assert_eq!(catalog.calls(), 6);
    }
}
