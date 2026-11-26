//! Stateless remote S3 bucket & POSIX file-share adapters for `gamja-console`
//! over `PooledObjectClient`, `PooledFilesClient`, and `PooledCatalogClient`
//! (zero local `pool`, `volume`, `kv`, or `filesystem` dependencies).

use crate::encode_hex;
use auth::user::{
    Catalog as UserCatalog, Entry, Page,
    storage::{
        Binding, Collection, Directory as ListingDir, MoveOutcome, Node, Reader, Share, Storage,
        validate_path,
    },
};
use contracts::{
    FileProperty, ObjectService,
    containers::{Container, Directory as ContainerDirectory, Kind as ContainerKind},
    files::{
        EntryCondition, FileAttributes, FileKind, FileSetAttributes, FilesError, FilesPort,
        PropertyChange, TreeEditKind, TreeEditRequest, TreeEntrySpec,
    },
    usage::{MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage},
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, Result};
use std::{
    collections::{BTreeSet, VecDeque},
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub type FilesPortFactory = dyn Fn(DatasetId) -> Arc<dyn FilesPort> + Send + Sync;

// ---------------------------------------------------------------------------
// Remote S3 Bucket Catalog & Object Storage Adapter
// ---------------------------------------------------------------------------

pub struct RemoteBucketStorage {
    catalog: Arc<dyn ContainerDirectory>,
    objects: Arc<dyn ObjectService>,
}

impl RemoteBucketStorage {
    pub fn new(catalog: Arc<dyn ContainerDirectory>, objects: Arc<dyn ObjectService>) -> Self {
        Self { catalog, objects }
    }

    fn resolve_bucket(&self, bucket: &str) -> Result<Container> {
        self.catalog
            .containers(ContainerKind::Bucket)?
            .into_iter()
            .find(|c| c.name == bucket || c.id == bucket)
            .ok_or(Error::NotFound)
    }

    fn root_share_dataset(&self) -> Option<u64> {
        self.catalog
            .containers(ContainerKind::Share)
            .ok()?
            .into_iter()
            .find(|c| c.slot == 0)
            .map(|c| c.dataset)
    }

    fn version(&self, dataset: DatasetId, key: &str, expected: &str) -> Result<ObjectInfo> {
        let info = self.objects.head_object(dataset, key)?;
        if info.version.to_string() != expected {
            return Err(Error::Conflict("object changed".into()));
        }
        Ok(info)
    }

    /// Collect bounded logical usage telemetry across S3 buckets.
    /// Never fabricates zeros when a bucket cannot be scanned (`logical_bytes: None`).
    pub fn collect_usage(
        &self,
        filter: Option<&[String]>,
        max_items_per_bucket: usize,
    ) -> Result<(Vec<StorageSpaceUsage>, bool)> {
        let mut containers = self.catalog.containers(ContainerKind::Bucket)?;
        if let Some(allowed) = filter {
            containers.retain(|c| allowed.iter().any(|a| a == &c.name || a == &c.id));
        }
        let mut list_truncated = false;
        if containers.len() > MAX_USAGE_SPACES {
            containers.truncate(MAX_USAGE_SPACES);
            list_truncated = true;
        }
        let mut spaces = Vec::with_capacity(containers.len());
        for c in containers {
            spaces.push(self.measure_bucket(&c, max_items_per_bucket));
        }
        Ok((spaces, list_truncated))
    }

    fn measure_bucket(&self, container: &Container, max_items: usize) -> StorageSpaceUsage {
        let dataset = DatasetId(container.dataset);
        let Ok(_lease) = self.catalog.enter(dataset) else {
            return unmeasured_space(StorageSpaceKind::Bucket, container);
        };
        let mut after: Option<String> = None;
        let mut scanned = 0usize;
        let mut logical_bytes = 0u64;
        let mut item_count = 0u64;
        let mut latest_ms: Option<u64> = None;
        let mut truncated = false;

        loop {
            let Ok(page) = self.objects.list_objects(dataset, "", after.as_deref(), 64) else {
                if scanned == 0 {
                    return unmeasured_space(StorageSpaceKind::Bucket, container);
                }
                truncated = true;
                break;
            };
            for (idx, obj) in page.objects.iter().enumerate() {
                scanned += 1;
                logical_bytes = logical_bytes.saturating_add(obj.size);
                item_count = item_count.saturating_add(1);
                if let Some(secs) = obj.modified_unix_seconds {
                    let ms = secs.saturating_mul(1000);
                    latest_ms = Some(latest_ms.map_or(ms, |cur| cur.max(ms)));
                }
                if scanned >= max_items {
                    truncated = idx + 1 < page.objects.len() || page.next_cursor.is_some();
                    return StorageSpaceUsage {
                        kind: StorageSpaceKind::Bucket,
                        id: container.name.clone(),
                        name: container.name.clone(),
                        dataset: Some(container.dataset),
                        logical_bytes: Some(logical_bytes),
                        stored_bytes: None,
                        item_count: Some(item_count),
                        truncated,
                        read_only: container.read_only,
                        owner: None,
                        updated_at_ms: latest_ms,
                    };
                }
            }
            match page.next_cursor {
                Some(cursor) if !page.objects.is_empty() => after = Some(cursor),
                _ => break,
            }
        }

        StorageSpaceUsage {
            kind: StorageSpaceKind::Bucket,
            id: container.name.clone(),
            name: container.name.clone(),
            dataset: Some(container.dataset),
            logical_bytes: Some(logical_bytes),
            stored_bytes: None,
            item_count: Some(item_count),
            truncated,
            read_only: container.read_only,
            owner: None,
            updated_at_ms: latest_ms,
        }
    }
}

fn unmeasured_space(kind: StorageSpaceKind, container: &Container) -> StorageSpaceUsage {
    let id = match kind {
        StorageSpaceKind::Bucket => container.name.clone(),
        StorageSpaceKind::Share | StorageSpaceKind::Registry => container.id.clone(),
    };
    StorageSpaceUsage {
        kind,
        id,
        name: container.name.clone(),
        dataset: Some(container.dataset),
        logical_bytes: None,
        stored_bytes: None,
        item_count: None,
        truncated: true,
        read_only: container.read_only,
        owner: None,
        updated_at_ms: None,
    }
}

fn object_node(info: ObjectInfo) -> Node {
    Node {
        name: info.key.rsplit('/').next().unwrap_or("download").into(),
        kind: "file".into(),
        size: info.size,
        modified_unix_seconds: info.modified_unix_seconds.unwrap_or(0).min(i64::MAX as u64) as i64,
        mode: 0,
        uid: 0,
        gid: 0,
        version: info.version.to_string(),
    }
}

struct ObjectRangeReader<'a> {
    cancel: &'a AtomicBool,
    objects: &'a dyn ObjectService,
    object: ObjectInfo,
    offset: u64,
}

impl Read for ObjectRangeReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "copy canceled",
            ));
        }
        let count = (self.object.size - self.offset)
            .min(out.len() as u64)
            .min(64 * 1024) as usize;
        if count == 0 {
            return Ok(0);
        }
        let mut cursor = std::io::Cursor::new(&mut out[..count]);
        self.objects
            .get_range(&self.object, self.offset, count as u64, &mut cursor)
            .map_err(std::io::Error::other)?;
        if cursor.position() != count as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short object read",
            ));
        }
        self.offset += count as u64;
        Ok(count)
    }
}

impl UserCatalog for RemoteBucketStorage {
    fn buckets(&self) -> Vec<String> {
        self.catalog
            .containers(ContainerKind::Bucket)
            .unwrap_or_default()
            .into_iter()
            .map(|c| c.name)
            .collect()
    }

    fn list(&self, bucket: &str, prefix: &str, after: Option<&str>, limit: usize) -> Result<Page> {
        let c = self.resolve_bucket(bucket)?;
        let _lease = self.catalog.enter(DatasetId(c.dataset))?;
        let page = self
            .objects
            .list_objects(DatasetId(c.dataset), prefix, after, limit)?;
        Ok(Page {
            objects: page
                .objects
                .into_iter()
                .map(|o| Entry {
                    key: o.key,
                    size: o.size,
                    modified_unix_seconds: o.modified_unix_seconds,
                    version: Some(o.version.to_string()),
                    content_hash: o.content_hash.map(|h| encode_hex(&h.0)),
                })
                .collect(),
            next_cursor: page.next_cursor,
        })
    }
}

impl Storage for RemoteBucketStorage {
    fn supports_mkdir(&self, bucket: &str) -> bool {
        let Ok(c) = self.resolve_bucket(bucket) else {
            return false;
        };
        Some(c.dataset) != self.root_share_dataset()
    }

    fn shares(&self) -> Vec<Share> {
        self.catalog
            .containers(ContainerKind::Bucket)
            .unwrap_or_default()
            .into_iter()
            .map(|c| Share {
                id: c.name.clone(),
                name: c.name,
                host: String::new(),
                port: 0,
                read_only: false,
                export_path: "/".into(),
            })
            .collect()
    }

    fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<ListingDir> {
        Err(Error::InvalidArgument("use the object catalog"))
    }

    fn stat(&self, bucket: &str, key: &str) -> Result<Node> {
        let c = self.resolve_bucket(bucket)?;
        let _lease = self.catalog.enter(DatasetId(c.dataset))?;
        self.objects
            .head_object(DatasetId(c.dataset), key)
            .map(object_node)
    }

    fn download(&self, bucket: &str, key: &str, version: &str, out: &mut dyn Write) -> Result<()> {
        let c = self.resolve_bucket(bucket)?;
        let _lease = self.catalog.enter(DatasetId(c.dataset))?;
        let info = self.version(DatasetId(c.dataset), key, version)?;
        self.objects.get_range(&info, 0, info.size, out)
    }

    fn upload(&self, bucket: &str, key: &str, input: &mut dyn Read) -> Result<Node> {
        self.upload_typed(bucket, key, input, "application/octet-stream")
    }

    fn upload_typed(
        &self,
        bucket: &str,
        key: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let c = self.resolve_bucket(bucket)?;
        let _lease = self.catalog.enter(DatasetId(c.dataset))?;
        let metadata = s3::object::console_upload_metadata(content_type)?;
        match self.objects.head_object(DatasetId(c.dataset), key) {
            Ok(_) => return Err(Error::Conflict("object already exists".into())),
            Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
        self.objects
            .put_object(
                DatasetId(c.dataset),
                key,
                input,
                ObjectCondition::Missing,
                &metadata,
            )
            .map(object_node)
    }

    fn mkdir(&self, bucket: &str, path: &str) -> Result<()> {
        if !self.supports_mkdir(bucket) {
            return Err(Error::InvalidArgument(
                "empty POSIX directories use the file-share interface",
            ));
        }
        let key = format!("{}/", path.trim_end_matches('/'));
        self.upload(bucket, &key, &mut std::io::empty())?;
        Ok(())
    }

    fn replace(
        &self,
        bucket: &str,
        key: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let c = self.resolve_bucket(bucket)?;
        let _lease = self.catalog.enter(DatasetId(c.dataset))?;
        let info = self.version(DatasetId(c.dataset), key, version)?;
        let metadata = s3::object::console_upload_metadata(content_type)?;
        self.objects
            .put_object(
                DatasetId(c.dataset),
                key,
                input,
                ObjectCondition::Version(info.version),
                &metadata,
            )
            .map(object_node)
    }

    fn delete(&self, bucket: &str, key: &str, version: &str) -> Result<()> {
        let c = self.resolve_bucket(bucket)?;
        let _lease = self.catalog.enter(DatasetId(c.dataset))?;
        let info = self.version(DatasetId(c.dataset), key, version)?;
        self.objects
            .delete_object(info.dataset_id, key, ObjectCondition::Version(info.version))
    }

    fn copy(
        &self,
        bucket: &str,
        key: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        let src = self.resolve_bucket(bucket)?;
        let dst = self.resolve_bucket(target_share)?;
        let _src_lease = self.catalog.enter(DatasetId(src.dataset))?;
        let _dst_lease = self.catalog.enter(DatasetId(dst.dataset))?;
        let info = self.version(DatasetId(src.dataset), key, version)?;
        match self.objects.head_object(DatasetId(dst.dataset), target) {
            Ok(_) => return Err(Error::Conflict("destination already exists".into())),
            Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
        let metadata = s3::object::console_copy_metadata(&info)?;
        let mut reader = ObjectRangeReader {
            cancel,
            objects: self.objects.as_ref(),
            object: info,
            offset: 0,
        };
        self.objects
            .put_object(
                DatasetId(dst.dataset),
                target,
                &mut reader,
                ObjectCondition::Missing,
                &metadata,
            )
            .map(object_node)
    }

    fn move_item(
        &self,
        bucket: &str,
        key: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.copy(bucket, key, version, target_share, target, cancel)?;
        if cancel.load(Ordering::Acquire) {
            return Ok(MoveOutcome {
                source_removed: false,
            });
        }
        let source_removed = match self.delete(bucket, key, version) {
            Ok(()) | Err(Error::NotFound) => true,
            Err(Error::Conflict(_)) => false,
            Err(e) => return Err(e),
        };
        Ok(MoveOutcome { source_removed })
    }
}

// ---------------------------------------------------------------------------
// Remote POSIX File Share Adapter (`FilesClient` + `CatalogClient`)
// ---------------------------------------------------------------------------

pub struct RemoteFileShareStorage {
    catalog: Arc<dyn ContainerDirectory>,
    open_files: Arc<FilesPortFactory>,
    public_host: String,
    public_port: u16,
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
        }
    }

    fn lookup_share(&self, share: &str) -> Result<(Container, Vec<Container>)> {
        let shares = self.catalog.containers(ContainerKind::Share)?;
        let found = shares
            .iter()
            .find(|c| c.id == share || c.name == share)
            .cloned()
            .ok_or(Error::NotFound)?;
        Ok((found, shares))
    }

    fn with_share<T>(
        &self,
        share: &str,
        run: impl FnOnce(&SingleShareAdapter, &Container, &[Container]) -> Result<T>,
    ) -> Result<T> {
        let (container, _) = self.lookup_share(share)?;
        let _lease = self.catalog.enter(DatasetId(container.dataset))?;
        let (current, shares) = self.lookup_share(share)?;
        if current.dataset != container.dataset {
            return Err(Error::Conflict("share changed during admission".into()));
        }
        let files = (self.open_files)(DatasetId(current.dataset));
        let info = files.export_info().map_err(map_files_error)?;
        let adapter = SingleShareAdapter {
            files,
            root: info.root,
            read_only: current.read_only,
        };
        run(&adapter, &current, &shares)
    }

    fn check_writable_path(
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
                return Err(Error::Conflict("path is an NFS share mountpoint".into()));
            }
        }
        Ok(())
    }

    /// Collect bounded logical usage telemetry across POSIX/NFS/WebDAV file shares.
    /// Hardlinked inodes within the same share are deduplicated; unmeasurable shares remain `None`.
    pub fn collect_usage(
        &self,
        filter: Option<&[String]>,
        max_items_per_share: usize,
        max_dirs_per_share: usize,
    ) -> Result<(Vec<StorageSpaceUsage>, bool)> {
        let mut containers = self.catalog.containers(ContainerKind::Share)?;
        if let Some(allowed) = filter {
            containers.retain(|c| allowed.iter().any(|a| a == &c.id || a == &c.name));
        }
        let mut list_truncated = false;
        if containers.len() > MAX_USAGE_SPACES {
            containers.truncate(MAX_USAGE_SPACES);
            list_truncated = true;
        }
        let mut spaces = Vec::with_capacity(containers.len());
        for c in containers {
            spaces.push(self.measure_share(&c, max_items_per_share, max_dirs_per_share));
        }
        Ok((spaces, list_truncated))
    }

    fn measure_share(
        &self,
        container: &Container,
        max_items: usize,
        max_dirs: usize,
    ) -> StorageSpaceUsage {
        let dataset = DatasetId(container.dataset);
        let Ok(_lease) = self.catalog.enter(dataset) else {
            return unmeasured_space(StorageSpaceKind::Share, container);
        };
        let files = (self.open_files)(dataset);
        let Ok(info) = files.export_info() else {
            return unmeasured_space(StorageSpaceKind::Share, container);
        };

        let mut queue = VecDeque::new();
        queue.push_back(info.root);
        let mut visited_dirs = BTreeSet::new();
        visited_dirs.insert(info.root);
        let mut seen_inodes = BTreeSet::new();
        let mut dirs_scanned = 0usize;
        let mut items_scanned = 0usize;
        let mut logical_bytes = 0u64;
        let mut item_count = 0u64;
        let mut latest_ms: Option<u64> = None;
        let mut truncated = false;

        while let Some(dir_inode) = queue.pop_front() {
            if dirs_scanned >= max_dirs {
                truncated = true;
                break;
            }
            dirs_scanned += 1;
            let mut cookie = 0u64;
            loop {
                let Ok(page) = files.readdir(dir_inode, cookie, 64) else {
                    if dirs_scanned == 1 && items_scanned == 0 {
                        return unmeasured_space(StorageSpaceKind::Share, container);
                    }
                    truncated = true;
                    break;
                };
                for (idx, entry) in page.entries.iter().enumerate() {
                    cookie = entry.cookie;
                    if entry.name == "." || entry.name == ".." {
                        continue;
                    }
                    items_scanned += 1;
                    match files.getattr(entry.inode) {
                        Ok(attrs) => match attrs.kind {
                            FileKind::Directory => {
                                if visited_dirs.insert(attrs.inode) {
                                    if dirs_scanned + queue.len() < max_dirs {
                                        queue.push_back(attrs.inode);
                                    } else {
                                        truncated = true;
                                    }
                                }
                            }
                            FileKind::File | FileKind::Symlink => {
                                if seen_inodes.insert(attrs.inode) {
                                    logical_bytes = logical_bytes.saturating_add(attrs.size);
                                    item_count = item_count.saturating_add(1);
                                    if attrs.mtime.seconds > 0 {
                                        let ms = (attrs.mtime.seconds as u64).saturating_mul(1000);
                                        latest_ms = Some(latest_ms.map_or(ms, |cur| cur.max(ms)));
                                    }
                                }
                            }
                        },
                        Err(_) => {
                            truncated = true;
                        }
                    }
                    if items_scanned >= max_items {
                        truncated |= idx + 1 < page.entries.len() || !page.eof || !queue.is_empty();
                        return StorageSpaceUsage {
                            kind: StorageSpaceKind::Share,
                            id: container.id.clone(),
                            name: container.name.clone(),
                            dataset: Some(container.dataset),
                            logical_bytes: Some(logical_bytes),
                            stored_bytes: None,
                            item_count: Some(item_count),
                            truncated,
                            read_only: container.read_only,
                            owner: None,
                            updated_at_ms: latest_ms,
                        };
                    }
                }
                if page.eof || page.entries.is_empty() {
                    break;
                }
            }
        }

        StorageSpaceUsage {
            kind: StorageSpaceKind::Share,
            id: container.id.clone(),
            name: container.name.clone(),
            dataset: Some(container.dataset),
            logical_bytes: Some(logical_bytes),
            stored_bytes: None,
            item_count: Some(item_count),
            truncated,
            read_only: container.read_only,
            owner: None,
            updated_at_ms: latest_ms,
        }
    }
}

struct SingleShareAdapter {
    files: Arc<dyn FilesPort>,
    root: u64,
    read_only: bool,
}

impl SingleShareAdapter {
    fn writable(&self) -> Result<()> {
        if self.read_only {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    fn resolve(&self, path: &str) -> Result<u64> {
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

    fn parent(&self, path: &str) -> Result<(u64, String)> {
        validate_path(path)?;
        if path.is_empty() {
            return Err(Error::InvalidArgument("root cannot be replaced"));
        }
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        Ok((self.resolve(parent)?, name.to_owned()))
    }

    fn version(&self, path: &str, expected: &str) -> Result<FileAttributes> {
        let inode = self.resolve(path)?;
        let attrs = self.files.getattr(inode).map_err(map_files_error)?;
        if format_file_version(&attrs) != expected {
            return Err(Error::Conflict("file changed".into()));
        }
        Ok(attrs)
    }
}

impl Storage for RemoteFileShareStorage {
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
            let target_cond = match edit.target_version {
                Some(v) => {
                    let t = a.version(edit.target, v)?;
                    EntryCondition::Version {
                        inode: t.inode,
                        generation: t.generation,
                        change: t.change,
                    }
                }
                None => EntryCondition::Missing,
            };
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
            Ok(file_node(target, attrs))
        })
    }

    fn move_collection(&self, edit: Collection<'_>, cancel: &AtomicBool) -> Result<MoveOutcome> {
        self.with_share(edit.share, |a, c, shares| {
            self.check_writable_path(c, shares, edit.source)?;
            self.check_writable_path(c, shares, edit.target)?;
            a.writable()?;
            let source = a.version(edit.source, edit.source_version)?;
            let target_cond = match edit.target_version {
                Some(v) => {
                    let t = a.version(edit.target, v)?;
                    EntryCondition::Version {
                        inode: t.inode,
                        generation: t.generation,
                        change: t.change,
                    }
                }
                None => EntryCondition::Missing,
            };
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
                .map(|(set, property)| PropertyChange {
                    set: *set,
                    property: property.clone(),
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
            Ok(file_node(name, next))
        })
    }

    fn bind(&self, share: &str) -> Result<Binding> {
        let (c, _) = self.lookup_share(share)?;
        let lease = self.catalog.enter(DatasetId(c.dataset))?;
        let (current, _) = self.lookup_share(share)?;
        if current.dataset != c.dataset {
            return Err(Error::Conflict("share changed".into()));
        }
        Ok(Binding {
            id: c.dataset.to_string(),
            lease: Arc::from(lease),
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

    fn shares(&self) -> Vec<Share> {
        self.catalog
            .containers(ContainerKind::Share)
            .unwrap_or_default()
            .into_iter()
            .map(|c| Share {
                id: c.id,
                name: c.name.clone(),
                host: self.public_host.clone(),
                port: self.public_port,
                read_only: c.read_only,
                export_path: if c.slot == 0 {
                    "/".into()
                } else {
                    format!("/{}", c.name)
                },
            })
            .collect()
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
                    Ok(file_node(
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
                version: format_file_version(&before),
                entries,
                next_cursor,
            })
        })
    }

    fn stat(&self, share: &str, path: &str) -> Result<Node> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            let attrs = a.files.getattr(inode).map_err(map_files_error)?;
            Ok(file_node(
                path.rsplit('/').next().unwrap_or("").into(),
                attrs,
            ))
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
            if attrs.kind != FileKind::File || format_file_version(&attrs) != version {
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
        let metadata = s3::object::console_upload_metadata(content_type)?;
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
            Ok(file_node(name, attrs))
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
        let metadata = s3::object::console_upload_metadata(content_type)?;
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
            Ok(file_node(name, next))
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
            return Err(Error::InvalidArgument("cross-share copy is unsupported"));
        }
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, target)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            if attrs.kind != FileKind::File {
                return Err(Error::InvalidArgument("only regular files can be copied"));
            }
            let props = a
                .files
                .properties_get(attrs.inode)
                .map_err(map_files_error)?;
            let (_, metadata) = a
                .files
                .metadata_for_version(attrs.inode, attrs.generation, attrs.change)
                .map_err(map_files_error)?;
            let (parent, name) = a.parent(target)?;
            let mut input = RemoteFileVersionReader {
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
                    EntryCondition::Missing,
                    &metadata,
                    Some(&props),
                    &mut input,
                )
                .map_err(map_files_error)?;
            Ok(file_node(name, next))
        })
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
            return Err(Error::InvalidArgument("cross-share move is unsupported"));
        }
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            self.check_writable_path(c, shares, target)?;
            a.writable()?;
            if cancel.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted("move canceled".into()));
            }
            let src = a.version(path, version)?;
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
                    EntryCondition::Missing,
                )
                .map_err(map_files_error)?;
            Ok(MoveOutcome {
                source_removed: true,
            })
        })
    }
}

struct RemoteFileVersionReader<'a> {
    cancel: &'a AtomicBool,
    files: &'a dyn FilesPort,
    attributes: FileAttributes,
    offset: u64,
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

struct RemotePinnedReader {
    files: Arc<dyn FilesPort>,
    attributes: FileAttributes,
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

fn format_file_version(a: &FileAttributes) -> String {
    format!("{}:{}:{}", a.inode, a.generation, a.change)
}

fn file_node(name: String, a: FileAttributes) -> Node {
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

fn map_files_error(error: FilesError) -> Error {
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
    use contracts::{
        containers::{Container, Create, Directory as ContainerDirectory, Kind as ContainerKind},
        files::{
            DirEntry, DirPage, FileAttributes, FileKind, FileSetAttributes, FileTime, FilesError,
            FilesExportInfo, FilesPort, FilesResult, PropertyChange, TreeEditRequest,
            WriteGroupError, WriteOp,
        },
    };
    use model::{ChunkId, DatasetId, FileReference, ObjectCondition, ObjectInfo, ObjectPage};
    use std::collections::BTreeMap;

    struct StubCatalog {
        buckets: Vec<Container>,
        shares: Vec<Container>,
        fail_enter: BTreeSet<u64>,
    }

    impl ContainerDirectory for StubCatalog {
        fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
            Ok(match kind {
                ContainerKind::Bucket => self.buckets.clone(),
                ContainerKind::Share => self.shares.clone(),
            })
        }
        fn create(&self, _: Create) -> Result<Container> {
            Err(Error::Unauthorized)
        }
        fn delete(&self, _: ContainerKind, _: &str, _: u64) -> Result<()> {
            Err(Error::Unauthorized)
        }
        fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
            if self.fail_enter.contains(&dataset.0) {
                return Err(Error::ResourceExhausted("dataset busy".into()));
            }
            Ok(Box::new(()))
        }
    }

    struct StubObjects {
        rows: BTreeMap<u64, Vec<(String, u64, u64)>>,
    }

    impl ObjectService for StubObjects {
        fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
            Err(Error::NotFound)
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> Result<ObjectInfo> {
            Err(Error::Unauthorized)
        }
        fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
            Err(Error::NotFound)
        }
        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
            Err(Error::Unauthorized)
        }
        fn list_objects(
            &self,
            dataset: DatasetId,
            prefix: &str,
            after: Option<&str>,
            limit: usize,
        ) -> Result<ObjectPage> {
            let entries = self.rows.get(&dataset.0).cloned().unwrap_or_default();
            let mut objects: Vec<ObjectInfo> = entries
                .into_iter()
                .filter(|(k, _, _)| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
                .take(limit + 1)
                .map(|(k, size, mtime)| {
                    ObjectInfo::from_file(
                        dataset,
                        k,
                        FileReference {
                            export_id: [1; 16],
                            inode: 1,
                            generation: 1,
                            change: 1,
                        },
                        size,
                        Some(ChunkId::from_bytes(b"x")),
                        Vec::new(),
                        Some(mtime),
                    )
                    .unwrap()
                })
                .collect();
            let next_cursor = if objects.len() > limit {
                objects.pop();
                objects.last().map(|o| o.key.clone())
            } else {
                None
            };
            Ok(ObjectPage {
                objects,
                next_cursor,
            })
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
            Err(Error::Unauthorized)
        }
    }

    struct StubFiles {
        dataset: u64,
        fail_export: bool,
        attrs: BTreeMap<u64, FileAttributes>,
        dirs: BTreeMap<u64, Vec<DirEntry>>,
    }

    fn make_attrs(inode: u64, kind: FileKind, size: u64, mtime_s: i64) -> FileAttributes {
        FileAttributes {
            inode,
            generation: 1,
            kind,
            size,
            mode: 0o644,
            uid: 0,
            gid: 0,
            nlink: 1,
            change: 1,
            atime: FileTime::default(),
            mtime: FileTime {
                seconds: mtime_s,
                nanos: 0,
            },
            ctime: FileTime::default(),
            exclusive_verifier: None,
        }
    }

    impl FilesPort for StubFiles {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            if self.fail_export {
                return Err(FilesError::io("offline"));
            }
            Ok(FilesExportInfo {
                export_id: [2; 16],
                root: 1,
                dataset: self.dataset,
                write_batch_limit: None,
            })
        }
        fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
            self.attrs.get(&inode).cloned().ok_or(FilesError::NotFound)
        }
        fn lookup(&self, _: u64, _: &str) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }
        fn parent(&self, _: u64) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }
        fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
            let list = self.dirs.get(&directory).cloned().unwrap_or_default();
            let mut entries: Vec<_> = list
                .into_iter()
                .filter(|e| e.cookie > after_cookie)
                .take(limit + 1)
                .collect();
            let eof = entries.len() <= limit;
            if !eof {
                entries.pop();
            }
            Ok(DirPage { entries, eof })
        }
        fn readdir_names(&self, _: u64, _: Option<&str>, _: usize) -> FilesResult<DirPage> {
            Err(FilesError::NotFound)
        }
        fn create(
            &self,
            _: u64,
            _: &str,
            _: FileKind,
            _: &FileSetAttributes,
            _: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            Err(FilesError::ReadOnly)
        }
        fn remove(&self, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn remove_checked(&self, _: u64, _: &str, _: EntryCondition) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn rename(&self, _: u64, _: &str, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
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
            Err(FilesError::ReadOnly)
        }
        fn setattr(&self, _: u64, _: &FileSetAttributes) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn commit(&self, _: u64, _: u64, _: u32) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn readlink(&self, _: u64) -> FilesResult<String> {
            Err(FilesError::NotFound)
        }
        fn link(&self, _: u64, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn open(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
        fn close(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
        fn read(&self, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Err(FilesError::NotFound)
        }
        fn read_version(&self, _: u64, _: u64, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Err(FilesError::NotFound)
        }
        fn write(&self, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
        fn write_checked(&self, _: u64, _: u64, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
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
            Err(FilesError::ReadOnly)
        }
        fn write_group(&self, _: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
            Err(WriteGroupError::Failed {
                error: FilesError::ReadOnly,
            })
        }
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
            Err(FilesError::ReadOnly)
        }
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(1)
        }
        fn tree_edit(&self, _: &TreeEditRequest, _: &AtomicBool) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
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

    #[test]
    fn bucket_usage_enforces_scan_cap_and_null_vs_zero() {
        let mut fail_enter = BTreeSet::new();
        fail_enter.insert(3);
        let catalog = Arc::new(StubCatalog {
            buckets: vec![
                Container {
                    kind: ContainerKind::Bucket,
                    name: "empty".into(),
                    id: "empty".into(),
                    dataset: 1,
                    revision: 1,
                    slot: 0,
                    read_only: false,
                },
                Container {
                    kind: ContainerKind::Bucket,
                    name: "large".into(),
                    id: "large".into(),
                    dataset: 2,
                    revision: 1,
                    slot: 1,
                    read_only: false,
                },
                Container {
                    kind: ContainerKind::Bucket,
                    name: "offline".into(),
                    id: "offline".into(),
                    dataset: 3,
                    revision: 1,
                    slot: 2,
                    read_only: true,
                },
            ],
            shares: Vec::new(),
            fail_enter,
        });
        let mut rows = BTreeMap::new();
        rows.insert(1, Vec::new());
        rows.insert(
            2,
            vec![
                ("k1".into(), 100, 10),
                ("k2".into(), 200, 20),
                ("k3".into(), 300, 30),
            ],
        );
        let storage = RemoteBucketStorage::new(catalog, Arc::new(StubObjects { rows }));
        let (spaces, list_truncated) = storage.collect_usage(None, 2).unwrap();
        assert!(!list_truncated);
        assert_eq!(spaces.len(), 3);

        let empty = spaces.iter().find(|s| s.name == "empty").unwrap();
        assert_eq!(empty.logical_bytes, Some(0));
        assert_eq!(empty.item_count, Some(0));
        assert_eq!(empty.stored_bytes, None);
        assert!(!empty.truncated);

        let large = spaces.iter().find(|s| s.name == "large").unwrap();
        assert_eq!(large.logical_bytes, Some(300));
        assert_eq!(large.item_count, Some(2));
        assert_eq!(large.updated_at_ms, Some(20_000));
        assert!(large.truncated);

        let offline = spaces.iter().find(|s| s.name == "offline").unwrap();
        assert_eq!(offline.logical_bytes, None);
        assert_eq!(offline.item_count, None);
        assert!(offline.truncated);
    }

    #[test]
    fn share_usage_deduplicates_hardlinks_and_caps_traversal() {
        let catalog = Arc::new(StubCatalog {
            buckets: Vec::new(),
            shares: vec![
                Container {
                    kind: ContainerKind::Share,
                    name: "docs".into(),
                    id: "share-docs".into(),
                    dataset: 10,
                    revision: 1,
                    slot: 0,
                    read_only: false,
                },
                Container {
                    kind: ContainerKind::Share,
                    name: "down".into(),
                    id: "share-down".into(),
                    dataset: 11,
                    revision: 1,
                    slot: 1,
                    read_only: true,
                },
            ],
            fail_enter: BTreeSet::new(),
        });

        let mut attrs = BTreeMap::new();
        attrs.insert(1, make_attrs(1, FileKind::Directory, 0, 10));
        attrs.insert(2, make_attrs(2, FileKind::Directory, 0, 10));
        attrs.insert(3, make_attrs(3, FileKind::File, 512, 100));
        attrs.insert(4, make_attrs(4, FileKind::File, 256, 200));

        let mut dirs = BTreeMap::new();
        dirs.insert(
            1,
            vec![
                DirEntry {
                    cookie: 1,
                    name: "sub".into(),
                    inode: 2,
                },
                DirEntry {
                    cookie: 2,
                    name: "a.txt".into(),
                    inode: 3,
                },
                // Hardlink to inode 3 must NOT be double-counted.
                DirEntry {
                    cookie: 3,
                    name: "a-link.txt".into(),
                    inode: 3,
                },
            ],
        );
        dirs.insert(
            2,
            vec![DirEntry {
                cookie: 1,
                name: "b.txt".into(),
                inode: 4,
            }],
        );

        let files_ok = Arc::new(StubFiles {
            dataset: 10,
            fail_export: false,
            attrs,
            dirs,
        });
        let files_down = Arc::new(StubFiles {
            dataset: 11,
            fail_export: true,
            attrs: BTreeMap::new(),
            dirs: BTreeMap::new(),
        });

        let factory: Arc<FilesPortFactory> = Arc::new(move |ds: DatasetId| -> Arc<dyn FilesPort> {
            if ds.0 == 10 {
                files_ok.clone()
            } else {
                files_down.clone()
            }
        });

        let shares = RemoteFileShareStorage::new(catalog, factory, "127.0.0.1".into(), 2049);
        let (full, _) = shares.collect_usage(None, 64, 16).unwrap();
        let docs = full.iter().find(|s| s.id == "share-docs").unwrap();
        assert_eq!(docs.logical_bytes, Some(768));
        assert_eq!(docs.item_count, Some(2));
        assert_eq!(docs.updated_at_ms, Some(200_000));
        assert!(!docs.truncated);

        let down = full.iter().find(|s| s.id == "share-down").unwrap();
        assert_eq!(down.logical_bytes, None);
        assert_eq!(down.item_count, None);
        assert!(down.truncated);

        // Tight item cap marks truncated=true.
        let (capped, _) = shares
            .collect_usage(Some(&["share-docs".into()]), 2, 16)
            .unwrap();
        assert_eq!(capped.len(), 1);
        assert!(capped[0].truncated);
    }
}
