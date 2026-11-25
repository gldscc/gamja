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
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, Result};
use std::{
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
