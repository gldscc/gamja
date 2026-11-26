//! Remote NFSv4 filesystem adapter over `contracts::files::FilesPort` and
//! `contracts::containers::Directory`.
//!
//! Bridges any remote (or local) `FilesPort` — such as `transport::FilesClient` talking to
//! `gamja-agent:7000` — into `nfs::FileSystem` and `nfs::filesystem::routing::MountRouter`
//! with ZERO dependency on `pool`, `filesystem`, or `volume`.

use crate::{
    filesystem::{
        Attributes, DirectoryEntry, DirectoryPage, FileSystem, Kind, PreparedWriteBatch,
        SetAttributes, Time, WriteGroupError, WriteGroupResult,
        routing::{Access, EXPORT_ROOT, InodeAddress, MountRouter, RoutedFileSystem},
    },
    wire::{
        ACCESS, DELAY, EXIST, INVAL, IO, ISDIR, NOENT, NOSPC, NOTDIR, NOTEMPTY, NfsError, PERM,
        RESOURCE, ROFS, Result, STALE,
    },
};
use contracts::{
    containers::{Container, Directory, Kind as ContainerKind},
    files::{
        FileAttributes, FileKind, FileSetAttributes, FileTime, FilesError, FilesExportInfo,
        FilesPort, MAX_DIR_PAGE_LIMIT, MAX_WRITE_GROUP_OPS, WriteGroupError as PortWriteGroupError,
        WritePrecondition, WriteSlice,
    },
    routing::ShardId,
};
use model::DatasetId;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

const VIRTUAL_COOKIE: u64 = 1 << 63;
const MAX_CACHED_EXPORTS: usize = 256;

/// Map a domain [`FilesError`] into its exact RFC 7530 [`NfsError`] status code.
pub fn map_files_error(error: FilesError) -> NfsError {
    NfsError(match error {
        FilesError::NotFound => NOENT,
        FilesError::Exists => EXIST,
        FilesError::NotDirectory => NOTDIR,
        FilesError::IsDirectory => ISDIR,
        FilesError::NotEmpty => NOTEMPTY,
        FilesError::Invalid { .. } => INVAL,
        FilesError::Stale => STALE,
        FilesError::Permission => PERM,
        FilesError::Access => ACCESS,
        FilesError::ReadOnly => ROFS,
        FilesError::NoSpace => NOSPC,
        FilesError::Resource { .. } => RESOURCE,
        FilesError::Conflict { .. } => DELAY,
        FilesError::Io { .. } => IO,
    })
}

fn map_model_error(error: model::Error) -> NfsError {
    NfsError(match error {
        model::Error::NotFound => STALE,
        model::Error::Conflict(_) => DELAY,
        model::Error::ResourceExhausted(_) => RESOURCE,
        model::Error::Unauthorized => ACCESS,
        model::Error::InvalidArgument(_) => INVAL,
        _ => IO,
    })
}

fn map_time_from_port(t: FileTime) -> Time {
    Time {
        seconds: t.seconds,
        nanos: t.nanos,
    }
}

fn map_time_to_port(t: Time) -> FileTime {
    FileTime {
        seconds: t.seconds,
        nanos: t.nanos,
    }
}

fn map_attrs(a: FileAttributes) -> Attributes {
    Attributes {
        inode: a.inode,
        generation: a.generation,
        kind: match a.kind {
            FileKind::File => Kind::File,
            FileKind::Directory => Kind::Directory,
            FileKind::Symlink => Kind::Symlink,
        },
        size: a.size,
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        nlink: a.nlink,
        change: a.change,
        atime: map_time_from_port(a.atime),
        mtime: map_time_from_port(a.mtime),
        ctime: map_time_from_port(a.ctime),
        exclusive_verifier: a.exclusive_verifier,
    }
}

fn map_set_attrs(a: &SetAttributes) -> FileSetAttributes {
    FileSetAttributes {
        size: a.size,
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        atime: a.atime.map(map_time_to_port),
        mtime: a.mtime.map(map_time_to_port),
        atime_now: a.atime_now,
        mtime_now: a.mtime_now,
        symlink_target: a.symlink_target.clone(),
    }
}

fn map_kind_to_port(kind: Kind) -> FileKind {
    match kind {
        Kind::File => FileKind::File,
        Kind::Directory => FileKind::Directory,
        Kind::Symlink => FileKind::Symlink,
    }
}

/// Single-export `nfs::FileSystem` backed by `Arc<dyn contracts::files::FilesPort>`.
pub struct RemoteExport {
    port: Arc<dyn FilesPort>,
    info: FilesExportInfo,
}

impl RemoteExport {
    /// Query `export_info()` once and wrap `port` as an [`FileSystem`].
    pub fn new(port: Arc<dyn FilesPort>) -> Result<Self> {
        let info = port.export_info().map_err(map_files_error)?;
        Ok(Self { port, info })
    }

    pub fn info(&self) -> FilesExportInfo {
        self.info
    }

    pub fn dataset(&self) -> DatasetId {
        self.info.dataset_id()
    }

    pub fn port(&self) -> &Arc<dyn FilesPort> {
        &self.port
    }
}

struct RemotePreparedWriteGroup<'a> {
    port: Arc<dyn FilesPort>,
    ops: [(u64, u64, &'a [u8]); MAX_WRITE_GROUP_OPS],
    len: usize,
}

impl PreparedWriteBatch for RemotePreparedWriteGroup<'_> {
    fn publish(self: Box<Self>, check: &dyn Fn(&Attributes) -> Result<()>) -> Result<Vec<usize>> {
        self.publish_group(check).map_err(|failure| match failure {
            WriteGroupError::Rejected { error, .. } | WriteGroupError::Failed(error) => error,
        })
    }

    fn publish_group(
        self: Box<Self>,
        check: &dyn Fn(&Attributes) -> Result<()>,
    ) -> WriteGroupResult {
        // Verify caller-supplied attribute checks per unique inode before dispatching the
        // remote write_group_slices, and bind each WriteSlice's expected_generation so the owner
        // re-checks freshness atomically under its publication guard.
        let ops = &self.ops[..self.len];
        let mut preconditions: BTreeMap<u64, WritePrecondition> = BTreeMap::new();
        for &(inode, _, _) in ops {
            if preconditions.contains_key(&inode) {
                continue;
            }
            let attrs =
                self.port
                    .getattr(inode)
                    .map(map_attrs)
                    .map_err(|e| WriteGroupError::Rejected {
                        inode,
                        error: map_files_error(e),
                    })?;
            check(&attrs).map_err(|error| WriteGroupError::Rejected { inode, error })?;
            preconditions.insert(
                inode,
                WritePrecondition {
                    expected_generation: Some(attrs.generation),
                    require_regular_file: true,
                    caller_uid: None,
                    caller_gids: Vec::new(),
                },
            );
        }
        let mut wire_ops = [WriteSlice {
            inode: 0,
            offset: 0,
            data: &[],
            precondition: None,
        }; MAX_WRITE_GROUP_OPS];
        for (dst, &(inode, offset, data)) in wire_ops.iter_mut().zip(ops) {
            *dst = WriteSlice {
                inode,
                offset,
                data,
                precondition: preconditions.get(&inode),
            };
        }
        self.port
            .write_group_slices(&wire_ops[..self.len])
            .map_err(|failure| match failure {
                PortWriteGroupError::Rejected { inode, error } => WriteGroupError::Rejected {
                    inode,
                    error: map_files_error(error),
                },
                PortWriteGroupError::Failed { error } => {
                    WriteGroupError::Failed(map_files_error(error))
                }
            })
    }
}

impl FileSystem for RemoteExport {
    fn export_id(&self) -> [u8; 16] {
        self.info.export_id
    }

    fn root(&self) -> u64 {
        self.info.root
    }

    fn getattr(&self, inode: u64) -> Result<Attributes> {
        self.port
            .getattr(inode)
            .map(map_attrs)
            .map_err(map_files_error)
    }

    fn lookup(&self, directory: u64, name: &str) -> Result<u64> {
        self.port.lookup(directory, name).map_err(map_files_error)
    }

    fn parent(&self, inode: u64) -> Result<u64> {
        self.port.parent(inode).map_err(map_files_error)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirectoryPage> {
        self.port
            .readdir(directory, after_cookie, limit.min(MAX_DIR_PAGE_LIMIT))
            .map(|page| DirectoryPage {
                entries: page
                    .entries
                    .into_iter()
                    .map(|entry| DirectoryEntry {
                        cookie: entry.cookie,
                        name: entry.name,
                        inode: entry.inode,
                    })
                    .collect(),
                eof: page.eof,
            })
            .map_err(map_files_error)
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: Kind,
        attributes: &SetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> Result<u64> {
        self.port
            .create(
                directory,
                name,
                map_kind_to_port(kind),
                &map_set_attrs(attributes),
                exclusive_verifier,
            )
            .map_err(map_files_error)
    }

    fn remove(&self, directory: u64, name: &str) -> Result<()> {
        self.port.remove(directory, name).map_err(map_files_error)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> Result<()> {
        self.port
            .rename(source_directory, source, target_directory, target)
            .map_err(map_files_error)
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize> {
        self.port
            .read(inode, offset, output)
            .map_err(map_files_error)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize> {
        self.port
            .write(inode, offset, input)
            .map_err(map_files_error)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        self.port
            .write_checked(inode, generation, change, offset, input)
            .map_err(map_files_error)
    }

    fn write_pair(
        &self,
        inode: u64,
        first_offset: u64,
        first: &[u8],
        second_offset: u64,
        second: &[u8],
    ) -> Option<Result<[usize; 2]>> {
        let ops = [
            WriteSlice {
                inode,
                offset: first_offset,
                data: first,
                precondition: None,
            },
            WriteSlice {
                inode,
                offset: second_offset,
                data: second,
                precondition: None,
            },
        ];
        Some(
            self.port
                .write_group_slices(&ops)
                .map_err(|err| map_files_error(err.into_error()))
                .and_then(|counts| {
                    counts
                        .try_into()
                        .map_err(|_| NfsError(crate::wire::SERVERFAULT))
                }),
        )
    }

    fn write_batch_limit(&self, _inode: u64) -> Option<Result<usize>> {
        self.info
            .write_batch_limit
            .map(|limit| Ok(limit.min(MAX_WRITE_GROUP_OPS)))
    }

    fn write_batch(&self, inode: u64, writes: &[(u64, &[u8])]) -> Option<Result<Vec<usize>>> {
        if writes.is_empty() || writes.len() > MAX_WRITE_GROUP_OPS {
            return None;
        }
        let mut ops = [WriteSlice {
            inode: 0,
            offset: 0,
            data: &[],
            precondition: None,
        }; MAX_WRITE_GROUP_OPS];
        for (dst, &(offset, data)) in ops.iter_mut().zip(writes) {
            *dst = WriteSlice {
                inode,
                offset,
                data,
                precondition: None,
            };
        }
        Some(
            self.port
                .write_group_slices(&ops[..writes.len()])
                .map_err(|err| map_files_error(err.into_error())),
        )
    }

    fn prepare_write_batch<'a>(
        &self,
        inode: u64,
        writes: &[(u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        if writes.is_empty() || writes.len() > MAX_WRITE_GROUP_OPS {
            return None;
        }
        let mut ops = [(0, 0, &[][..]); MAX_WRITE_GROUP_OPS];
        for (dst, &(offset, data)) in ops.iter_mut().zip(writes) {
            *dst = (inode, offset, data);
        }
        Some(Ok(Box::new(RemotePreparedWriteGroup {
            port: self.port.clone(),
            ops,
            len: writes.len(),
        }) as Box<dyn PreparedWriteBatch + 'a>))
    }

    fn can_group_writes(&self, _first: u64, _second: u64) -> bool {
        self.info.write_batch_limit.is_some()
    }

    fn prepare_write_group<'a>(
        &self,
        writes: &[(u64, u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        if writes.is_empty() || writes.len() > MAX_WRITE_GROUP_OPS {
            return None;
        }
        let mut ops = [(0, 0, &[][..]); MAX_WRITE_GROUP_OPS];
        ops[..writes.len()].copy_from_slice(writes);
        Some(Ok(Box::new(RemotePreparedWriteGroup {
            port: self.port.clone(),
            ops,
            len: writes.len(),
        }) as Box<dyn PreparedWriteBatch + 'a>))
    }

    fn setattr(&self, inode: u64, attributes: &SetAttributes) -> Result<()> {
        self.port
            .setattr(inode, &map_set_attrs(attributes))
            .map_err(map_files_error)
    }

    fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        self.port
            .commit(inode, offset, count)
            .map_err(map_files_error)
    }

    fn readlink(&self, inode: u64) -> Result<String> {
        self.port.readlink(inode).map_err(map_files_error)
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()> {
        self.port
            .link(inode, directory, name)
            .map_err(map_files_error)
    }

    fn open(&self, inode: u64) -> Result<()> {
        self.port.open(inode).map_err(map_files_error)
    }

    fn close(&self, inode: u64) -> Result<()> {
        self.port.close(inode).map_err(map_files_error)
    }
}

/// Factory creating or selecting a [`FilesPort`] for a catalog share's [`DatasetId`].
pub type RemoteFilesFactory = dyn Fn(DatasetId) -> model::Result<Arc<dyn FilesPort>> + Send + Sync;

/// Multi-share `MountRouter` backed remotely by `Directory` (`/v1/catalog`) and `FilesPort` (`/v1/files*`).
pub struct RemoteMountRouter {
    export_id: [u8; 16],
    directory: Arc<dyn Directory>,
    root_export: Option<Arc<RemoteExport>>,
    open_files: Arc<RemoteFilesFactory>,
    exports: Mutex<BTreeMap<u64, Arc<RemoteExport>>>,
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
            exports: Mutex::new(BTreeMap::new()),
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
        if let Some(cached) = self
            .exports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&dataset.0)
            .cloned()
        {
            return Ok(cached);
        }
        let port = (self.open_files)(dataset).map_err(map_model_error)?;
        let export = Arc::new(RemoteExport::new(port)?);
        let mut cache = self.exports.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MAX_CACHED_EXPORTS {
            cache.clear();
        }
        Ok(cache
            .entry(dataset.0)
            .or_insert_with(|| export.clone())
            .clone())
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
    use contracts::files::{
        DirEntry, DirPage, EntryCondition, FileProperty, FilesResult, PropertyChange,
        TreeEditRequest, WriteOp,
    };
    use std::{
        io::Read,
        sync::atomic::{AtomicBool, AtomicU64, Ordering},
    };

    struct MemFilesPort {
        info: FilesExportInfo,
        files: Mutex<BTreeMap<u64, (FileAttributes, Vec<u8>)>>,
        entries: Mutex<BTreeMap<(u64, String), u64>>,
        next_inode: AtomicU64,
    }

    impl MemFilesPort {
        fn new(dataset: u64, export_byte: u8) -> Self {
            let mut files = BTreeMap::new();
            files.insert(
                1,
                (
                    FileAttributes {
                        inode: 1,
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
                    },
                    Vec::new(),
                ),
            );
            Self {
                info: FilesExportInfo {
                    export_id: [export_byte; 16],
                    root: 1,
                    dataset,
                    write_batch_limit: Some(8),
                },
                files: Mutex::new(files),
                entries: Mutex::new(BTreeMap::new()),
                next_inode: AtomicU64::new(2),
            }
        }
    }

    impl FilesPort for MemFilesPort {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            Ok(self.info)
        }
        fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
            self.files
                .lock()
                .unwrap()
                .get(&inode)
                .map(|(a, _)| a.clone())
                .ok_or(FilesError::NotFound)
        }
        fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
            self.entries
                .lock()
                .unwrap()
                .get(&(directory, name.to_owned()))
                .copied()
                .ok_or(FilesError::NotFound)
        }
        fn parent(&self, _inode: u64) -> FilesResult<u64> {
            Ok(1)
        }
        fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
            let map = self.entries.lock().unwrap();
            let mut entries = Vec::new();
            for ((dir, name), &inode) in map.iter() {
                if *dir == directory && inode > after_cookie {
                    entries.push(DirEntry {
                        cookie: inode,
                        name: name.clone(),
                        inode,
                    });
                    if entries.len() == limit {
                        return Ok(DirPage {
                            entries,
                            eof: false,
                        });
                    }
                }
            }
            Ok(DirPage { entries, eof: true })
        }
        fn readdir_names(
            &self,
            directory: u64,
            after_name: Option<&str>,
            limit: usize,
        ) -> FilesResult<DirPage> {
            let map = self.entries.lock().unwrap();
            let mut entries = Vec::new();
            for ((dir, name), &inode) in map.iter() {
                if *dir == directory && after_name.is_none_or(|a| name.as_str() > a) {
                    entries.push(DirEntry {
                        cookie: inode,
                        name: name.clone(),
                        inode,
                    });
                    if entries.len() == limit {
                        return Ok(DirPage {
                            entries,
                            eof: false,
                        });
                    }
                }
            }
            Ok(DirPage { entries, eof: true })
        }
        fn create(
            &self,
            directory: u64,
            name: &str,
            kind: FileKind,
            attributes: &FileSetAttributes,
            exclusive_verifier: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            let mut entries = self.entries.lock().unwrap();
            if entries.contains_key(&(directory, name.to_owned())) {
                return Err(FilesError::Exists);
            }
            let inode = self.next_inode.fetch_add(1, Ordering::Relaxed);
            entries.insert((directory, name.to_owned()), inode);
            self.files.lock().unwrap().insert(
                inode,
                (
                    FileAttributes {
                        inode,
                        generation: 1,
                        kind,
                        size: 0,
                        mode: attributes.mode.unwrap_or(0o644),
                        uid: attributes.uid.unwrap_or(0),
                        gid: attributes.gid.unwrap_or(0),
                        nlink: 1,
                        change: 1,
                        atime: FileTime::default(),
                        mtime: FileTime::default(),
                        ctime: FileTime::default(),
                        exclusive_verifier,
                    },
                    Vec::new(),
                ),
            );
            Ok(inode)
        }
        fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
            let inode = self
                .entries
                .lock()
                .unwrap()
                .remove(&(directory, name.to_owned()))
                .ok_or(FilesError::NotFound)?;
            self.files.lock().unwrap().remove(&inode);
            Ok(())
        }
        fn remove_checked(&self, d: u64, n: &str, _: EntryCondition) -> FilesResult<()> {
            self.remove(d, n)
        }
        fn rename(&self, sd: u64, s: &str, td: u64, t: &str) -> FilesResult<()> {
            let mut entries = self.entries.lock().unwrap();
            let inode = entries
                .remove(&(sd, s.to_owned()))
                .ok_or(FilesError::NotFound)?;
            entries.insert((td, t.to_owned()), inode);
            Ok(())
        }
        fn rename_checked(
            &self,
            sd: u64,
            s: &str,
            td: u64,
            t: &str,
            _: EntryCondition,
            _: EntryCondition,
        ) -> FilesResult<()> {
            self.rename(sd, s, td, t)
        }
        fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
            let mut files = self.files.lock().unwrap();
            let (attrs, data) = files.get_mut(&inode).ok_or(FilesError::NotFound)?;
            if let Some(size) = attributes.size {
                data.resize(size as usize, 0);
                attrs.size = size;
            }
            if let Some(mode) = attributes.mode {
                attrs.mode = mode;
            }
            attrs.change += 1;
            Ok(())
        }
        fn commit(&self, inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
            self.getattr(inode)?;
            Ok(())
        }
        fn readlink(&self, _inode: u64) -> FilesResult<String> {
            Err(FilesError::invalid("not a symlink"))
        }
        fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
            self.entries
                .lock()
                .unwrap()
                .insert((directory, name.to_owned()), inode);
            Ok(())
        }
        fn open(&self, inode: u64) -> FilesResult<()> {
            self.getattr(inode)?;
            Ok(())
        }
        fn close(&self, inode: u64) -> FilesResult<()> {
            self.getattr(inode)?;
            Ok(())
        }
        fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
            let files = self.files.lock().unwrap();
            let (_, data) = files.get(&inode).ok_or(FilesError::NotFound)?;
            let start = (offset as usize).min(data.len());
            let n = (data.len() - start).min(output.len());
            output[..n].copy_from_slice(&data[start..start + n]);
            Ok(n)
        }
        fn read_version(
            &self,
            inode: u64,
            generation: u64,
            change: u64,
            offset: u64,
            output: &mut [u8],
        ) -> FilesResult<usize> {
            let attrs = self.getattr(inode)?;
            if attrs.generation != generation || attrs.change != change {
                return Err(FilesError::Stale);
            }
            self.read(inode, offset, output)
        }
        fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
            let mut files = self.files.lock().unwrap();
            let (attrs, data) = files.get_mut(&inode).ok_or(FilesError::NotFound)?;
            let end = offset as usize + input.len();
            if data.len() < end {
                data.resize(end, 0);
            }
            data[offset as usize..end].copy_from_slice(input);
            attrs.size = data.len() as u64;
            attrs.change += 1;
            Ok(input.len())
        }
        fn write_checked(
            &self,
            inode: u64,
            generation: u64,
            _change: u64,
            offset: u64,
            input: &[u8],
        ) -> FilesResult<usize> {
            let attrs = self.getattr(inode)?;
            if attrs.generation != generation {
                return Err(FilesError::Stale);
            }
            self.write(inode, offset, input)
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
            Err(FilesError::invalid("unused in unit test"))
        }
        fn write_group(
            &self,
            ops: &[WriteOp],
        ) -> std::result::Result<Vec<usize>, PortWriteGroupError> {
            for op in ops {
                let attrs =
                    self.getattr(op.inode)
                        .map_err(|error| PortWriteGroupError::Rejected {
                            inode: op.inode,
                            error,
                        })?;
                if let Some(pre) = &op.precondition {
                    pre.check(&attrs)
                        .map_err(|error| PortWriteGroupError::Rejected {
                            inode: op.inode,
                            error,
                        })?;
                }
            }
            let mut counts = Vec::with_capacity(ops.len());
            for op in ops {
                let n = self
                    .write(op.inode, op.offset, &op.data)
                    .map_err(|error| PortWriteGroupError::Failed { error })?;
                counts.push(n);
            }
            Ok(counts)
        }
        fn properties_get(&self, _inode: u64) -> FilesResult<Vec<FileProperty>> {
            Ok(Vec::new())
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
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(1)
        }
        fn tree_edit(&self, _r: &TreeEditRequest, _c: &AtomicBool) -> FilesResult<FileAttributes> {
            Err(FilesError::invalid("unused"))
        }
        fn metadata_for_version(
            &self,
            _i: u64,
            _g: u64,
            _c: u64,
        ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
            Ok((None, Vec::new()))
        }
    }

    struct StaticDir(Vec<Container>);
    impl Directory for StaticDir {
        fn containers(&self, kind: ContainerKind) -> model::Result<Vec<Container>> {
            Ok(self.0.iter().filter(|c| c.kind == kind).cloned().collect())
        }
        fn create(&self, _: contracts::containers::Create) -> model::Result<Container> {
            Err(model::Error::InvalidArgument("read-only test directory"))
        }
        fn delete(&self, _: ContainerKind, _: &str, _: u64) -> model::Result<()> {
            Err(model::Error::InvalidArgument("read-only test directory"))
        }
        fn enter(&self, _: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
            Ok(Box::new(()))
        }
    }

    #[test]
    fn remote_export_and_mount_router_roundtrip_and_enforce_readonly() {
        let rw_port = Arc::new(MemFilesPort::new(10, 0xaa));
        let ro_port = Arc::new(MemFilesPort::new(11, 0xbb));
        let dir = Arc::new(StaticDir(vec![
            Container {
                kind: ContainerKind::Share,
                name: "data".into(),
                id: "data".into(),
                dataset: 10,
                revision: 2,
                slot: 1,
                read_only: false,
            },
            Container {
                kind: ContainerKind::Share,
                name: "readonly".into(),
                id: "readonly".into(),
                dataset: 11,
                revision: 3,
                slot: 2,
                read_only: true,
            },
        ]));
        let rw_clone = rw_port.clone();
        let ro_clone = ro_port.clone();
        let routed = RemoteMountRouter::into_routed(
            [0x11; 16],
            dir,
            None,
            Arc::new(move |ds| match ds.0 {
                10 => Ok(rw_clone.clone() as Arc<dyn FilesPort>),
                11 => Ok(ro_clone.clone() as Arc<dyn FilesPort>),
                _ => Err(model::Error::NotFound),
            }),
        )
        .unwrap();

        let root_page = routed.readdir(EXPORT_ROOT, 0, 16).unwrap();
        assert_eq!(root_page.entries.len(), 2);
        assert!(root_page.eof);

        let data_dir = routed.lookup(EXPORT_ROOT, "data").unwrap();
        let ro_dir = routed.lookup(EXPORT_ROOT, "readonly").unwrap();

        // Read-only share rejects creates with NFS4ERR_ROFS.
        assert_eq!(
            routed
                .create(
                    ro_dir,
                    "blocked",
                    Kind::File,
                    &SetAttributes::default(),
                    None
                )
                .unwrap_err(),
            NfsError(ROFS)
        );

        // Read-write share creates, writes (including prepared write group), reads, and commits.
        let file = routed
            .create(
                data_dir,
                "hello.txt",
                Kind::File,
                &SetAttributes::default(),
                None,
            )
            .unwrap();
        let prepared = routed
            .prepare_write_batch(file, &[(0, b"hello "), (6, b"remote!")])
            .unwrap()
            .unwrap();
        assert_eq!(prepared.publish(&|_| Ok(())).unwrap(), vec![6, 7]);
        routed.commit(file, 0, 13).unwrap();
        let mut buf = [0u8; 32];
        let n = routed.read(file, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello remote!");
    }

    #[test]
    fn remote_export_write_paths_stream_zero_copy_slices() {
        #[derive(Default)]
        struct RecordedSlice {
            inode: u64,
            offset: u64,
            ptr: usize,
            len: usize,
            expected_generation: Option<u64>,
        }

        struct ZeroCopySpyPort {
            inner: MemFilesPort,
            slice_calls: Mutex<Vec<Vec<RecordedSlice>>>,
            write_group_calls: AtomicU64,
        }

        impl ZeroCopySpyPort {
            fn new() -> Self {
                Self {
                    inner: MemFilesPort::new(20, 0xcc),
                    slice_calls: Mutex::new(Vec::new()),
                    write_group_calls: AtomicU64::new(0),
                }
            }
        }

        impl FilesPort for ZeroCopySpyPort {
            fn export_info(&self) -> FilesResult<FilesExportInfo> {
                self.inner.export_info()
            }
            fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
                self.inner.getattr(inode)
            }
            fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
                self.inner.lookup(directory, name)
            }
            fn parent(&self, inode: u64) -> FilesResult<u64> {
                self.inner.parent(inode)
            }
            fn readdir(
                &self,
                directory: u64,
                after_cookie: u64,
                limit: usize,
            ) -> FilesResult<DirPage> {
                self.inner.readdir(directory, after_cookie, limit)
            }
            fn readdir_names(
                &self,
                directory: u64,
                after_name: Option<&str>,
                limit: usize,
            ) -> FilesResult<DirPage> {
                self.inner.readdir_names(directory, after_name, limit)
            }
            fn create(
                &self,
                directory: u64,
                name: &str,
                kind: FileKind,
                attributes: &FileSetAttributes,
                exclusive_verifier: Option<[u8; 8]>,
            ) -> FilesResult<u64> {
                self.inner
                    .create(directory, name, kind, attributes, exclusive_verifier)
            }
            fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
                self.inner.remove(directory, name)
            }
            fn remove_checked(&self, d: u64, n: &str, c: EntryCondition) -> FilesResult<()> {
                self.inner.remove_checked(d, n, c)
            }
            fn rename(&self, sd: u64, s: &str, td: u64, t: &str) -> FilesResult<()> {
                self.inner.rename(sd, s, td, t)
            }
            fn rename_checked(
                &self,
                sd: u64,
                s: &str,
                td: u64,
                t: &str,
                sc: EntryCondition,
                tc: EntryCondition,
            ) -> FilesResult<()> {
                self.inner.rename_checked(sd, s, td, t, sc, tc)
            }
            fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
                self.inner.setattr(inode, attributes)
            }
            fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
                self.inner.commit(inode, offset, count)
            }
            fn readlink(&self, inode: u64) -> FilesResult<String> {
                self.inner.readlink(inode)
            }
            fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
                self.inner.link(inode, directory, name)
            }
            fn open(&self, inode: u64) -> FilesResult<()> {
                self.inner.open(inode)
            }
            fn close(&self, inode: u64) -> FilesResult<()> {
                self.inner.close(inode)
            }
            fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
                self.inner.read(inode, offset, output)
            }
            fn read_version(
                &self,
                inode: u64,
                generation: u64,
                change: u64,
                offset: u64,
                output: &mut [u8],
            ) -> FilesResult<usize> {
                self.inner
                    .read_version(inode, generation, change, offset, output)
            }
            fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
                self.inner.write(inode, offset, input)
            }
            fn write_checked(
                &self,
                inode: u64,
                generation: u64,
                change: u64,
                offset: u64,
                input: &[u8],
            ) -> FilesResult<usize> {
                self.inner
                    .write_checked(inode, generation, change, offset, input)
            }
            fn replace_file(
                &self,
                p: u64,
                n: &str,
                c: EntryCondition,
                m: &[u8],
                props: Option<&[FileProperty]>,
                input: &mut dyn Read,
            ) -> FilesResult<FileAttributes> {
                self.inner.replace_file(p, n, c, m, props, input)
            }
            fn write_group(
                &self,
                ops: &[WriteOp],
            ) -> std::result::Result<Vec<usize>, PortWriteGroupError> {
                self.write_group_calls.fetch_add(1, Ordering::Relaxed);
                self.inner.write_group(ops)
            }
            fn write_group_slices(
                &self,
                ops: &[WriteSlice<'_>],
            ) -> std::result::Result<Vec<usize>, PortWriteGroupError> {
                self.slice_calls.lock().unwrap().push(
                    ops.iter()
                        .map(|op| RecordedSlice {
                            inode: op.inode,
                            offset: op.offset,
                            ptr: op.data.as_ptr() as usize,
                            len: op.data.len(),
                            expected_generation: op
                                .precondition
                                .and_then(|pre| pre.expected_generation),
                        })
                        .collect(),
                );
                let owned: Vec<WriteOp> = ops
                    .iter()
                    .map(|op| WriteOp {
                        inode: op.inode,
                        offset: op.offset,
                        data: op.data.to_vec(),
                        precondition: op.precondition.cloned(),
                    })
                    .collect();
                self.inner.write_group(&owned)
            }
            fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
                self.inner.properties_get(inode)
            }
            fn properties_patch(
                &self,
                p: u64,
                n: &str,
                c: EntryCondition,
                ch: &[PropertyChange],
            ) -> FilesResult<FileAttributes> {
                self.inner.properties_patch(p, n, c, ch)
            }
            fn tree_epoch(&self) -> FilesResult<u64> {
                self.inner.tree_epoch()
            }
            fn tree_edit(
                &self,
                r: &TreeEditRequest,
                c: &AtomicBool,
            ) -> FilesResult<FileAttributes> {
                self.inner.tree_edit(r, c)
            }
            fn metadata_for_version(
                &self,
                i: u64,
                g: u64,
                c: u64,
            ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
                self.inner.metadata_for_version(i, g, c)
            }
        }

        let spy = Arc::new(ZeroCopySpyPort::new());
        let export = RemoteExport::new(spy.clone()).unwrap();
        let file_a = export
            .create(1, "a", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        let file_b = export
            .create(1, "b", Kind::File, &SetAttributes::default(), None)
            .unwrap();

        let p0 = b"pair-first";
        let p1 = b"pair-second";
        assert_eq!(
            export.write_pair(file_a, 0, p0, 10, p1).unwrap().unwrap(),
            [p0.len(), p1.len()]
        );

        let b0 = b"batch-0";
        let b1 = b"batch-1";
        let b2 = b"batch-2";
        assert_eq!(
            export
                .write_batch(file_a, &[(21, b0), (28, b1), (35, b2)])
                .unwrap()
                .unwrap(),
            vec![b0.len(), b1.len(), b2.len()]
        );

        let pb0 = b"prep-batch-0";
        let pb1 = b"prep-batch-1";
        let prepared_batch = export
            .prepare_write_batch(file_a, &[(42, pb0), (54, pb1)])
            .unwrap()
            .unwrap();
        assert_eq!(
            prepared_batch.publish(&|_| Ok(())).unwrap(),
            vec![pb0.len(), pb1.len()]
        );

        let pg0 = b"prep-group-a";
        let pg1 = b"prep-group-b";
        let prepared_group = export
            .prepare_write_group(&[(file_a, 66, pg0), (file_b, 0, pg1)])
            .unwrap()
            .unwrap();
        assert_eq!(
            prepared_group.publish_group(&|_| Ok(())).unwrap(),
            vec![pg0.len(), pg1.len()]
        );

        assert_eq!(spy.write_group_calls.load(Ordering::Relaxed), 0);
        let calls = spy.slice_calls.lock().unwrap();
        assert_eq!(calls.len(), 4);

        // Every write path preserved the exact caller buffer address, offset, and length without copying.
        assert_eq!(
            (calls[0][0].offset, calls[0][0].ptr, calls[0][0].len),
            (0, p0.as_ptr() as usize, p0.len())
        );
        assert_eq!(
            (calls[0][1].offset, calls[0][1].ptr, calls[0][1].len),
            (10, p1.as_ptr() as usize, p1.len())
        );
        assert_eq!(
            (calls[1][0].offset, calls[1][0].ptr, calls[1][0].len),
            (21, b0.as_ptr() as usize, b0.len())
        );
        assert_eq!(
            (calls[1][1].offset, calls[1][1].ptr, calls[1][1].len),
            (28, b1.as_ptr() as usize, b1.len())
        );
        assert_eq!(
            (calls[1][2].offset, calls[1][2].ptr, calls[1][2].len),
            (35, b2.as_ptr() as usize, b2.len())
        );
        assert_eq!(
            (
                calls[2][0].offset,
                calls[2][0].ptr,
                calls[2][0].len,
                calls[2][0].expected_generation
            ),
            (42, pb0.as_ptr() as usize, pb0.len(), Some(1))
        );
        assert_eq!(
            (
                calls[2][1].offset,
                calls[2][1].ptr,
                calls[2][1].len,
                calls[2][1].expected_generation
            ),
            (54, pb1.as_ptr() as usize, pb1.len(), Some(1))
        );
        assert_eq!(
            (
                calls[3][0].inode,
                calls[3][0].offset,
                calls[3][0].ptr,
                calls[3][0].len,
                calls[3][0].expected_generation
            ),
            (file_a, 66, pg0.as_ptr() as usize, pg0.len(), Some(1))
        );
        assert_eq!(
            (
                calls[3][1].inode,
                calls[3][1].offset,
                calls[3][1].ptr,
                calls[3][1].len,
                calls[3][1].expected_generation
            ),
            (file_b, 0, pg1.as_ptr() as usize, pg1.len(), Some(1))
        );
    }
}
