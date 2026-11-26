//! Pure domain contracts for remote and local filesystem operations (`FilesPort`).
//!
//! Transport- and storage-agnostic POD types and trait shared by `gamja-agent`
//! (backed locally by `pool::Files`), `transport::FilesClient`, `crates/nfs`,
//! `crates/webdav`, and `gamja-console`.

pub use crate::FileProperty;
use model::{DatasetId, Error};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    io::{Read, Write},
    sync::{Arc, atomic::AtomicBool},
};

/// Maximum entries requested or returned in one bounded directory listing page.
pub const MAX_DIR_PAGE_LIMIT: usize = 128;

/// Maximum atomic writes submitted in one `write_group` request.
pub const MAX_WRITE_GROUP_OPS: usize = 16;

/// Maximum property mutations submitted in one `properties_patch` request.
pub const MAX_PROPERTY_CHANGES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Directory,
    Symlink,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTime {
    pub seconds: i64,
    pub nanos: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileAttributes {
    pub inode: u64,
    /// Strictly changes before an inode number is reused and survives restarts.
    pub generation: u64,
    pub kind: FileKind,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    /// Monotonic change counter for data, directory entries, and attributes.
    pub change: u64,
    pub atime: FileTime,
    pub mtime: FileTime,
    pub ctime: FileTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_verifier: Option<[u8; 8]>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSetAttributes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atime: Option<FileTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<FileTime>,
    #[serde(default)]
    pub atime_now: bool,
    #[serde(default)]
    pub mtime_now: bool,
    /// Only valid when creating `FileKind::Symlink`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirEntry {
    pub cookie: u64,
    pub name: String,
    pub inode: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirPage {
    pub entries: Vec<DirEntry>,
    pub eof: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesExportInfo {
    pub export_id: [u8; 16],
    pub root: u64,
    pub dataset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_batch_limit: Option<usize>,
}

impl FilesExportInfo {
    pub const fn dataset_id(&self) -> DatasetId {
        DatasetId(self.dataset)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EntryCondition {
    Any,
    Missing,
    Version {
        inode: u64,
        generation: u64,
        change: u64,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WritePrecondition {
    /// Expected inode generation (`FilesError::Stale` on mismatch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Require target inode to be a regular file (`IsDirectory` / `Invalid`).
    #[serde(default)]
    pub require_regular_file: bool,
    /// Optional POSIX caller identity verified for write permission (`mode` write bit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caller_gids: Vec<u32>,
}

impl WritePrecondition {
    /// Pure check against authoritative `FileAttributes` under the owner's publication guard.
    pub fn check(&self, attrs: &FileAttributes) -> FilesResult<()> {
        if let Some(expected) = self.expected_generation
            && attrs.generation != expected
        {
            return Err(FilesError::Stale);
        }
        if self.require_regular_file {
            match attrs.kind {
                FileKind::File => {}
                FileKind::Directory => return Err(FilesError::IsDirectory),
                FileKind::Symlink => {
                    return Err(FilesError::Invalid {
                        message: "target is not a regular file".into(),
                    });
                }
            }
        }
        if let Some(uid) = self.caller_uid
            && uid != 0
        {
            let shift = if uid == attrs.uid {
                6
            } else if self.caller_gids.contains(&attrs.gid) {
                3
            } else {
                0
            };
            if ((attrs.mode >> shift) & 2) != 2 {
                return Err(FilesError::Access);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteOp {
    pub inode: u64,
    pub offset: u64,
    pub data: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precondition: Option<WritePrecondition>,
}

/// Borrowed zero-copy write item for [`FilesPort::write_group_slices`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteSlice<'a> {
    pub inode: u64,
    pub offset: u64,
    pub data: &'a [u8],
    pub precondition: Option<&'a WritePrecondition>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyChange {
    pub set: bool,
    pub property: FileProperty,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeEntrySpec {
    pub parent: u64,
    pub name: String,
    pub condition: EntryCondition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeEditKind {
    CopyTree,
    CopyDirectoryProperties,
    MoveTree,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeEditRequest {
    pub kind: TreeEditKind,
    pub source: TreeEntrySpec,
    pub target: TreeEntrySpec,
    pub epoch: u64,
    pub recursive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case", deny_unknown_fields)]
pub enum FilesError {
    NotFound,
    Exists,
    NotDirectory,
    IsDirectory,
    NotEmpty,
    Invalid { message: String },
    Stale,
    Permission,
    Access,
    ReadOnly,
    NoSpace,
    Resource { message: String },
    Conflict { message: String },
    Io { message: String },
}

impl FilesError {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid {
            message: message.into(),
        }
    }

    pub fn resource(message: impl Into<String>) -> Self {
        Self::Resource {
            message: message.into(),
        }
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict {
            message: message.into(),
        }
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::Io {
            message: message.into(),
        }
    }

    pub fn into_model_error(self) -> Error {
        match self {
            Self::NotFound | Self::Stale => Error::NotFound,
            Self::Exists => Error::Conflict("file or directory already exists".into()),
            Self::NotEmpty => Error::Conflict("directory is not empty".into()),
            Self::Conflict { message } => Error::Conflict(message),
            Self::NotDirectory => Error::InvalidArgument("not a directory"),
            Self::IsDirectory => Error::InvalidArgument("is a directory"),
            Self::Invalid { .. } => Error::InvalidArgument("invalid file operation"),
            Self::Permission | Self::Access | Self::ReadOnly => Error::Unauthorized,
            Self::NoSpace => Error::Io(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "no space left",
            )),
            Self::Resource { message } => Error::ResourceExhausted(message),
            Self::Io { message } => Error::Io(std::io::Error::other(message)),
        }
    }
}

impl fmt::Display for FilesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("not found"),
            Self::Exists => f.write_str("already exists"),
            Self::NotDirectory => f.write_str("not a directory"),
            Self::IsDirectory => f.write_str("is a directory"),
            Self::NotEmpty => f.write_str("directory not empty"),
            Self::Invalid { message } => write!(f, "invalid file operation: {message}"),
            Self::Stale => f.write_str("stale file handle"),
            Self::Permission => f.write_str("permission denied"),
            Self::Access => f.write_str("access denied"),
            Self::ReadOnly => f.write_str("read-only filesystem"),
            Self::NoSpace => f.write_str("no space left"),
            Self::Resource { message } => write!(f, "resource exhausted: {message}"),
            Self::Conflict { message } => write!(f, "conflict: {message}"),
            Self::Io { message } => write!(f, "I/O error: {message}"),
        }
    }
}

impl std::error::Error for FilesError {}

impl From<Error> for FilesError {
    fn from(error: Error) -> Self {
        match error {
            Error::Unauthorized => Self::Permission,
            Error::InvalidArgument(message) => Self::Invalid {
                message: message.into(),
            },
            Error::NotFound => Self::NotFound,
            Error::Conflict(message) => Self::Conflict { message },
            Error::ResourceExhausted(message) => Self::Resource { message },
            Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::StorageFull => Self::NoSpace,
            Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied => {
                Self::Access
            }
            other => Self::Io {
                message: other.to_string(),
            },
        }
    }
}

impl From<std::io::Error> for FilesError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::StorageFull => Self::NoSpace,
            std::io::ErrorKind::PermissionDenied => Self::Access,
            _ => Self::Io {
                message: error.to_string(),
            },
        }
    }
}

pub type FilesResult<T> = std::result::Result<T, FilesError>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WriteGroupError {
    /// The named inode failed validation before publication; zero writes were published.
    Rejected { inode: u64, error: FilesError },
    /// Publication may have reached stable storage; callers must never retry as single writes.
    Failed { error: FilesError },
}

impl WriteGroupError {
    pub fn into_error(self) -> FilesError {
        match self {
            Self::Rejected { error, .. } | Self::Failed { error } => error,
        }
    }
}

impl fmt::Display for WriteGroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { inode, error } => {
                write!(f, "write group rejected on inode {inode}: {error}")
            }
            Self::Failed { error } => write!(f, "write group failed: {error}"),
        }
    }
}

impl std::error::Error for WriteGroupError {}

/// Synchronous filesystem port shared across local `pool::Files` and remote `/v1/files*` RPC.
///
/// All mutating calls must be durable before returning `Ok`. No DB transactions or host
/// filesystem paths cross this boundary.
pub trait FilesPort: Send + Sync {
    fn export_info(&self) -> FilesResult<FilesExportInfo>;
    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes>;
    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64>;
    fn parent(&self, inode: u64) -> FilesResult<u64>;
    /// Cookies are nonzero and stable for an unchanged directory; bounded by `limit`.
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage>;
    /// Lexicographic directory listing for WebDAV / Console pagination.
    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage>;
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64>;
    fn remove(&self, directory: u64, name: &str) -> FilesResult<()>;
    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()>;
    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()>;
    fn rename_checked(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
        source_condition: EntryCondition,
        target_condition: EntryCondition,
    ) -> FilesResult<()>;
    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()>;
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()>;
    fn readlink(&self, inode: u64) -> FilesResult<String>;
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()>;
    fn open(&self, inode: u64) -> FilesResult<()>;
    fn close(&self, inode: u64) -> FilesResult<()>;
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize>;
    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize>;
    /// Stream up to `length` bytes starting at `offset` into `output` in bounded 64 KiB chunks.
    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        let mut buf = vec![0u8; 64 * 1024];
        let mut copied = 0u64;
        while copied < length {
            let want = (length - copied).min(buf.len() as u64) as usize;
            let pos = offset
                .checked_add(copied)
                .ok_or_else(|| FilesError::invalid("read stream offset overflow"))?;
            let read = match version {
                Some((generation, change)) => {
                    self.read_version(inode, generation, change, pos, &mut buf[..want])?
                }
                None => self.read(inode, pos, &mut buf[..want])?,
            };
            if read == 0 {
                break;
            }
            output.write_all(&buf[..read])?;
            copied += read as u64;
        }
        Ok(copied)
    }
    /// FILE_SYNC4 semantics: data and metadata are durable on success.
    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize>;
    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize>;
    /// Atomic streaming file creation or conditional replacement (Console / WebDAV).
    fn replace_file(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        application_metadata: &[u8],
        properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes>;
    /// Atomic FILE_SYNC4 multi-write batch with per-inode precondition verification.
    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError>;
    /// Borrowed zero-copy variant of [`FilesPort::write_group`].
    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let owned: Vec<WriteOp> = ops
            .iter()
            .map(|op| WriteOp {
                inode: op.inode,
                offset: op.offset,
                data: op.data.to_vec(),
                precondition: op.precondition.cloned(),
            })
            .collect();
        self.write_group(&owned)
    }
    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>>;
    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes>;
    fn tree_epoch(&self) -> FilesResult<u64>;
    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes>;
    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)>;
}

impl<T: FilesPort + ?Sized> FilesPort for Arc<T> {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        (**self).export_info()
    }
    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        (**self).getattr(inode)
    }
    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        (**self).lookup(directory, name)
    }
    fn parent(&self, inode: u64) -> FilesResult<u64> {
        (**self).parent(inode)
    }
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        (**self).readdir(directory, after_cookie, limit)
    }
    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        (**self).readdir_names(directory, after_name, limit)
    }
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        (**self).create(directory, name, kind, attributes, exclusive_verifier)
    }
    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        (**self).remove(directory, name)
    }
    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        (**self).remove_checked(directory, name, condition)
    }
    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        (**self).rename(source_directory, source, target_directory, target)
    }
    fn rename_checked(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
        source_condition: EntryCondition,
        target_condition: EntryCondition,
    ) -> FilesResult<()> {
        (**self).rename_checked(
            source_directory,
            source,
            target_directory,
            target,
            source_condition,
            target_condition,
        )
    }
    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        (**self).setattr(inode, attributes)
    }
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
        (**self).commit(inode, offset, count)
    }
    fn readlink(&self, inode: u64) -> FilesResult<String> {
        (**self).readlink(inode)
    }
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        (**self).link(inode, directory, name)
    }
    fn open(&self, inode: u64) -> FilesResult<()> {
        (**self).open(inode)
    }
    fn close(&self, inode: u64) -> FilesResult<()> {
        (**self).close(inode)
    }
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        (**self).read(inode, offset, output)
    }
    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        (**self).read_version(inode, generation, change, offset, output)
    }
    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        (**self).read_stream(inode, version, offset, length, output)
    }
    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        (**self).write(inode, offset, input)
    }
    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        (**self).write_checked(inode, generation, change, offset, input)
    }
    fn replace_file(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        application_metadata: &[u8],
        properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        (**self).replace_file(
            parent,
            name,
            condition,
            application_metadata,
            properties,
            input,
        )
    }
    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        (**self).write_group(ops)
    }
    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        (**self).write_group_slices(ops)
    }
    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        (**self).properties_get(inode)
    }
    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        (**self).properties_patch(parent, name, condition, changes)
    }
    fn tree_epoch(&self) -> FilesResult<u64> {
        (**self).tree_epoch()
    }
    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        (**self).tree_edit(request, cancel)
    }
    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        (**self).metadata_for_version(inode, generation, change)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_attrs(mode: u32) -> FileAttributes {
        FileAttributes {
            inode: 7,
            generation: 3,
            kind: FileKind::File,
            size: 128,
            mode,
            uid: 1000,
            gid: 1000,
            nlink: 1,
            change: 9,
            atime: FileTime {
                seconds: 10,
                nanos: 1,
            },
            mtime: FileTime {
                seconds: 20,
                nanos: 2,
            },
            ctime: FileTime {
                seconds: 30,
                nanos: 3,
            },
            exclusive_verifier: Some([1; 8]),
        }
    }

    #[test]
    fn write_precondition_checks_generation_kind_and_posix_bits() {
        let attrs = sample_attrs(0o640);
        let owner_ok = WritePrecondition {
            expected_generation: Some(3),
            require_regular_file: true,
            caller_uid: Some(1000),
            caller_gids: vec![1000],
        };
        assert_eq!(owner_ok.check(&attrs), Ok(()));

        let stale = WritePrecondition {
            expected_generation: Some(2),
            ..owner_ok.clone()
        };
        assert_eq!(stale.check(&attrs), Err(FilesError::Stale));

        let group_denied = WritePrecondition {
            expected_generation: Some(3),
            require_regular_file: true,
            caller_uid: Some(2000),
            caller_gids: vec![1000],
        };
        assert_eq!(group_denied.check(&attrs), Err(FilesError::Access));

        let root_ok = WritePrecondition {
            expected_generation: Some(3),
            require_regular_file: true,
            caller_uid: Some(0),
            caller_gids: vec![],
        };
        assert_eq!(root_ok.check(&sample_attrs(0o000)), Ok(()));

        let mut dir = attrs;
        dir.kind = FileKind::Directory;
        assert_eq!(owner_ok.check(&dir), Err(FilesError::IsDirectory));
    }
}
