//! Pure domain contracts for remote and local filesystem operations (`FilesPort`).
//!
//! Transport- and storage-agnostic POD types and segregated sub-ports shared by
//! `gamja-agent` (backed locally by `pool::Files`), `transport::FilesClient`,
//! `crates/nfs`, `crates/webdav`, and `gamja-console`.

mod delegate;
mod error;
pub mod ports;
mod types;

pub use crate::FileProperty;
pub use error::{FilesError, FilesResult, WriteGroupError};
pub use types::{
    DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileSetAttributes, FileTime,
    FilesExportInfo, INODE_BITS, LOCAL_INODE_MAX, MAX_DIR_PAGE_LIMIT, MAX_PROPERTY_CHANGES,
    MAX_PROPERTY_NAME_BYTES, MAX_PROPERTY_NAMESPACE_BYTES, MAX_WRITE_GROUP_OPS, NameDirPage,
    PropertyChange, ROOT_INODE, TreeEditKind, TreeEditRequest, TreeEntrySpec, WriteOp,
    WritePrecondition, WriteSlice,
};

use std::{
    io::{Read, Write},
    sync::{Arc, atomic::AtomicBool},
};

/// POSIX namespace, directory traversal, attribute, and handle-lifecycle sub-port.
///
/// For finer-grained ISP capability bounds, see [`ports::FilesNamespaceReadPort`],
/// [`ports::FilesNamespaceWritePort`], and [`ports::FilesHandlePort`], all of which are
/// automatically implemented for every `FilesMetaPort`.
pub trait FilesMetaPort: Send + Sync {
    fn export_info(&self) -> FilesResult<FilesExportInfo>;
    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes>;
    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64>;
    fn parent(&self, inode: u64) -> FilesResult<u64>;
    /// Cookies are nonzero and stable for an unchanged directory; bounded by `limit`.
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage>;
    /// Single-snapshot directory listing that populates `DirEntry::attrs` when available.
    fn readdir_plus(
        &self,
        directory: u64,
        after_cookie: u64,
        limit: usize,
    ) -> FilesResult<DirPage> {
        self.readdir(directory, after_cookie, limit)
    }
    /// Bounded lexicographic directory listing for WebDAV / Console pagination.
    /// Directory version and all entry attributes are read from the same admitted snapshot.
    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<NameDirPage>;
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
    fn readlink(&self, inode: u64) -> FilesResult<String>;
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()>;
    fn open(&self, inode: u64) -> FilesResult<()>;
    fn close(&self, inode: u64) -> FilesResult<()>;
}

/// Byte-stream, range, conditional replacement, commit, and batched write sub-port.
///
/// For finer-grained read/write ISP capability bounds, see [`ports::FilesReadIoPort`] and
/// [`ports::FilesWriteIoPort`], both of which are automatically implemented for every `FilesIoPort`.
pub trait FilesIoPort: Send + Sync {
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()>;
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
        ports::stream_read_chunks(offset, length, output, |pos, chunk| match version {
            Some((generation, change)) => {
                Self::read_version(self, inode, generation, change, pos, chunk)
            }
            None => Self::read(self, inode, pos, chunk),
        })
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
    /// Borrowed zero-copy variant of [`FilesIoPort::write_group`].
    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let owned = ports::write_slices_to_owned(ops);
        Self::write_group(self, &owned)
    }
}

/// Extended properties and versioned application-metadata sub-port.
pub trait FilesPropertyPort: Send + Sync {
    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>>;
    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes>;
    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)>;
}

/// Directory-tree epoch and atomic collection-edit transaction sub-port.
pub trait FilesTreePort: Send + Sync {
    fn tree_epoch(&self) -> FilesResult<u64>;
    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes>;
}

/// Synchronous filesystem port shared across local `pool::Files` and remote `/v1/files*` RPC.
///
/// Composes [`FilesMetaPort`], [`FilesIoPort`], [`FilesPropertyPort`], and [`FilesTreePort`] via a
/// blanket implementation. All mutating calls must be durable before returning `Ok`. No DB
/// transactions or host filesystem paths cross this boundary.
pub trait FilesPort: FilesMetaPort + FilesIoPort + FilesPropertyPort + FilesTreePort {}

impl<T: FilesMetaPort + FilesIoPort + FilesPropertyPort + FilesTreePort + ?Sized> FilesPort for T {}

impl<T: FilesMetaPort + ?Sized> FilesMetaPort for Arc<T> {
    crate::delegate_files_meta_port!(self => **self; all);
}

impl<T: FilesIoPort + ?Sized> FilesIoPort for Arc<T> {
    crate::delegate_files_io_port!(self => **self; all);
}

impl<T: FilesPropertyPort + ?Sized> FilesPropertyPort for Arc<T> {
    crate::delegate_files_property_port!(self => **self; all);
}

impl<T: FilesTreePort + ?Sized> FilesTreePort for Arc<T> {
    crate::delegate_files_tree_port!(self => **self; all);
}

#[cfg(test)]
mod tests;
