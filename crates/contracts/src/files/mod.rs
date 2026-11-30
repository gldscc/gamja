//! Pure domain contracts for remote and local filesystem operations (`FilesPort`).
//!
//! Transport- and storage-agnostic POD types and segregated sub-ports shared by
//! `gamja-agent` (backed locally by `pool::Files`), `transport::FilesClient`,
//! `crates/nfs`, `crates/webdav`, and `gamja-console`.

mod error;
mod types;

pub use crate::FileProperty;
pub use error::{FilesError, FilesResult, WriteGroupError};
pub use types::{
    DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileSetAttributes, FileTime,
    FilesExportInfo, MAX_DIR_PAGE_LIMIT, MAX_PROPERTY_CHANGES, MAX_WRITE_GROUP_OPS, PropertyChange,
    TreeEditKind, TreeEditRequest, TreeEntrySpec, WriteOp, WritePrecondition, WriteSlice,
};

use std::{
    io::{Read, Write},
    sync::{Arc, atomic::AtomicBool},
};

/// POSIX namespace, directory traversal, attribute, and handle-lifecycle sub-port.
pub trait FilesMetaPort: Send + Sync {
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
    fn readlink(&self, inode: u64) -> FilesResult<String>;
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()>;
    fn open(&self, inode: u64) -> FilesResult<()>;
    fn close(&self, inode: u64) -> FilesResult<()>;
}

/// Byte-stream, range, conditional replacement, commit, and batched write sub-port.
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
    /// Borrowed zero-copy variant of [`FilesIoPort::write_group`].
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
}

impl<T: FilesIoPort + ?Sized> FilesIoPort for Arc<T> {
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
        (**self).commit(inode, offset, count)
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
}

impl<T: FilesPropertyPort + ?Sized> FilesPropertyPort for Arc<T> {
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
    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        (**self).metadata_for_version(inode, generation, change)
    }
}

impl<T: FilesTreePort + ?Sized> FilesTreePort for Arc<T> {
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
}

#[cfg(test)]
mod tests;
