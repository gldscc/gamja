//! Fine-grained Level-2 ISP capability sub-ports for [`super::FilesPort`].
//!
//! Further segregates [`super::FilesMetaPort`] (16 methods) and [`super::FilesIoPort`]
//! (9 methods) into single-responsibility capability boundaries:
//! - [`FilesNamespaceReadPort`]: export metadata, `getattr`, `lookup`, `parent`, `readdir`,
//!   `readdir_names`, and `readlink`.
//! - [`FilesNamespaceWritePort`]: `create`, `remove`, `remove_checked`, `rename`,
//!   `rename_checked`, `setattr`, and `link`.
//! - [`FilesHandlePort`]: open-handle reference tracking (`open`, `close`).
//! - [`FilesReadIoPort`]: unversioned, version-checked, and streaming byte reads.
//! - [`FilesWriteIoPort`]: `commit`, durable writes, version-checked writes, atomic streaming
//!   file replacement, and atomic multi-inode write groups.
//!
//! Together with [`super::FilesPropertyPort`] and [`super::FilesTreePort`], these compose into:
//! - [`FilesReadOnlyPort`]: read-only inspection, listing, and byte reads.
//! - [`SegregatedFilesPort`]: full 7-capability segregated filesystem port.
//!
//! Every existing [`super::FilesMetaPort`] / [`super::FilesIoPort`] / [`super::FilesPort`]
//! implementor automatically satisfies the corresponding fine-grained sub-ports via blanket
//! implementations, while new segregated implementations can bridge back to [`super::FilesPort`]
//! via [`ComposedFilesPort`].

use super::{
    DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes, FilesError,
    FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort, FilesResult, FilesTreePort,
    WriteGroupError, WriteOp, WriteSlice,
};
use std::io::{Read, Write};

pub(super) fn stream_read_chunks<F>(
    offset: u64,
    length: u64,
    output: &mut dyn Write,
    mut read_chunk: F,
) -> FilesResult<u64>
where
    F: FnMut(u64, &mut [u8]) -> FilesResult<usize>,
{
    let mut buf = vec![0u8; 64 * 1024];
    let mut copied = 0u64;
    while copied < length {
        let want = (length - copied).min(buf.len() as u64) as usize;
        let pos = offset
            .checked_add(copied)
            .ok_or_else(|| FilesError::invalid("read stream offset overflow"))?;
        let read = read_chunk(pos, &mut buf[..want])?;
        if read == 0 {
            break;
        }
        output.write_all(&buf[..read])?;
        copied += read as u64;
    }
    Ok(copied)
}

pub(super) fn write_slices_to_owned(ops: &[WriteSlice<'_>]) -> Vec<WriteOp> {
    ops.iter()
        .map(|op| WriteOp {
            inode: op.inode,
            offset: op.offset,
            data: op.data.to_vec(),
            precondition: op.precondition.cloned(),
        })
        .collect()
}

/// Read-only POSIX namespace and inode-metadata capability.
pub trait FilesNamespaceReadPort: Send + Sync {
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
    fn readlink(&self, inode: u64) -> FilesResult<String>;
}

/// Mutating POSIX namespace and attribute-update capability.
pub trait FilesNamespaceWritePort: Send + Sync {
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
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()>;
}

/// Open-handle reference tracking capability for deferred unlink reclamation.
pub trait FilesHandlePort: Send + Sync {
    fn open(&self, inode: u64) -> FilesResult<()>;
    fn close(&self, inode: u64) -> FilesResult<()>;
}

/// Read-only byte-range and streaming file I/O capability.
pub trait FilesReadIoPort: Send + Sync {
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
        stream_read_chunks(offset, length, output, |pos, chunk| match version {
            Some((generation, change)) => {
                Self::read_version(self, inode, generation, change, pos, chunk)
            }
            None => Self::read(self, inode, pos, chunk),
        })
    }
}

/// Durable write, version-checked write, streaming replace, `commit`, and write-group capability.
pub trait FilesWriteIoPort: Send + Sync {
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()>;
    /// `FILE_SYNC4` semantics: data and metadata are durable on success.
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
    /// Atomic `FILE_SYNC4` multi-write batch with per-inode precondition verification.
    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError>;
    /// Borrowed zero-copy variant of [`FilesWriteIoPort::write_group`].
    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let owned = write_slices_to_owned(ops);
        Self::write_group(self, &owned)
    }
}

/// Composite read-only filesystem capability combining [`FilesNamespaceReadPort`] and
/// [`FilesReadIoPort`] via a blanket implementation.
pub trait FilesReadOnlyPort: FilesNamespaceReadPort + FilesReadIoPort {}

impl<T: FilesNamespaceReadPort + FilesReadIoPort + ?Sized> FilesReadOnlyPort for T {}

/// Full 7-capability segregated filesystem port.
///
/// Automatically implemented for any type implementing all five fine-grained namespace/I/O
/// sub-ports alongside [`FilesPropertyPort`] and [`FilesTreePort`].
pub trait SegregatedFilesPort:
    FilesNamespaceReadPort
    + FilesNamespaceWritePort
    + FilesHandlePort
    + FilesReadIoPort
    + FilesWriteIoPort
    + FilesPropertyPort
    + FilesTreePort
{
}

impl<T> SegregatedFilesPort for T where
    T: FilesNamespaceReadPort
        + FilesNamespaceWritePort
        + FilesHandlePort
        + FilesReadIoPort
        + FilesWriteIoPort
        + FilesPropertyPort
        + FilesTreePort
        + ?Sized
{
}

impl<T: FilesMetaPort + ?Sized> FilesNamespaceReadPort for T {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        FilesMetaPort::export_info(self)
    }
    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        FilesMetaPort::getattr(self, inode)
    }
    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        FilesMetaPort::lookup(self, directory, name)
    }
    fn parent(&self, inode: u64) -> FilesResult<u64> {
        FilesMetaPort::parent(self, inode)
    }
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        FilesMetaPort::readdir(self, directory, after_cookie, limit)
    }
    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        FilesMetaPort::readdir_names(self, directory, after_name, limit)
    }
    fn readlink(&self, inode: u64) -> FilesResult<String> {
        FilesMetaPort::readlink(self, inode)
    }
}

impl<T: FilesMetaPort + ?Sized> FilesNamespaceWritePort for T {
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        FilesMetaPort::create(self, directory, name, kind, attributes, exclusive_verifier)
    }
    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        FilesMetaPort::remove(self, directory, name)
    }
    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        FilesMetaPort::remove_checked(self, directory, name, condition)
    }
    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        FilesMetaPort::rename(self, source_directory, source, target_directory, target)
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
        FilesMetaPort::rename_checked(
            self,
            source_directory,
            source,
            target_directory,
            target,
            source_condition,
            target_condition,
        )
    }
    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        FilesMetaPort::setattr(self, inode, attributes)
    }
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        FilesMetaPort::link(self, inode, directory, name)
    }
}

impl<T: FilesMetaPort + ?Sized> FilesHandlePort for T {
    fn open(&self, inode: u64) -> FilesResult<()> {
        FilesMetaPort::open(self, inode)
    }
    fn close(&self, inode: u64) -> FilesResult<()> {
        FilesMetaPort::close(self, inode)
    }
}

impl<T: FilesIoPort + ?Sized> FilesReadIoPort for T {
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        FilesIoPort::read(self, inode, offset, output)
    }
    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        FilesIoPort::read_version(self, inode, generation, change, offset, output)
    }
    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        FilesIoPort::read_stream(self, inode, version, offset, length, output)
    }
}

impl<T: FilesIoPort + ?Sized> FilesWriteIoPort for T {
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
        FilesIoPort::commit(self, inode, offset, count)
    }
    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        FilesIoPort::write(self, inode, offset, input)
    }
    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        FilesIoPort::write_checked(self, inode, generation, change, offset, input)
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
        FilesIoPort::replace_file(
            self,
            parent,
            name,
            condition,
            application_metadata,
            properties,
            input,
        )
    }
    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        FilesIoPort::write_group(self, ops)
    }
    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        FilesIoPort::write_group_slices(self, ops)
    }
}

/// Zero-cost adapter exposing any [`SegregatedFilesPort`] implementation through
/// [`FilesMetaPort`], [`FilesIoPort`], [`FilesPropertyPort`], [`FilesTreePort`], and
/// therefore [`super::FilesPort`].
#[repr(transparent)]
pub struct ComposedFilesPort<T>(pub T);

impl<T> ComposedFilesPort<T> {
    pub fn new(inner: T) -> Self {
        Self(inner)
    }

    pub fn inner(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: FilesNamespaceReadPort + FilesNamespaceWritePort + FilesHandlePort> FilesMetaPort
    for ComposedFilesPort<T>
{
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        FilesNamespaceReadPort::export_info(&self.0)
    }
    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        FilesNamespaceReadPort::getattr(&self.0, inode)
    }
    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        FilesNamespaceReadPort::lookup(&self.0, directory, name)
    }
    fn parent(&self, inode: u64) -> FilesResult<u64> {
        FilesNamespaceReadPort::parent(&self.0, inode)
    }
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        FilesNamespaceReadPort::readdir(&self.0, directory, after_cookie, limit)
    }
    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        FilesNamespaceReadPort::readdir_names(&self.0, directory, after_name, limit)
    }
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        FilesNamespaceWritePort::create(
            &self.0,
            directory,
            name,
            kind,
            attributes,
            exclusive_verifier,
        )
    }
    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        FilesNamespaceWritePort::remove(&self.0, directory, name)
    }
    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        FilesNamespaceWritePort::remove_checked(&self.0, directory, name, condition)
    }
    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        FilesNamespaceWritePort::rename(&self.0, source_directory, source, target_directory, target)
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
        FilesNamespaceWritePort::rename_checked(
            &self.0,
            source_directory,
            source,
            target_directory,
            target,
            source_condition,
            target_condition,
        )
    }
    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        FilesNamespaceWritePort::setattr(&self.0, inode, attributes)
    }
    fn readlink(&self, inode: u64) -> FilesResult<String> {
        FilesNamespaceReadPort::readlink(&self.0, inode)
    }
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        FilesNamespaceWritePort::link(&self.0, inode, directory, name)
    }
    fn open(&self, inode: u64) -> FilesResult<()> {
        FilesHandlePort::open(&self.0, inode)
    }
    fn close(&self, inode: u64) -> FilesResult<()> {
        FilesHandlePort::close(&self.0, inode)
    }
}

impl<T: FilesReadIoPort + FilesWriteIoPort> FilesIoPort for ComposedFilesPort<T> {
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
        FilesWriteIoPort::commit(&self.0, inode, offset, count)
    }
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        FilesReadIoPort::read(&self.0, inode, offset, output)
    }
    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        FilesReadIoPort::read_version(&self.0, inode, generation, change, offset, output)
    }
    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        FilesReadIoPort::read_stream(&self.0, inode, version, offset, length, output)
    }
    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        FilesWriteIoPort::write(&self.0, inode, offset, input)
    }
    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        FilesWriteIoPort::write_checked(&self.0, inode, generation, change, offset, input)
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
        FilesWriteIoPort::replace_file(
            &self.0,
            parent,
            name,
            condition,
            application_metadata,
            properties,
            input,
        )
    }
    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        FilesWriteIoPort::write_group(&self.0, ops)
    }
    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        FilesWriteIoPort::write_group_slices(&self.0, ops)
    }
}

impl<T: FilesPropertyPort> FilesPropertyPort for ComposedFilesPort<T> {
    crate::delegate_files_property_port!(self => self.0; all);
}

impl<T: FilesTreePort> FilesTreePort for ComposedFilesPort<T> {
    crate::delegate_files_tree_port!(self => self.0; all);
}
