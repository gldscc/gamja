#![forbid(unsafe_code)]
//! Zero-cost [`ComposedFilesPort`] bridging [`super::SegregatedFilesPort`] back to [`FilesPort`].

use super::{
    FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort, FilesReadIoPort,
    FilesWriteIoPort,
};
use crate::files::{
    DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
    FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort, FilesResult, FilesTreePort,
    WriteGroupError, WriteOp, WriteSlice,
};
use std::io::{Read, Write};

/// Zero-cost adapter exposing any [`super::SegregatedFilesPort`] implementation through
/// [`FilesMetaPort`], [`FilesIoPort`], [`FilesPropertyPort`], [`FilesTreePort`], and
/// therefore [`crate::files::FilesPort`].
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
    fn readdir_plus(
        &self,
        directory: u64,
        after_cookie: u64,
        limit: usize,
    ) -> FilesResult<DirPage> {
        FilesNamespaceReadPort::readdir_plus(&self.0, directory, after_cookie, limit)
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
