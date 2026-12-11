#![forbid(unsafe_code)]
//! Blanket adapters projecting [`FilesMetaPort`] and [`FilesIoPort`] onto fine-grained ISP traits.

use super::{
    FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort, FilesReadIoPort,
    FilesWriteIoPort,
};
use crate::files::{
    DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
    FilesExportInfo, FilesIoPort, FilesMetaPort, FilesResult, NameDirPage, WriteGroupError,
    WriteOp, WriteSlice,
};
use std::io::{Read, Write};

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
    fn readdir_plus(
        &self,
        directory: u64,
        after_cookie: u64,
        limit: usize,
    ) -> FilesResult<DirPage> {
        FilesMetaPort::readdir_plus(self, directory, after_cookie, limit)
    }
    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<NameDirPage> {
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
