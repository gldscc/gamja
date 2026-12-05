//! Segregated ISP capability sub-traits for [`super::FileSystem`].
//!
//! Splits the 27-method monolithic [`super::FileSystem`] surface into five cohesive
//! capability boundaries:
//! - [`NfsDirectoryRead`]: export identity, `fsid`, root inode, lookup, parent traversal,
//!   paginated `readdir`, and symlink target resolution.
//! - [`NfsDirectoryMut`]: durable directory-entry mutations (`create`, `remove`, `rename`,
//!   and hard `link`).
//! - [`NfsMetadata`]: inode attribute queries/updates and open-handle lifecycle tracking.
//! - [`NfsFileIo`]: synchronous byte-range `read`/`write`, version-checked writes, zero-copy
//!   `prepare_read`, and `commit`.
//! - [`NfsBatchWrite`]: optional atomic write-pair, batch write publication, receive-buffer
//!   leases, and cross-inode write grouping.
//!
//! [`NfsFilesystem`] composes all five sub-traits via a blanket implementation. Existing
//! [`super::FileSystem`] implementations automatically satisfy every sub-trait and
//! [`NfsFilesystem`] without modification, while new segregated implementations can wrap
//! themselves in [`ComposedFileSystem`] to satisfy legacy [`super::FileSystem`] bounds.
//!
//! This module is intentionally kept under `nfs::filesystem::ports` (rather than re-exported
//! at `nfs::filesystem`) so callers using `use nfs::filesystem::*;` experience no method-name
//! ambiguity with [`super::FileSystem`].

use super::{FileSystem, PreparedWriteBatch, ReadPreparation};
use crate::wire::Result;
use contracts::files::{DirPage, FileAttributes, FileKind, FileSetAttributes};

/// Export identity, root inode, read-only namespace lookup, directory listing, and `readlink`.
pub trait NfsDirectoryRead: Send + Sync + 'static {
    fn export_id(&self) -> [u8; 16];
    fn fsid(&self, _inode: u64) -> Result<[u8; 16]> {
        Ok(self.export_id())
    }
    fn root(&self) -> u64;
    fn lookup(&self, directory: u64, name: &str) -> Result<u64>;
    fn parent(&self, inode: u64) -> Result<u64>;
    /// Cookies must be nonzero and stable for an unchanged directory; at most `limit` entries.
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirPage>;
    /// Single-snapshot directory listing that populates `DirEntry::attrs` when available.
    fn readdir_plus(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirPage> {
        self.readdir(directory, after_cookie, limit)
    }
    fn readlink(&self, inode: u64) -> Result<String>;
}

/// Durable namespace mutations: entry creation, removal, atomic rename, and hard links.
pub trait NfsDirectoryMut: Send + Sync + 'static {
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> Result<u64>;
    fn remove(&self, directory: u64, name: &str) -> Result<()>;
    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> Result<()>;
    fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()>;
}

/// Inode metadata (`getattr`/`setattr`) and open-handle reference lifecycle (`open`/`close`).
pub trait NfsMetadata: Send + Sync + 'static {
    fn getattr(&self, inode: u64) -> Result<FileAttributes>;
    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> Result<()>;
    /// Backend may defer unlink reclamation while these references are held.
    fn open(&self, inode: u64) -> Result<()>;
    fn close(&self, inode: u64) -> Result<()>;
}

/// Synchronous byte-range file I/O, zero-copy read preparation, checked writes, and `commit`.
pub trait NfsFileIo: Send + Sync + 'static {
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize>;
    /// A returned body must retain the same inode version through unlink and CLOSE.
    fn prepare_read(&self, _inode: u64) -> Option<Result<ReadPreparation>> {
        None
    }
    /// `FILE_SYNC4` semantics: data and all modified filesystem metadata are stable on success.
    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize>;
    /// Supply the inode version authorized by the WRITE operation. A backend that approves a
    /// write must verify this version under its publication guard before any effects.
    fn write_checked(
        &self,
        inode: u64,
        _generation: u64,
        _change: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        self.write(inode, offset, input)
    }
    fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()>;
}

/// Optional atomic write-pair, batch write publication, buffer leases, and multi-inode grouping.
pub trait NfsBatchWrite: Send + Sync + 'static {
    /// Optional atomic `FILE_SYNC4` pair. `None` has no effects. `Some(Err)` must never be
    /// retried as individual writes: publication may have reached stable storage.
    fn write_pair(
        &self,
        _inode: u64,
        _first_offset: u64,
        _first: &[u8],
        _second_offset: u64,
        _second: &[u8],
    ) -> Option<Result<[usize; 2]>> {
        None
    }
    /// Optional native batch capacity. This read-only query must not publish filesystem changes.
    fn write_batch_limit(&self, _inode: u64) -> Option<Result<usize>> {
        None
    }
    /// Reserve receive-buffer capacity before allocation/consumption. `None` has no effects.
    fn reserve_write_buffer(&self, _inode: u64, _bytes: usize) -> Option<Result<Box<dyn Send>>> {
        None
    }
    /// Optional atomic `FILE_SYNC4` publication. `None` has no effects.
    fn write_batch(&self, _inode: u64, _writes: &[(u64, &[u8])]) -> Option<Result<Vec<usize>>> {
        None
    }
    fn prepare_write_batch<'a>(
        &self,
        _inode: u64,
        _writes: &[(u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        None
    }
    /// Pure owner check before consuming a peeked record, charged to the first owner's budget.
    fn can_group_writes(&self, _first: u64, _second: u64) -> bool {
        false
    }
    /// Memory-only preparation. No data or metadata may be published before `publish_group`.
    fn prepare_write_group<'a>(
        &self,
        _writes: &[(u64, u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        None
    }
}

/// Composite segregated NFS filesystem capability port.
///
/// Composes [`NfsDirectoryRead`], [`NfsDirectoryMut`], [`NfsMetadata`], [`NfsFileIo`], and
/// [`NfsBatchWrite`] via a blanket implementation.
pub trait NfsFilesystem:
    NfsDirectoryRead + NfsDirectoryMut + NfsMetadata + NfsFileIo + NfsBatchWrite
{
}

impl<T> NfsFilesystem for T where
    T: NfsDirectoryRead + NfsDirectoryMut + NfsMetadata + NfsFileIo + NfsBatchWrite + ?Sized
{
}

impl<T: FileSystem + ?Sized> NfsDirectoryRead for T {
    fn export_id(&self) -> [u8; 16] {
        FileSystem::export_id(self)
    }

    fn fsid(&self, inode: u64) -> Result<[u8; 16]> {
        FileSystem::fsid(self, inode)
    }

    fn root(&self) -> u64 {
        FileSystem::root(self)
    }

    fn lookup(&self, directory: u64, name: &str) -> Result<u64> {
        FileSystem::lookup(self, directory, name)
    }

    fn parent(&self, inode: u64) -> Result<u64> {
        FileSystem::parent(self, inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirPage> {
        FileSystem::readdir(self, directory, after_cookie, limit)
    }

    fn readdir_plus(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirPage> {
        FileSystem::readdir_plus(self, directory, after_cookie, limit)
    }

    fn readlink(&self, inode: u64) -> Result<String> {
        FileSystem::readlink(self, inode)
    }
}

impl<T: FileSystem + ?Sized> NfsDirectoryMut for T {
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> Result<u64> {
        FileSystem::create(self, directory, name, kind, attributes, exclusive_verifier)
    }

    fn remove(&self, directory: u64, name: &str) -> Result<()> {
        FileSystem::remove(self, directory, name)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> Result<()> {
        FileSystem::rename(self, source_directory, source, target_directory, target)
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()> {
        FileSystem::link(self, inode, directory, name)
    }
}

impl<T: FileSystem + ?Sized> NfsMetadata for T {
    fn getattr(&self, inode: u64) -> Result<FileAttributes> {
        FileSystem::getattr(self, inode)
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> Result<()> {
        FileSystem::setattr(self, inode, attributes)
    }

    fn open(&self, inode: u64) -> Result<()> {
        FileSystem::open(self, inode)
    }

    fn close(&self, inode: u64) -> Result<()> {
        FileSystem::close(self, inode)
    }
}

impl<T: FileSystem + ?Sized> NfsFileIo for T {
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize> {
        FileSystem::read(self, inode, offset, output)
    }

    fn prepare_read(&self, inode: u64) -> Option<Result<ReadPreparation>> {
        FileSystem::prepare_read(self, inode)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize> {
        FileSystem::write(self, inode, offset, input)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        FileSystem::write_checked(self, inode, generation, change, offset, input)
    }

    fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        FileSystem::commit(self, inode, offset, count)
    }
}

impl<T: FileSystem + ?Sized> NfsBatchWrite for T {
    fn write_pair(
        &self,
        inode: u64,
        first_offset: u64,
        first: &[u8],
        second_offset: u64,
        second: &[u8],
    ) -> Option<Result<[usize; 2]>> {
        FileSystem::write_pair(self, inode, first_offset, first, second_offset, second)
    }

    fn write_batch_limit(&self, inode: u64) -> Option<Result<usize>> {
        FileSystem::write_batch_limit(self, inode)
    }

    fn reserve_write_buffer(&self, inode: u64, bytes: usize) -> Option<Result<Box<dyn Send>>> {
        FileSystem::reserve_write_buffer(self, inode, bytes)
    }

    fn write_batch(&self, inode: u64, writes: &[(u64, &[u8])]) -> Option<Result<Vec<usize>>> {
        FileSystem::write_batch(self, inode, writes)
    }

    fn prepare_write_batch<'a>(
        &self,
        inode: u64,
        writes: &[(u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        FileSystem::prepare_write_batch(self, inode, writes)
    }

    fn can_group_writes(&self, first: u64, second: u64) -> bool {
        FileSystem::can_group_writes(self, first, second)
    }

    fn prepare_write_group<'a>(
        &self,
        writes: &[(u64, u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        FileSystem::prepare_write_group(self, writes)
    }
}

/// Zero-cost adapter exposing any segregated [`NfsFilesystem`] implementation through the
/// legacy monolithic [`FileSystem`] trait.
#[repr(transparent)]
pub struct ComposedFileSystem<T>(pub T);

impl<T> ComposedFileSystem<T> {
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

impl<T: NfsFilesystem> FileSystem for ComposedFileSystem<T> {
    fn export_id(&self) -> [u8; 16] {
        NfsDirectoryRead::export_id(&self.0)
    }

    fn fsid(&self, inode: u64) -> Result<[u8; 16]> {
        NfsDirectoryRead::fsid(&self.0, inode)
    }

    fn root(&self) -> u64 {
        NfsDirectoryRead::root(&self.0)
    }

    fn getattr(&self, inode: u64) -> Result<FileAttributes> {
        NfsMetadata::getattr(&self.0, inode)
    }

    fn lookup(&self, directory: u64, name: &str) -> Result<u64> {
        NfsDirectoryRead::lookup(&self.0, directory, name)
    }

    fn parent(&self, inode: u64) -> Result<u64> {
        NfsDirectoryRead::parent(&self.0, inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirPage> {
        NfsDirectoryRead::readdir(&self.0, directory, after_cookie, limit)
    }

    fn readdir_plus(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirPage> {
        NfsDirectoryRead::readdir_plus(&self.0, directory, after_cookie, limit)
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> Result<u64> {
        NfsDirectoryMut::create(
            &self.0,
            directory,
            name,
            kind,
            attributes,
            exclusive_verifier,
        )
    }

    fn remove(&self, directory: u64, name: &str) -> Result<()> {
        NfsDirectoryMut::remove(&self.0, directory, name)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> Result<()> {
        NfsDirectoryMut::rename(&self.0, source_directory, source, target_directory, target)
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize> {
        NfsFileIo::read(&self.0, inode, offset, output)
    }

    fn prepare_read(&self, inode: u64) -> Option<Result<ReadPreparation>> {
        NfsFileIo::prepare_read(&self.0, inode)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize> {
        NfsFileIo::write(&self.0, inode, offset, input)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        NfsFileIo::write_checked(&self.0, inode, generation, change, offset, input)
    }

    fn write_pair(
        &self,
        inode: u64,
        first_offset: u64,
        first: &[u8],
        second_offset: u64,
        second: &[u8],
    ) -> Option<Result<[usize; 2]>> {
        NfsBatchWrite::write_pair(&self.0, inode, first_offset, first, second_offset, second)
    }

    fn write_batch_limit(&self, inode: u64) -> Option<Result<usize>> {
        NfsBatchWrite::write_batch_limit(&self.0, inode)
    }

    fn reserve_write_buffer(&self, inode: u64, bytes: usize) -> Option<Result<Box<dyn Send>>> {
        NfsBatchWrite::reserve_write_buffer(&self.0, inode, bytes)
    }

    fn write_batch(&self, inode: u64, writes: &[(u64, &[u8])]) -> Option<Result<Vec<usize>>> {
        NfsBatchWrite::write_batch(&self.0, inode, writes)
    }

    fn prepare_write_batch<'a>(
        &self,
        inode: u64,
        writes: &[(u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        NfsBatchWrite::prepare_write_batch(&self.0, inode, writes)
    }

    fn can_group_writes(&self, first: u64, second: u64) -> bool {
        NfsBatchWrite::can_group_writes(&self.0, first, second)
    }

    fn prepare_write_group<'a>(
        &self,
        writes: &[(u64, u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        NfsBatchWrite::prepare_write_group(&self.0, writes)
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> Result<()> {
        NfsMetadata::setattr(&self.0, inode, attributes)
    }

    fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        NfsFileIo::commit(&self.0, inode, offset, count)
    }

    fn readlink(&self, inode: u64) -> Result<String> {
        NfsDirectoryRead::readlink(&self.0, inode)
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()> {
        NfsDirectoryMut::link(&self.0, inode, directory, name)
    }

    fn open(&self, inode: u64) -> Result<()> {
        NfsMetadata::open(&self.0, inode)
    }

    fn close(&self, inode: u64) -> Result<()> {
        NfsMetadata::close(&self.0, inode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{NOENT, NfsError, ROFS};
    use contracts::files::FileTime;
    use std::sync::Arc;

    fn root_attrs(inode: u64) -> FileAttributes {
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

    struct LegacyFs;

    impl FileSystem for LegacyFs {
        fn export_id(&self) -> [u8; 16] {
            [7; 16]
        }
        fn root(&self) -> u64 {
            1
        }
        fn getattr(&self, inode: u64) -> Result<FileAttributes> {
            Ok(root_attrs(inode))
        }
        fn lookup(&self, _: u64, _: &str) -> Result<u64> {
            Err(NfsError(NOENT))
        }
        fn parent(&self, _: u64) -> Result<u64> {
            Ok(1)
        }
        fn readdir(&self, _: u64, _: u64, _: usize) -> Result<DirPage> {
            Ok(DirPage {
                entries: vec![],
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
        ) -> Result<u64> {
            Err(NfsError(ROFS))
        }
        fn remove(&self, _: u64, _: &str) -> Result<()> {
            Err(NfsError(ROFS))
        }
        fn rename(&self, _: u64, _: &str, _: u64, _: &str) -> Result<()> {
            Err(NfsError(ROFS))
        }
        fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize> {
            Ok(0)
        }
        fn write(&self, _: u64, _: u64, _: &[u8]) -> Result<usize> {
            Err(NfsError(ROFS))
        }
        fn setattr(&self, _: u64, _: &FileSetAttributes) -> Result<()> {
            Err(NfsError(ROFS))
        }
        fn commit(&self, _: u64, _: u64, _: u32) -> Result<()> {
            Ok(())
        }
        fn readlink(&self, _: u64) -> Result<String> {
            Err(NfsError(NOENT))
        }
        fn link(&self, _: u64, _: u64, _: &str) -> Result<()> {
            Err(NfsError(ROFS))
        }
        fn open(&self, _: u64) -> Result<()> {
            Ok(())
        }
        fn close(&self, _: u64) -> Result<()> {
            Ok(())
        }
    }

    struct SegregatedFs;

    impl NfsDirectoryRead for SegregatedFs {
        fn export_id(&self) -> [u8; 16] {
            [9; 16]
        }
        fn root(&self) -> u64 {
            2
        }
        fn lookup(&self, _: u64, _: &str) -> Result<u64> {
            Err(NfsError(NOENT))
        }
        fn parent(&self, _: u64) -> Result<u64> {
            Ok(2)
        }
        fn readdir(&self, _: u64, _: u64, _: usize) -> Result<DirPage> {
            Ok(DirPage {
                entries: vec![],
                eof: true,
            })
        }
        fn readlink(&self, _: u64) -> Result<String> {
            Err(NfsError(NOENT))
        }
    }

    impl NfsDirectoryMut for SegregatedFs {
        fn create(
            &self,
            _: u64,
            _: &str,
            _: FileKind,
            _: &FileSetAttributes,
            _: Option<[u8; 8]>,
        ) -> Result<u64> {
            Err(NfsError(ROFS))
        }
        fn remove(&self, _: u64, _: &str) -> Result<()> {
            Err(NfsError(ROFS))
        }
        fn rename(&self, _: u64, _: &str, _: u64, _: &str) -> Result<()> {
            Err(NfsError(ROFS))
        }
        fn link(&self, _: u64, _: u64, _: &str) -> Result<()> {
            Err(NfsError(ROFS))
        }
    }

    impl NfsMetadata for SegregatedFs {
        fn getattr(&self, inode: u64) -> Result<FileAttributes> {
            Ok(root_attrs(inode))
        }
        fn setattr(&self, _: u64, _: &FileSetAttributes) -> Result<()> {
            Err(NfsError(ROFS))
        }
        fn open(&self, _: u64) -> Result<()> {
            Ok(())
        }
        fn close(&self, _: u64) -> Result<()> {
            Ok(())
        }
    }

    impl NfsFileIo for SegregatedFs {
        fn read(&self, _: u64, _: u64, _: &mut [u8]) -> Result<usize> {
            Ok(0)
        }
        fn write(&self, _: u64, _: u64, input: &[u8]) -> Result<usize> {
            Ok(input.len())
        }
        fn commit(&self, _: u64, _: u64, _: u32) -> Result<()> {
            Ok(())
        }
    }

    impl NfsBatchWrite for SegregatedFs {}

    struct ReadOnlyNamespace;

    impl NfsDirectoryRead for ReadOnlyNamespace {
        fn export_id(&self) -> [u8; 16] {
            [3; 16]
        }
        fn root(&self) -> u64 {
            11
        }
        fn lookup(&self, _: u64, _: &str) -> Result<u64> {
            Ok(12)
        }
        fn parent(&self, _: u64) -> Result<u64> {
            Ok(11)
        }
        fn readdir(&self, _: u64, _: u64, _: usize) -> Result<DirPage> {
            Ok(DirPage {
                entries: vec![],
                eof: true,
            })
        }
        fn readlink(&self, _: u64) -> Result<String> {
            Ok("/target".into())
        }
    }

    fn inspect_root(dir: &dyn NfsDirectoryRead) -> ([u8; 16], u64) {
        (dir.export_id(), dir.root())
    }

    #[test]
    fn legacy_filesystem_automatically_satisfies_segregated_sub_traits_and_upcasting() {
        let fs: Arc<dyn NfsFilesystem> = Arc::new(LegacyFs);
        assert_eq!(inspect_root(&*fs as &dyn NfsDirectoryRead), ([7; 16], 1));
        assert_eq!((&*fs as &dyn NfsMetadata).getattr(1).unwrap().inode, 1);
        assert_eq!((&*fs as &dyn NfsFileIo).read(1, 0, &mut [0; 4]).unwrap(), 0);
        assert!(!(&*fs as &dyn NfsBatchWrite).can_group_writes(1, 2));
        assert!((&*fs as &dyn NfsDirectoryMut).remove(1, "x").is_err());
    }

    #[test]
    fn segregated_sub_traits_compose_via_blanket_and_bridge_to_legacy_filesystem() {
        let segregated: Arc<dyn NfsFilesystem> = Arc::new(SegregatedFs);
        assert_eq!(
            inspect_root(&*segregated as &dyn NfsDirectoryRead),
            ([9; 16], 2)
        );
        assert_eq!(
            (&*segregated as &dyn NfsFileIo)
                .write_checked(2, 1, 1, 0, b"abc")
                .unwrap(),
            3
        );
        assert!(
            (&*segregated as &dyn NfsBatchWrite)
                .write_batch_limit(2)
                .is_none()
        );

        let bridged: Arc<dyn FileSystem> = Arc::new(ComposedFileSystem::new(SegregatedFs));
        assert_eq!(FileSystem::export_id(&*bridged), [9; 16]);
        assert_eq!(FileSystem::root(&*bridged), 2);
        assert_eq!(FileSystem::getattr(&*bridged, 2).unwrap().inode, 2);
        assert_eq!(
            FileSystem::write_checked(&*bridged, 2, 1, 1, 0, b"xy").unwrap(),
            2
        );
    }

    #[test]
    fn narrow_directory_read_consumer_accepts_minimal_implementation() {
        let ro = ReadOnlyNamespace;
        assert_eq!(inspect_root(&ro), ([3; 16], 11));
        assert_eq!(ro.lookup(11, "child").unwrap(), 12);
        assert_eq!(ro.readlink(12).unwrap(), "/target");
    }
}
