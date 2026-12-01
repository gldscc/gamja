//! Persistent inode contract. Names are directory entries, never file handles.
pub mod ports;
pub mod routing;

use crate::wire::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    Symlink,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Time {
    pub seconds: i64,
    pub nanos: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attributes {
    pub inode: u64,
    /// Must change before an inode number is reused, and survive a daemon restart.
    pub generation: u64,
    pub kind: Kind,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    /// Monotonic change counter for data, directory entries, and attribute changes.
    pub change: u64,
    pub atime: Time,
    pub mtime: Time,
    pub ctime: Time,
    pub exclusive_verifier: Option<[u8; 8]>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetAttributes {
    pub size: Option<u64>,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub atime: Option<Time>,
    pub mtime: Option<Time>,
    pub atime_now: bool,
    pub mtime_now: bool,
    /// Only valid for Kind::Symlink creation.
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub cookie: u64,
    pub name: String,
    pub inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryPage {
    pub entries: Vec<DirectoryEntry>,
    pub eof: bool,
}

impl From<contracts::files::FileKind> for Kind {
    fn from(kind: contracts::files::FileKind) -> Self {
        match kind {
            contracts::files::FileKind::File => Self::File,
            contracts::files::FileKind::Directory => Self::Directory,
            contracts::files::FileKind::Symlink => Self::Symlink,
        }
    }
}

impl From<Kind> for contracts::files::FileKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::File => Self::File,
            Kind::Directory => Self::Directory,
            Kind::Symlink => Self::Symlink,
        }
    }
}

impl From<contracts::files::FileTime> for Time {
    fn from(time: contracts::files::FileTime) -> Self {
        Self {
            seconds: time.seconds,
            nanos: time.nanos,
        }
    }
}

impl From<Time> for contracts::files::FileTime {
    fn from(time: Time) -> Self {
        Self {
            seconds: time.seconds,
            nanos: time.nanos,
        }
    }
}

impl From<contracts::files::FileAttributes> for Attributes {
    fn from(attrs: contracts::files::FileAttributes) -> Self {
        Self {
            inode: attrs.inode,
            generation: attrs.generation,
            kind: attrs.kind.into(),
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            nlink: attrs.nlink,
            change: attrs.change,
            atime: attrs.atime.into(),
            mtime: attrs.mtime.into(),
            ctime: attrs.ctime.into(),
            exclusive_verifier: attrs.exclusive_verifier,
        }
    }
}

impl From<Attributes> for contracts::files::FileAttributes {
    fn from(attrs: Attributes) -> Self {
        Self {
            inode: attrs.inode,
            generation: attrs.generation,
            kind: attrs.kind.into(),
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            nlink: attrs.nlink,
            change: attrs.change,
            atime: attrs.atime.into(),
            mtime: attrs.mtime.into(),
            ctime: attrs.ctime.into(),
            exclusive_verifier: attrs.exclusive_verifier,
        }
    }
}

impl From<contracts::files::FileSetAttributes> for SetAttributes {
    fn from(attrs: contracts::files::FileSetAttributes) -> Self {
        Self {
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            atime: attrs.atime.map(Into::into),
            mtime: attrs.mtime.map(Into::into),
            atime_now: attrs.atime_now,
            mtime_now: attrs.mtime_now,
            symlink_target: attrs.symlink_target,
        }
    }
}

impl From<&contracts::files::FileSetAttributes> for SetAttributes {
    fn from(attrs: &contracts::files::FileSetAttributes) -> Self {
        Self {
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            atime: attrs.atime.map(Into::into),
            mtime: attrs.mtime.map(Into::into),
            atime_now: attrs.atime_now,
            mtime_now: attrs.mtime_now,
            symlink_target: attrs.symlink_target.clone(),
        }
    }
}

impl From<SetAttributes> for contracts::files::FileSetAttributes {
    fn from(attrs: SetAttributes) -> Self {
        Self {
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            atime: attrs.atime.map(Into::into),
            mtime: attrs.mtime.map(Into::into),
            atime_now: attrs.atime_now,
            mtime_now: attrs.mtime_now,
            symlink_target: attrs.symlink_target,
        }
    }
}

impl From<&SetAttributes> for contracts::files::FileSetAttributes {
    fn from(attrs: &SetAttributes) -> Self {
        Self {
            size: attrs.size,
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            atime: attrs.atime.map(Into::into),
            mtime: attrs.mtime.map(Into::into),
            atime_now: attrs.atime_now,
            mtime_now: attrs.mtime_now,
            symlink_target: attrs.symlink_target.clone(),
        }
    }
}

impl From<contracts::files::DirEntry> for DirectoryEntry {
    fn from(entry: contracts::files::DirEntry) -> Self {
        Self {
            cookie: entry.cookie,
            name: entry.name,
            inode: entry.inode,
        }
    }
}

impl From<DirectoryEntry> for contracts::files::DirEntry {
    fn from(entry: DirectoryEntry) -> Self {
        Self {
            cookie: entry.cookie,
            name: entry.name,
            inode: entry.inode,
        }
    }
}

impl From<contracts::files::DirPage> for DirectoryPage {
    fn from(page: contracts::files::DirPage) -> Self {
        Self {
            entries: page.entries.into_iter().map(Into::into).collect(),
            eof: page.eof,
        }
    }
}

impl From<DirectoryPage> for contracts::files::DirPage {
    fn from(page: DirectoryPage) -> Self {
        Self {
            entries: page.entries.into_iter().map(Into::into).collect(),
            eof: page.eof,
        }
    }
}

/// All modifying operations must be persistent before returning success.
/// Implementations must confine inode resolution to this export and preserve opened
/// inode data after unlink until its final open reference is released.
/// Memory-only one-shot preparation. Drop publishes nothing; publish errors are never retried.
pub trait PreparedWriteBatch: Send {
    /// Authoritative attributes must be checked before append; check is pure and takes no state/I/O locks.
    fn publish(self: Box<Self>, check: &dyn Fn(&Attributes) -> Result<()>) -> Result<Vec<usize>>;

    fn publish_group(
        self: Box<Self>,
        check: &dyn Fn(&Attributes) -> Result<()>,
    ) -> WriteGroupResult {
        self.publish(check).map_err(WriteGroupError::Failed)
    }
}

pub type WriteGroupResult = std::result::Result<Vec<usize>, WriteGroupError>;

#[derive(Debug)]
pub enum WriteGroupError {
    /// The named inode failed validation. The group has published no writes.
    Rejected {
        inode: u64,
        error: crate::wire::NfsError,
    },
    /// Publication may have reached stable storage. Never fall back to single writes.
    Failed(crate::wire::NfsError),
}

/// Attributes and optional immutable data from the same lookup.
pub struct ReadPreparation {
    pub attributes: Attributes,
    pub body: Option<Box<dyn contracts::shard::ReadBody>>,
}

/// Full persistent inode filesystem contract served by the NFSv4 server.
///
/// For narrow capability bounds (Interface Segregation), prefer the segregated sub-traits in
/// [`ports`]: [`ports::NfsDirectoryRead`], [`ports::NfsDirectoryMut`], [`ports::NfsMetadata`],
/// [`ports::NfsFileIo`], and [`ports::NfsBatchWrite`] (composed as [`ports::NfsFilesystem`]).
/// Every `FileSystem` automatically implements all five sub-traits, and segregated
/// implementations can bridge back to `FileSystem` via [`ports::ComposedFileSystem`].
pub trait FileSystem: Send + Sync + 'static {
    fn export_id(&self) -> [u8; 16];
    fn fsid(&self, _inode: u64) -> Result<[u8; 16]> {
        Ok(self.export_id())
    }
    fn root(&self) -> u64;
    fn getattr(&self, inode: u64) -> Result<Attributes>;
    fn lookup(&self, directory: u64, name: &str) -> Result<u64>;
    fn parent(&self, inode: u64) -> Result<u64>;
    /// Cookies must be nonzero and stable for an unchanged directory; at most limit entries.
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirectoryPage>;
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: Kind,
        attributes: &SetAttributes,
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
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize>;
    /// A returned body must retain the same inode version through unlink and CLOSE.
    fn prepare_read(&self, _inode: u64) -> Option<Result<ReadPreparation>> {
        None
    }
    /// FILE_SYNC4 semantics: data and all modified filesystem metadata are stable on success.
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
    /// Optional atomic FILE_SYNC4 pair. None has no effects. Some(Err) must never be
    /// retried as individual writes: publication may have reached stable storage.
    /// On success both returned counts must equal their complete input lengths.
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
    /// None or a limit <= 2 keeps the existing single/pair path.
    fn write_batch_limit(&self, _inode: u64) -> Option<Result<usize>> {
        None
    }
    /// Reserve receive-buffer capacity before allocation/consumption. None has no effects.
    /// The owned lease must remain alive until the corresponding allocation is dropped.
    fn reserve_write_buffer(&self, _inode: u64, _bytes: usize) -> Option<Result<Box<dyn Send>>> {
        None
    }
    /// Optional atomic FILE_SYNC4 publication. None has no effects. A returned error or
    /// invalid success counts must never trigger a retry as smaller batches or single writes.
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
    /// Memory-only preparation. A refusal or error may be re-dispatched independently.
    /// No data or metadata may be published before `publish_group`.
    fn prepare_write_group<'a>(
        &self,
        _writes: &[(u64, u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        None
    }

    fn setattr(&self, inode: u64, attributes: &SetAttributes) -> Result<()>;
    fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()>;
    fn readlink(&self, inode: u64) -> Result<String>;
    fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()>;
    /// Backend may defer unlink reclamation while these references are held.
    fn open(&self, inode: u64) -> Result<()>;
    fn close(&self, inode: u64) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::files::{DirPage, FileAttributes, FileKind, FileSetAttributes, FileTime};

    #[test]
    fn set_attributes_and_file_metadata_roundtrip_with_contracts() {
        let full = SetAttributes {
            size: Some(8192),
            mode: Some(0o640),
            uid: Some(1001),
            gid: Some(2002),
            atime: Some(Time {
                seconds: 100,
                nanos: 200,
            }),
            mtime: Some(Time {
                seconds: 300,
                nanos: 400,
            }),
            atime_now: true,
            mtime_now: false,
            symlink_target: Some("../target".to_owned()),
        };
        let via_ref = FileSetAttributes::from(&full);
        let via_owned = FileSetAttributes::from(full.clone());
        assert_eq!(via_ref, via_owned);
        assert_eq!(SetAttributes::from(&via_ref), full);
        assert_eq!(SetAttributes::from(via_owned), full);
        assert_eq!(
            SetAttributes::from(FileSetAttributes::default()),
            SetAttributes::default()
        );

        let attrs = Attributes {
            inode: 42,
            generation: 7,
            kind: Kind::Symlink,
            size: 16,
            mode: 0o777,
            uid: 0,
            gid: 0,
            nlink: 1,
            change: 9,
            atime: Time {
                seconds: 1,
                nanos: 2,
            },
            mtime: Time {
                seconds: 3,
                nanos: 4,
            },
            ctime: Time {
                seconds: 5,
                nanos: 6,
            },
            exclusive_verifier: Some([0xab; 8]),
        };
        let contract_attrs = FileAttributes::from(attrs.clone());
        assert_eq!(contract_attrs.kind, FileKind::Symlink);
        assert_eq!(
            contract_attrs.atime,
            FileTime {
                seconds: 1,
                nanos: 2
            }
        );
        assert_eq!(Attributes::from(contract_attrs), attrs);

        let page = DirectoryPage {
            entries: vec![DirectoryEntry {
                cookie: 1,
                name: "entry.txt".to_owned(),
                inode: 42,
            }],
            eof: true,
        };
        let contract_page = DirPage::from(page.clone());
        assert_eq!(DirectoryPage::from(contract_page), page);
    }
}
