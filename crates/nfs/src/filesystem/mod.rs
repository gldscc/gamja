//! Persistent inode contract. Names are directory entries, never file handles.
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

#[derive(Debug, Clone)]
pub struct DirectoryEntry {
    pub cookie: u64,
    pub name: String,
    pub inode: u64,
}

#[derive(Debug, Clone)]
pub struct DirectoryPage {
    pub entries: Vec<DirectoryEntry>,
    pub eof: bool,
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
    /// journal write must verify this version under its publication guard before any effects.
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
    /// Advisory wait before replay lookup and authorization, while the connection owns its credit.
    /// `inode` is only a routing hint. The ordinary WRITE still validates the handle and state.
    fn wait_for_single_write_capacity(&self, _inode: u64, _wait: std::time::Duration) {}
    /// Reserve the first frame before any advisory group wait. Called before the
    /// protocol state and replay locks, with the request's existing credit held.
    fn reserve_group_write_buffer(
        &self,
        inode: u64,
        bytes: usize,
        _wait: std::time::Duration,
    ) -> Option<Result<Box<dyn Send>>> {
        self.reserve_write_buffer(inode, bytes)
    }
    /// Optional atomic FILE_SYNC4 publication. None has no effects. A returned error or
    /// invalid success counts must never trigger a retry as smaller batches or single writes.
    fn write_batch(&self, _inode: u64, _writes: &[(u64, &[u8])]) -> Option<Result<Vec<usize>>> {
        None
    }
    /// Optional stable journal publication for one inode. Run `check` on authoritative
    /// attributes before any effects. Only None permits fallback to the ordinary batch.
    fn write_journal_group_checked(
        &self,
        _inode: u64,
        _writes: &[(u64, &[u8])],
        _check: &dyn Fn(&Attributes) -> Result<()>,
    ) -> Option<Result<Vec<usize>>> {
        None
    }
    /// Stable publication for a same-owner group across inodes. Only None permits fallback.
    fn write_journal_group_across_inodes_checked(
        &self,
        _writes: &[(u64, u64, &[u8])],
        _check: &dyn Fn(&Attributes) -> Result<()>,
    ) -> Option<WriteGroupResult> {
        None
    }
    fn prepare_write_batch(
        &self,
        _inode: u64,
        _writes: &[(u64, &[u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch>>> {
        None
    }
    /// Pure owner check before consuming a peeked record, charged to the first owner's budget.
    fn can_group_writes(&self, _first: u64, _second: u64) -> bool {
        false
    }
    /// Memory-only preparation. A refusal or error may be re-dispatched independently.
    /// No data or metadata may be published before `publish_group`.
    fn prepare_write_group(
        &self,
        _writes: &[(u64, u64, &[u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch>>> {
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
