//! Owner dispatch over stable, qualified file handles.

mod address;
mod dispatch;
mod mounts;
mod prepared;

pub use address::{DIRECTORY_PAGE_MAX, EXPORT_ROOT, INODE_BITS, InodeAddress, LOCAL_INODE_MAX};
pub use mounts::{Mount, MountTable, MountedOwners};

use super::FileSystem;
use crate::wire::Result;
use contracts::{
    files::{DirPage, FileAttributes},
    routing::ShardId,
};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Observe,
    Modify,
}

/// Supplies the mount namespace and owner admission. A lease covers the actual work.
pub trait MountRouter: Send + Sync + 'static {
    type Lease: Send + 'static;

    fn export_id(&self) -> [u8; 16];
    fn root_attributes(&self) -> Result<FileAttributes>;
    fn root_lookup(&self, name: &str) -> Result<Option<u64>>;
    fn root_readdir(&self, after: u64, limit: usize) -> Result<DirPage>;
    fn root_readdir_plus(&self, after: u64, limit: usize) -> Result<DirPage> {
        self.root_readdir(after, limit)
    }
    fn with_owner<T>(
        &self,
        shard: ShardId,
        access: Access,
        run: impl FnOnce(&dyn FileSystem, Self::Lease) -> Result<T>,
    ) -> Result<T>;

    fn check_create_name(&self, _directory: u64, _name: &str) -> Result<()> {
        Ok(())
    }

    /// Revalidate work prepared earlier and published after the owner callback returned.
    fn check_prepared_owner(&self, _address: InodeAddress, _lease: &Self::Lease) -> Result<()> {
        Ok(())
    }
}

pub struct RoutedFileSystem<R> {
    router: Arc<R>,
}

impl<R: MountRouter> RoutedFileSystem<R> {
    pub fn from_router(router: R) -> Self {
        Self {
            router: Arc::new(router),
        }
    }

    pub(crate) fn router(&self) -> &R {
        &self.router
    }

    pub(super) fn run<T>(
        &self,
        inode: u64,
        access: Access,
        run: impl FnOnce(&dyn FileSystem, InodeAddress) -> Result<T>,
    ) -> Result<T> {
        let address = InodeAddress::decode(inode)?;
        self.router
            .with_owner(address.shard, access, |owner, _lease| run(owner, address))
    }

    pub(super) fn optional<T>(
        &self,
        inode: u64,
        op: impl FnOnce(&dyn FileSystem, u64) -> Option<Result<T>>,
    ) -> Option<Result<T>> {
        self.run(inode, Access::Modify, |owner, address| {
            op(owner, address.local).transpose()
        })
        .transpose()
    }
}
