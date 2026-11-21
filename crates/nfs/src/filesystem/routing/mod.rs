//! Owner dispatch over stable, qualified file handles.
mod mounts;

pub use mounts::{Mount, MountTable, MountedOwners};

use super::{
    Attributes, DirectoryPage, FileSystem, Kind, PreparedWriteBatch, ReadPreparation,
    SetAttributes, WriteGroupError, WriteGroupResult,
};
use crate::wire::{INVAL, NfsError, RESOURCE, Result, SERVERFAULT, STALE, XDEV};
use contracts::{routing::ShardId, shard::ReadBody};
use std::{io::Write, sync::Arc};

pub const INODE_BITS: u32 = 40;
pub const LOCAL_INODE_MAX: u64 = (1 << INODE_BITS) - 1;
const SHARD_MAX: u32 = (1 << (u64::BITS - INODE_BITS)) - 1;
pub const EXPORT_ROOT: u64 = 1;
pub const DIRECTORY_PAGE_MAX: usize = 128;

/// The shard number belongs to the namespace. It must follow the data during relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InodeAddress {
    pub shard: ShardId,
    pub local: u64,
}

impl InodeAddress {
    pub fn decode(inode: u64) -> Result<Self> {
        let local = inode & LOCAL_INODE_MAX;
        if local == 0 {
            return Err(NfsError(STALE));
        }
        Ok(Self {
            shard: ShardId((inode >> INODE_BITS) as u32),
            local,
        })
    }

    pub fn encode(shard: ShardId, local: u64) -> Result<u64> {
        if local == 0 || local > LOCAL_INODE_MAX || shard.0 > SHARD_MAX {
            return Err(NfsError(RESOURCE));
        }
        Ok((u64::from(shard.0) << INODE_BITS) | local)
    }

    fn attributes(self, mut attributes: Attributes) -> Result<Attributes> {
        if attributes.inode != self.local {
            return Err(NfsError(SERVERFAULT));
        }
        attributes.inode = Self::encode(self.shard, self.local)?;
        Ok(attributes)
    }
}

fn local_write_group<'a>(
    writes: &[(u64, u64, &'a [u8])],
    entries: &mut [(u64, u64, &'a [u8])],
) -> Result<Option<InodeAddress>> {
    let Some(&(first, _, _)) = writes.first() else {
        return Ok(None);
    };
    let address = InodeAddress::decode(first)?;
    for (entry, &(inode, offset, data)) in entries.iter_mut().zip(writes) {
        let local = InodeAddress::decode(inode)?;
        if local.shard != address.shard {
            return Ok(None);
        }
        *entry = (local.local, offset, data);
    }
    Ok(Some(address))
}

fn group_error(shard: ShardId, failure: WriteGroupError) -> WriteGroupError {
    match failure {
        WriteGroupError::Rejected { inode, error } => match InodeAddress::encode(shard, inode) {
            Ok(inode) => WriteGroupError::Rejected { inode, error },
            Err(error) => WriteGroupError::Failed(error),
        },
        failure => failure,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Observe,
    Modify,
}

/// Supplies the mount namespace and owner admission. A lease covers the actual work.
pub trait MountRouter: Send + Sync + 'static {
    type Lease: Send + 'static;

    fn export_id(&self) -> [u8; 16];
    fn root_attributes(&self) -> Result<Attributes>;
    fn root_lookup(&self, name: &str) -> Result<Option<u64>>;
    fn root_readdir(&self, after: u64, limit: usize) -> Result<DirectoryPage>;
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

    fn run<T>(
        &self,
        inode: u64,
        access: Access,
        run: impl FnOnce(&dyn FileSystem, InodeAddress) -> Result<T>,
    ) -> Result<T> {
        let address = InodeAddress::decode(inode)?;
        self.router
            .with_owner(address.shard, access, |owner, _lease| run(owner, address))
    }

    fn optional<T>(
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

struct RoutedPrepared<R: MountRouter> {
    prepared: Box<dyn PreparedWriteBatch>,
    router: Arc<R>,
    address: InodeAddress,
    lease: R::Lease,
    multiple: bool,
}

struct RoutedRead<L> {
    body: Box<dyn ReadBody>,
    _lease: L,
}

impl<L: Send> ReadBody for RoutedRead<L> {
    fn copy(
        self: Box<Self>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> model::Result<()> {
        let Self { body, _lease } = *self;
        body.copy(offset, length, output)
    }
}

impl<R: MountRouter> PreparedWriteBatch for RoutedPrepared<R> {
    fn publish(self: Box<Self>, check: &dyn Fn(&Attributes) -> Result<()>) -> Result<Vec<usize>> {
        let Self {
            prepared,
            router,
            address,
            lease,
            ..
        } = *self;
        router.check_prepared_owner(address, &lease)?;
        prepared.publish(&|attributes| check(&address.attributes(attributes.clone())?))
    }

    fn publish_group(
        self: Box<Self>,
        check: &dyn Fn(&Attributes) -> Result<()>,
    ) -> WriteGroupResult {
        let Self {
            prepared,
            router,
            address,
            lease,
            multiple,
        } = *self;
        router
            .check_prepared_owner(address, &lease)
            .map_err(WriteGroupError::Failed)?;
        prepared
            .publish_group(&|attrs| {
                let route = if multiple {
                    InodeAddress {
                        local: attrs.inode,
                        ..address
                    }
                } else {
                    address
                };
                check(&route.attributes(attrs.clone())?)
            })
            .map_err(|failure| group_error(address.shard, failure))
    }
}

impl<R: MountRouter> FileSystem for RoutedFileSystem<R> {
    fn export_id(&self) -> [u8; 16] {
        self.router.export_id()
    }

    fn fsid(&self, inode: u64) -> Result<[u8; 16]> {
        if inode == EXPORT_ROOT {
            return Ok(self.export_id());
        }
        self.run(inode, Access::Observe, |owner, address| {
            owner.fsid(address.local)
        })
    }

    fn root(&self) -> u64 {
        EXPORT_ROOT
    }

    fn getattr(&self, inode: u64) -> Result<Attributes> {
        if inode == EXPORT_ROOT {
            return self.router.root_attributes();
        }
        self.run(inode, Access::Observe, |owner, address| {
            address.attributes(owner.getattr(address.local)?)
        })
    }

    fn lookup(&self, directory: u64, name: &str) -> Result<u64> {
        if directory == EXPORT_ROOT {
            if matches!(name, "." | "..") {
                return Ok(EXPORT_ROOT);
            }
            if let Some(inode) = self.router.root_lookup(name)? {
                return Ok(inode);
            }
        }
        self.run(directory, Access::Observe, |owner, address| {
            if name == ".." && address.local == owner.root() {
                return Ok(EXPORT_ROOT);
            }
            InodeAddress::encode(address.shard, owner.lookup(address.local, name)?)
        })
    }

    fn parent(&self, inode: u64) -> Result<u64> {
        if inode == EXPORT_ROOT {
            return Ok(EXPORT_ROOT);
        }
        self.run(inode, Access::Observe, |owner, address| {
            if address.local == owner.root() {
                return Ok(EXPORT_ROOT);
            }
            InodeAddress::encode(address.shard, owner.parent(address.local)?)
        })
    }

    fn readdir(&self, directory: u64, after: u64, limit: usize) -> Result<DirectoryPage> {
        if limit == 0 || limit > DIRECTORY_PAGE_MAX {
            return Err(NfsError(INVAL));
        }
        if directory == EXPORT_ROOT {
            return self.router.root_readdir(after, limit);
        }
        self.run(directory, Access::Observe, |owner, address| {
            let mut page = owner.readdir(address.local, after, limit)?;
            if page.entries.len() > limit {
                return Err(NfsError(SERVERFAULT));
            }
            for entry in &mut page.entries {
                entry.inode = InodeAddress::encode(address.shard, entry.inode)?;
            }
            Ok(page)
        })
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: Kind,
        attributes: &SetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> Result<u64> {
        self.run(directory, Access::Modify, |owner, address| {
            self.router.check_create_name(directory, name)?;
            InodeAddress::encode(
                address.shard,
                owner.create(address.local, name, kind, attributes, exclusive_verifier)?,
            )
        })
    }

    fn remove(&self, directory: u64, name: &str) -> Result<()> {
        self.run(directory, Access::Modify, |owner, address| {
            self.router.check_create_name(directory, name)?;
            owner.remove(address.local, name)
        })
    }

    fn rename(&self, from: u64, source: &str, to: u64, target: &str) -> Result<()> {
        let destination = InodeAddress::decode(to)?;
        if InodeAddress::decode(from)?.shard != destination.shard {
            return Err(NfsError(XDEV));
        }
        self.run(from, Access::Modify, |owner, address| {
            self.router.check_create_name(from, source)?;
            self.router.check_create_name(to, target)?;
            owner.rename(address.local, source, destination.local, target)
        })
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize> {
        self.run(inode, Access::Observe, |owner, address| {
            owner.read(address.local, offset, output)
        })
    }

    fn prepare_read(&self, inode: u64) -> Option<Result<ReadPreparation>> {
        (|| {
            let address = InodeAddress::decode(inode)?;
            self.router
                .with_owner(address.shard, Access::Observe, |owner, lease| {
                    let Some(prepared) = owner.prepare_read(address.local).transpose()? else {
                        return Ok(None);
                    };
                    let attributes = address.attributes(prepared.attributes)?;
                    let body = prepared.body.map(|body| {
                        Box::new(RoutedRead {
                            body,
                            _lease: lease,
                        }) as Box<dyn ReadBody>
                    });
                    Ok(Some(ReadPreparation { attributes, body }))
                })
        })()
        .transpose()
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize> {
        self.run(inode, Access::Modify, |owner, address| {
            owner.write(address.local, offset, input)
        })
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        self.run(inode, Access::Modify, |owner, address| {
            owner.write_checked(address.local, generation, change, offset, input)
        })
    }

    fn write_pair(
        &self,
        inode: u64,
        first_offset: u64,
        first: &[u8],
        second_offset: u64,
        second: &[u8],
    ) -> Option<Result<[usize; 2]>> {
        self.optional(inode, |owner, local| {
            owner.write_pair(local, first_offset, first, second_offset, second)
        })
    }

    fn write_batch_limit(&self, inode: u64) -> Option<Result<usize>> {
        self.optional(inode, |owner, local| owner.write_batch_limit(local))
    }

    fn reserve_write_buffer(&self, inode: u64, bytes: usize) -> Option<Result<Box<dyn Send>>> {
        self.optional(inode, |owner, local| {
            owner.reserve_write_buffer(local, bytes)
        })
    }

    fn wait_for_single_write_capacity(&self, inode: u64, wait: std::time::Duration) {
        let _ = self.run(inode, Access::Modify, |owner, address| {
            owner.wait_for_single_write_capacity(address.local, wait);
            Ok(())
        });
    }

    fn reserve_group_write_buffer(
        &self,
        inode: u64,
        bytes: usize,
        wait: std::time::Duration,
    ) -> Option<Result<Box<dyn Send>>> {
        self.optional(inode, |owner, local| {
            owner.reserve_group_write_buffer(local, bytes, wait)
        })
    }

    fn write_batch(&self, inode: u64, writes: &[(u64, &[u8])]) -> Option<Result<Vec<usize>>> {
        self.optional(inode, |owner, local| owner.write_batch(local, writes))
    }

    fn write_journal_group_checked(
        &self,
        inode: u64,
        writes: &[(u64, &[u8])],
        check: &dyn Fn(&Attributes) -> Result<()>,
    ) -> Option<Result<Vec<usize>>> {
        self.run(inode, Access::Modify, |owner, address| {
            owner
                .write_journal_group_checked(address.local, writes, &|attrs| {
                    check(&address.attributes(attrs.clone())?)
                })
                .transpose()
        })
        .transpose()
    }

    fn write_journal_group_across_inodes_checked(
        &self,
        writes: &[(u64, u64, &[u8])],
        check: &dyn Fn(&Attributes) -> Result<()>,
    ) -> Option<WriteGroupResult> {
        let mut entries = [(0, 0, &[][..]); 4];
        let entries = entries.get_mut(..writes.len())?;
        let address = match local_write_group(writes, entries) {
            Ok(address) => address?,
            Err(error) => return Some(Err(WriteGroupError::Failed(error))),
        };
        match self
            .router
            .with_owner(address.shard, Access::Modify, |owner, _lease| {
                Ok(owner
                    .write_journal_group_across_inodes_checked(entries, &|attrs| {
                        let route = InodeAddress {
                            local: attrs.inode,
                            ..address
                        };
                        check(&route.attributes(attrs.clone())?)
                    })
                    .map(|result| result.map_err(|failure| group_error(address.shard, failure))))
            }) {
            Ok(result) => result,
            Err(error) => Some(Err(WriteGroupError::Failed(error))),
        }
    }

    fn prepare_write_batch(
        &self,
        inode: u64,
        writes: &[(u64, &[u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch>>> {
        (|| {
            let address = InodeAddress::decode(inode)?;
            self.router
                .with_owner(address.shard, Access::Modify, |owner, lease| {
                    let Some(prepared) = owner
                        .prepare_write_batch(address.local, writes)
                        .transpose()?
                    else {
                        return Ok(None);
                    };
                    Ok(Some(Box::new(RoutedPrepared {
                        prepared,
                        router: self.router.clone(),
                        address,
                        lease,
                        multiple: false,
                    }) as Box<dyn PreparedWriteBatch>))
                })
        })()
        .transpose()
    }

    fn can_group_writes(&self, first: u64, second: u64) -> bool {
        matches!((InodeAddress::decode(first), InodeAddress::decode(second)),
            (Ok(a), Ok(b)) if a.shard == b.shard)
    }

    fn prepare_write_group(
        &self,
        writes: &[(u64, u64, &[u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch>>> {
        (|| {
            let mut entries = [(0, 0, &[][..]); 4];
            let Some(entries) = entries.get_mut(..writes.len()) else {
                return Ok(None);
            };
            let Some(address) = local_write_group(writes, entries)? else {
                return Ok(None);
            };
            self.router
                .with_owner(address.shard, Access::Modify, |owner, lease| {
                    Ok(owner
                        .prepare_write_group(entries)
                        .transpose()?
                        .map(|prepared| {
                            Box::new(RoutedPrepared {
                                prepared,
                                router: self.router.clone(),
                                address,
                                lease,
                                multiple: true,
                            }) as Box<dyn PreparedWriteBatch>
                        }))
                })
        })()
        .transpose()
    }

    fn setattr(&self, inode: u64, attributes: &SetAttributes) -> Result<()> {
        self.run(inode, Access::Modify, |owner, address| {
            owner.setattr(address.local, attributes)
        })
    }

    fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        self.run(inode, Access::Observe, |owner, address| {
            owner.commit(address.local, offset, count)
        })
    }

    fn readlink(&self, inode: u64) -> Result<String> {
        self.run(inode, Access::Observe, |owner, address| {
            owner.readlink(address.local)
        })
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()> {
        let destination = InodeAddress::decode(directory)?;
        if InodeAddress::decode(inode)?.shard != destination.shard {
            return Err(NfsError(XDEV));
        }
        self.run(inode, Access::Modify, |owner, address| {
            self.router.check_create_name(directory, name)?;
            owner.link(address.local, destination.local, name)
        })
    }

    fn open(&self, inode: u64) -> Result<()> {
        self.run(inode, Access::Observe, |owner, address| {
            owner.open(address.local)
        })
    }

    fn close(&self, inode: u64) -> Result<()> {
        self.run(inode, Access::Observe, |owner, address| {
            owner.close(address.local)
        })
    }
}
