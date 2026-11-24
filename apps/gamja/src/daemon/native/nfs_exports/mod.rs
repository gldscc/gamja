//! Catalog mount topology and admission for the shared NFS owner adapter.
pub(super) mod placement;

use super::catalog::{Catalog, SlotLease};
use crate::backend::nfs::Export;
use contracts::{
    containers::{Container, Directory, Kind},
    routing::ShardId,
};
use nfs::{
    Attributes, DirectoryEntry, DirectoryPage, FileSystem,
    filesystem::routing::{Access, EXPORT_ROOT, InodeAddress, MountRouter, RoutedFileSystem},
    wire::{DELAY, IO, NfsError, RESOURCE, ROFS, Result, STALE},
};
use std::sync::Arc;

const VIRTUAL_COOKIE: u64 = 1 << 63;

pub(super) struct Exports {
    catalog: Arc<Catalog>,
    root_nfs: Arc<pool::Files>,
    id: [u8; 16],
}

fn error(e: model::Error) -> NfsError {
    NfsError(match e {
        model::Error::NotFound => STALE,
        model::Error::Conflict(_) => DELAY,
        model::Error::ResourceExhausted(_) => RESOURCE,
        _ => IO,
    })
}

impl Exports {
    pub fn new(
        catalog: Arc<Catalog>,
        root_nfs: Arc<pool::Files>,
    ) -> model::Result<RoutedFileSystem<Self>> {
        let id = root_nfs
            .export_id()
            .map_err(|e| model::Error::Backend(Box::new(e)))?;
        Ok(RoutedFileSystem::from_router(Self {
            catalog,
            root_nfs,
            id,
        }))
    }

    fn check_slot_access(container: &Container, access: Access) -> Result<()> {
        if access == Access::Modify && container.read_only {
            return Err(NfsError(ROFS));
        }
        Ok(())
    }
}

impl MountRouter for Exports {
    type Lease = SlotLease;

    fn export_id(&self) -> [u8; 16] {
        self.id
    }

    fn root_attributes(&self) -> Result<Attributes> {
        let mut attributes = Export::new(self.root_nfs.clone())
            .map_err(|_| NfsError(IO))?
            .getattr(EXPORT_ROOT)?;
        attributes.change = attributes
            .change
            .checked_add(self.catalog.epoch().map_err(error)?)
            .ok_or(NfsError(RESOURCE))?;
        if self.catalog.slot(0).is_err() {
            attributes.mode = 0o555;
        }
        Ok(attributes)
    }

    fn root_lookup(&self, name: &str) -> Result<Option<u64>> {
        match self.catalog.share(name) {
            Ok(c) if c.slot != 0 => InodeAddress::encode(ShardId(c.slot), EXPORT_ROOT).map(Some),
            Ok(_) | Err(model::Error::NotFound) => Ok(None),
            Err(e) => Err(error(e)),
        }
    }

    fn root_readdir(&self, after: u64, limit: usize) -> Result<DirectoryPage> {
        let mut page = DirectoryPage {
            entries: Vec::new(),
            eof: true,
        };
        if after < VIRTUAL_COOKIE && self.catalog.slot(0).is_ok() {
            page = self.with_owner(ShardId(0), Access::Observe, |owner, _lease| {
                owner.readdir(EXPORT_ROOT, after, limit)
            })?;
            if !page.eof || page.entries.len() == limit {
                page.eof = false;
                return Ok(page);
            }
        }
        let mut shares = self.catalog.containers(Kind::Share).map_err(error)?;
        shares.sort_unstable_by_key(|c| c.slot);
        for c in shares
            .into_iter()
            .filter(|c| c.slot != 0 && VIRTUAL_COOKIE + u64::from(c.slot) > after)
        {
            if page.entries.len() == limit {
                page.eof = false;
                break;
            }
            page.entries.push(DirectoryEntry {
                cookie: VIRTUAL_COOKIE + u64::from(c.slot),
                name: c.name,
                inode: InodeAddress::encode(ShardId(c.slot), EXPORT_ROOT)?,
            });
        }
        Ok(page)
    }

    fn with_owner<T>(
        &self,
        shard: ShardId,
        access: Access,
        run: impl FnOnce(&dyn FileSystem, SlotLease) -> Result<T>,
    ) -> Result<T> {
        let (c, lease) = self.catalog.enter_slot(shard.0).map_err(error)?;
        Self::check_slot_access(&c, access)?;
        let filesystem = self.catalog.filesystem(&c).map_err(error)?;
        let owner = Export::native(filesystem).map_err(|_| NfsError(IO))?;
        run(&owner, lease)
    }

    fn check_create_name(&self, directory: u64, name: &str) -> Result<()> {
        if directory == EXPORT_ROOT && self.catalog.reserved(name) {
            return Err(NfsError(DELAY));
        }
        Ok(())
    }

    fn check_prepared_owner(&self, address: InodeAddress, lease: &SlotLease) -> Result<()> {
        let container = self
            .catalog
            .slot_for_dataset(address.shard.0, lease.dataset)
            .map_err(error)?;
        Self::check_slot_access(&container, Access::Modify)
    }
}
