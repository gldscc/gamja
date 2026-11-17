//! Stable virtual file handles over independent pool filesystems.
use super::catalog::{Catalog, INODE_BITS, INODE_MAX};
use crate::backend::nfs::Export;
use contracts::containers::{Directory, Kind};
use nfs::{
    Attributes, DirectoryEntry, DirectoryPage, FileSystem, Kind as NodeKind, SetAttributes, wire::*,
};
use std::sync::Arc;
const VIRTUAL_COOKIE: u64 = 1 << 63;
pub(super) struct Exports {
    catalog: Arc<Catalog>,
    legacy: Arc<pool::Files>,
    id: [u8; 16],
}
struct RoutedPrepared {
    prepared: Box<dyn nfs::PreparedWriteBatch>,
    catalog: Arc<Catalog>,
    slot: u32,
    dataset: u64,
    _lease: Box<dyn Send>,
}
impl nfs::PreparedWriteBatch for RoutedPrepared {
    fn publish(self: Box<Self>, check: &dyn Fn(&Attributes) -> Result<()>) -> Result<Vec<usize>> {
        let current = self.catalog.slot(self.slot).map_err(error)?;
        if current.dataset != self.dataset {
            return Err(NfsError(STALE));
        }
        if current.read_only {
            return Err(NfsError(ROFS));
        }
        self.prepared.publish(&|attrs| {
            let mut attrs = attrs.clone();
            attrs.inode = encode(self.slot, attrs.inode)?;
            check(&attrs)
        })
    }
}
fn error(e: model::Error) -> NfsError {
    NfsError(match e {
        model::Error::NotFound => STALE,
        model::Error::Conflict(_) => DELAY,
        model::Error::ResourceExhausted(_) => RESOURCE,
        _ => IO,
    })
}
fn encode(slot: u32, inode: u64) -> Result<u64> {
    if inode > INODE_MAX {
        return Err(NfsError(RESOURCE));
    }
    Ok(((slot as u64) << INODE_BITS) | inode)
}
impl Exports {
    pub fn new(catalog: Arc<Catalog>, legacy: Arc<pool::Files>) -> model::Result<Self> {
        let id = legacy
            .export_id()
            .map_err(|e| model::Error::Backend(Box::new(e)))?;
        Ok(Self {
            catalog,
            legacy,
            id,
        })
    }
    fn run<T>(
        &self,
        inode: u64,
        write: bool,
        f: impl FnOnce(&dyn FileSystem, u64, u32) -> Result<T>,
    ) -> Result<T> {
        let slot = (inode >> INODE_BITS) as u32;
        let c = self.catalog.slot(slot).map_err(error)?;
        let _lease = self
            .catalog
            .enter(model::DatasetId(c.dataset))
            .map_err(error)?;
        // Recheck after admission: a deleted name may already have a new incarnation.
        if self.catalog.slot(slot).map_err(error)?.dataset != c.dataset {
            return Err(NfsError(STALE));
        }
        if write && c.read_only {
            return Err(NfsError(ROFS));
        }
        let files = self.catalog.filesystem(&c).map_err(error)?;
        let export = Export::new(files).map_err(|_| NfsError(IO))?;
        f(&export, inode & INODE_MAX, slot)
    }
    fn name(&self, directory: u64, name: &str) -> Result<()> {
        if directory == 1 && self.catalog.reserved(name) {
            return Err(NfsError(DELAY));
        }
        Ok(())
    }
}
impl FileSystem for Exports {
    fn export_id(&self) -> [u8; 16] {
        self.id
    }
    fn fsid(&self, inode: u64) -> Result<[u8; 16]> {
        if inode == 1 {
            return Ok(self.id);
        }
        self.run(inode, false, |f, i, _| f.fsid(i))
    }
    fn root(&self) -> u64 {
        1
    }
    fn getattr(&self, inode: u64) -> Result<Attributes> {
        let mut a = if inode == 1 {
            Export::new(self.legacy.clone())
                .map_err(|_| NfsError(IO))?
                .getattr(1)?
        } else {
            self.run(inode, false, |f, i, s| {
                let mut a = f.getattr(i)?;
                a.inode = encode(s, a.inode)?;
                Ok(a)
            })?
        };
        if inode == 1 {
            a.change = a
                .change
                .checked_add(self.catalog.epoch().map_err(error)?)
                .ok_or(NfsError(RESOURCE))?;
            if self.catalog.slot(0).is_err() {
                a.mode = 0o555;
            }
        }
        Ok(a)
    }
    fn lookup(&self, d: u64, name: &str) -> Result<u64> {
        if d == 1
            && name != "."
            && name != ".."
            && let Ok(c) = self.catalog.share(name)
            && c.slot != 0
        {
            return encode(c.slot, 1);
        }
        if d == 1 && matches!(name, "." | "..") {
            return Ok(1);
        }
        if name == ".." && d & INODE_MAX == 1 {
            return Ok(1);
        }
        self.run(d, false, |f, i, s| encode(s, f.lookup(i, name)?))
    }
    fn parent(&self, i: u64) -> Result<u64> {
        if i & INODE_MAX == 1 {
            return Ok(1);
        }
        self.run(i, false, |f, i, s| encode(s, f.parent(i)?))
    }
    fn readdir(&self, d: u64, after: u64, limit: usize) -> Result<DirectoryPage> {
        if limit == 0 || limit > 128 {
            return Err(NfsError(INVAL));
        }
        if d != 1 {
            return self.run(d, false, |f, i, s| {
                let mut page = f.readdir(i, after, limit)?;
                for e in &mut page.entries {
                    e.inode = encode(s, e.inode)?;
                }
                Ok(page)
            });
        }
        let mut page = DirectoryPage {
            entries: Vec::new(),
            eof: true,
        };
        if after < VIRTUAL_COOKIE && self.catalog.slot(0).is_ok() {
            page = self.run(1, false, |f, i, _| f.readdir(i, after, limit))?;
            if !page.eof || page.entries.len() == limit {
                page.eof = false;
                return Ok(page);
            }
        }
        let mut shares = self.catalog.containers(Kind::Share).map_err(error)?;
        shares.sort_by_key(|c| c.slot);
        for c in shares
            .into_iter()
            .filter(|c| c.slot != 0 && VIRTUAL_COOKIE + c.slot as u64 > after)
        {
            if page.entries.len() == limit {
                page.eof = false;
                break;
            }
            page.entries.push(DirectoryEntry {
                cookie: VIRTUAL_COOKIE + c.slot as u64,
                name: c.name,
                inode: encode(c.slot, 1)?,
            });
        }
        Ok(page)
    }
    fn create(
        &self,
        d: u64,
        name: &str,
        kind: NodeKind,
        a: &SetAttributes,
        v: Option<[u8; 8]>,
    ) -> Result<u64> {
        self.run(d, true, |f, i, s| {
            self.name(d, name)?;
            encode(s, f.create(i, name, kind, a, v)?)
        })
    }
    fn remove(&self, d: u64, name: &str) -> Result<()> {
        self.run(d, true, |f, i, _| {
            self.name(d, name)?;
            f.remove(i, name)
        })
    }
    fn rename(&self, d: u64, name: &str, to: u64, target: &str) -> Result<()> {
        if d >> INODE_BITS != to >> INODE_BITS {
            return Err(NfsError(XDEV));
        }
        self.run(d, true, |f, i, _| {
            self.name(d, name)?;
            self.name(to, target)?;
            f.rename(i, name, to & INODE_MAX, target)
        })
    }
    fn read(&self, i: u64, o: u64, out: &mut [u8]) -> Result<usize> {
        self.run(i, false, |f, i, _| f.read(i, o, out))
    }
    fn write(&self, i: u64, o: u64, input: &[u8]) -> Result<usize> {
        self.run(i, true, |f, i, _| f.write(i, o, input))
    }
    fn write_pair(
        &self,
        inode: u64,
        first_offset: u64,
        first: &[u8],
        second_offset: u64,
        second: &[u8],
    ) -> Option<Result<[usize; 2]>> {
        self.run(inode, true, |files, local, _| {
            files
                .write_pair(local, first_offset, first, second_offset, second)
                .transpose()
        })
        .transpose()
    }
    fn write_batch_limit(&self, inode: u64) -> Option<Result<usize>> {
        self.run(inode, true, |files, local, _| {
            files.write_batch_limit(local).transpose()
        })
        .transpose()
    }
    fn reserve_write_buffer(&self, inode: u64, bytes: usize) -> Option<Result<Box<dyn Send>>> {
        self.run(inode, true, |files, local, _| {
            files.reserve_write_buffer(local, bytes).transpose()
        })
        .transpose()
    }
    fn write_batch(&self, inode: u64, writes: &[(u64, &[u8])]) -> Option<Result<Vec<usize>>> {
        self.run(inode, true, |files, local, _| {
            files.write_batch(local, writes).transpose()
        })
        .transpose()
    }
    fn prepare_write_batch(
        &self,
        inode: u64,
        writes: &[(u64, &[u8])],
    ) -> Option<Result<Box<dyn nfs::PreparedWriteBatch>>> {
        (|| {
            let slot = (inode >> INODE_BITS) as u32;
            let c = self.catalog.slot(slot).map_err(error)?;
            let lease = self
                .catalog
                .enter(model::DatasetId(c.dataset))
                .map_err(error)?;
            if self.catalog.slot(slot).map_err(error)?.dataset != c.dataset {
                return Err(NfsError(STALE));
            }
            if c.read_only {
                return Err(NfsError(ROFS));
            }
            let files = self.catalog.filesystem(&c).map_err(error)?;
            let export = Export::new(files).map_err(|_| NfsError(IO))?;
            let Some(prepared) = export.prepare_write_batch(inode & INODE_MAX, writes) else {
                return Ok(None);
            };
            Ok(Some(Box::new(RoutedPrepared {
                prepared: prepared?,
                catalog: self.catalog.clone(),
                slot,
                dataset: c.dataset,
                _lease: Box::new(lease),
            }) as Box<dyn nfs::PreparedWriteBatch>))
        })()
        .transpose()
    }
    fn setattr(&self, i: u64, a: &SetAttributes) -> Result<()> {
        self.run(i, true, |f, i, _| f.setattr(i, a))
    }
    fn commit(&self, i: u64, o: u64, c: u32) -> Result<()> {
        self.run(i, false, |f, i, _| f.commit(i, o, c))
    }
    fn readlink(&self, i: u64) -> Result<String> {
        self.run(i, false, |f, i, _| f.readlink(i))
    }
    fn link(&self, i: u64, d: u64, name: &str) -> Result<()> {
        if i >> INODE_BITS != d >> INODE_BITS {
            return Err(NfsError(XDEV));
        }
        self.run(i, true, |f, i, _| {
            self.name(d, name)?;
            f.link(i, d & INODE_MAX, name)
        })
    }
    fn open(&self, i: u64) -> Result<()> {
        self.run(i, false, |f, i, _| f.open(i))
    }
    fn close(&self, i: u64) -> Result<()> {
        self.run(i, false, |f, i, _| f.close(i))
    }
}
