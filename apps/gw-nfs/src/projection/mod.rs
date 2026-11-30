//! Zero-copy unified projection exports (`/proj/<projection_id>`) over `ProjectionPort` + `FilesPort`.

mod quarantine;

use crate::shield::QuarantineSet;
use contracts::{
    files::FilesPort,
    routing::ShardId,
    unified_view::{
        ProjectionId, ProjectionPort,
        files_adapter::{ProjectedFilesAdapter, map_proj_error},
    },
};
use model::{Error, MutexExt, Result as ModelResult};
use nfs::{
    Attributes, DirectoryEntry, DirectoryPage, FileSystem, Kind, PreparedWriteBatch, SetAttributes,
    filesystem::routing::{DIRECTORY_PAGE_MAX, EXPORT_ROOT, InodeAddress},
    remote::{RemoteExport, RemoteExports},
    wire::{EXIST, INVAL, NOENT, NfsError, ROFS, Result as NfsResult, STALE, XDEV},
};
use quarantine::QuarantineFilesDecorator;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

const ROOT_INODE: u64 = 1;
const PROJ_ROOT_SHARD: u32 = 0x00F0_0000;
const PROJ_FIRST_SHARD: u32 = PROJ_ROOT_SHARD + 1;
const PROJ_MAX_SHARD: u32 = 0x00FF_FFFF;
const PROJ_ROOT_COOKIE: u64 = u64::MAX - 1;

/// RBAC context and [`ProjectionPort`] backing `/proj/<id>` exports in `gamja-gw-nfs`.
#[derive(Clone)]
pub struct ProjectionMountContext {
    pub port: Arc<dyn ProjectionPort>,
    pub principal: String,
    pub roles: Vec<String>,
    pub per_projection_principals: BTreeMap<ProjectionId, (String, Vec<String>)>,
}

impl ProjectionMountContext {
    pub fn new(
        port: Arc<dyn ProjectionPort>,
        principal: impl Into<String>,
        roles: Vec<String>,
    ) -> Self {
        Self {
            port,
            principal: principal.into(),
            roles,
            per_projection_principals: BTreeMap::new(),
        }
    }

    pub fn with_projection_principal(
        mut self,
        projection_id: ProjectionId,
        principal: impl Into<String>,
        roles: Vec<String>,
    ) -> Self {
        self.per_projection_principals
            .insert(projection_id, (principal.into(), roles));
        self
    }

    fn identity_for(&self, id: &ProjectionId) -> (&str, &[String]) {
        match self.per_projection_principals.get(id) {
            Some((principal, roles)) => (principal.as_str(), roles.as_slice()),
            None => (self.principal.as_str(), self.roles.as_slice()),
        }
    }
}

struct SlotTable {
    next_shard: u32,
    by_id: BTreeMap<ProjectionId, (ShardId, Arc<RemoteExport>)>,
    by_shard: BTreeMap<ShardId, ProjectionId>,
}

struct ProjectionExportsState {
    ctx: ProjectionMountContext,
    slots: Mutex<SlotTable>,
    read_only: bool,
    quarantine: Arc<QuarantineSet>,
}

impl ProjectionExportsState {
    fn new(ctx: ProjectionMountContext, read_only: bool, quarantine: Arc<QuarantineSet>) -> Self {
        Self {
            ctx,
            slots: Mutex::new(SlotTable {
                next_shard: PROJ_FIRST_SHARD,
                by_id: BTreeMap::new(),
                by_shard: BTreeMap::new(),
            }),
            read_only,
            quarantine,
        }
    }

    fn export_for_id(&self, id: &ProjectionId) -> NfsResult<(ShardId, Arc<RemoteExport>)> {
        let mut table = self.slots.lock_or_recover();
        if let Some((shard, export)) = table.by_id.get(id) {
            return Ok((*shard, Arc::clone(export)));
        }
        if table.next_shard > PROJ_MAX_SHARD {
            return Err(NfsError(nfs::wire::RESOURCE));
        }
        let shard = ShardId(table.next_shard);
        table.next_shard += 1;
        let (principal, roles) = self.ctx.identity_for(id);
        let adapter = ProjectedFilesAdapter::new(
            Arc::clone(&self.ctx.port),
            id.clone(),
            principal.to_owned(),
            roles.to_vec(),
        )
        .with_cursor_paging(true);
        let port = Arc::new(QuarantineFilesDecorator::new(
            adapter,
            principal.to_owned(),
            Arc::clone(&self.quarantine),
        )) as Arc<dyn FilesPort>;
        let export = Arc::new(RemoteExport::new(port)?);
        table.by_id.insert(id.clone(), (shard, Arc::clone(&export)));
        table.by_shard.insert(shard, id.clone());
        Ok((shard, export))
    }

    fn export_for_shard(&self, shard: ShardId) -> NfsResult<Arc<RemoteExport>> {
        let table = self.slots.lock_or_recover();
        let id = table.by_shard.get(&shard).ok_or(NfsError(STALE))?;
        table
            .by_id
            .get(id)
            .map(|(_, e)| Arc::clone(e))
            .ok_or(NfsError(STALE))
    }

    fn list_accessible(&self) -> NfsResult<Vec<(ProjectionId, ShardId, Arc<RemoteExport>)>> {
        let projections = self.ctx.port.list_projections().map_err(map_model_to_nfs)?;
        let mut out = Vec::new();
        for pref in projections {
            let (shard, export) = self.export_for_id(&pref.projection_id)?;
            if export.getattr(ROOT_INODE).is_ok() {
                out.push((pref.projection_id, shard, export));
            }
        }
        out.sort_unstable_by_key(|(_, shard, _)| shard.0);
        Ok(out)
    }
}

/// Unified NFSv4 [`FileSystem`] routing standard shares via [`RemoteExports`] and
/// mounted zero-copy projections under `/proj/<projection_id>`.
pub struct UnifiedExports {
    base: RemoteExports,
    projections: Option<ProjectionExportsState>,
    proj_dir_inode: u64,
}

impl UnifiedExports {
    pub fn new(
        base: RemoteExports,
        projections: Option<ProjectionMountContext>,
        read_only: bool,
    ) -> ModelResult<Self> {
        Self::new_with_quarantine(
            base,
            projections,
            read_only,
            Arc::new(QuarantineSet::default()),
        )
    }

    pub fn new_with_quarantine(
        base: RemoteExports,
        projections: Option<ProjectionMountContext>,
        read_only: bool,
        quarantine: Arc<QuarantineSet>,
    ) -> ModelResult<Self> {
        let proj_dir_inode = InodeAddress::encode(ShardId(PROJ_ROOT_SHARD), EXPORT_ROOT)
            .map_err(|_| Error::InvalidArgument("invalid projection root inode"))?;
        Ok(Self {
            base,
            projections: projections
                .map(|ctx| ProjectionExportsState::new(ctx, read_only, quarantine)),
            proj_dir_inode,
        })
    }

    fn proj_state(&self) -> NfsResult<&ProjectionExportsState> {
        self.projections.as_ref().ok_or(NfsError(NOENT))
    }

    fn with_projection<T>(
        &self,
        inode: u64,
        modifying: bool,
        run: impl FnOnce(ShardId, u64, &RemoteExport) -> NfsResult<T>,
    ) -> NfsResult<Option<T>> {
        let addr = InodeAddress::decode(inode)?;
        if addr.shard.0 < PROJ_ROOT_SHARD {
            return Ok(None);
        }
        let state = self.proj_state()?;
        if addr.shard.0 == PROJ_ROOT_SHARD {
            if modifying {
                return Err(NfsError(ROFS));
            }
            return Err(NfsError(INVAL));
        }
        if modifying && state.read_only {
            return Err(NfsError(ROFS));
        }
        let export = state.export_for_shard(addr.shard)?;
        run(addr.shard, addr.local, &export).map(Some)
    }
}

struct ProjPreparedBatch<'a> {
    inner: Box<dyn PreparedWriteBatch + 'a>,
    shard: ShardId,
}

impl PreparedWriteBatch for ProjPreparedBatch<'_> {
    fn publish(
        self: Box<Self>,
        check: &dyn Fn(&Attributes) -> NfsResult<()>,
    ) -> NfsResult<Vec<usize>> {
        let shard = self.shard;
        self.inner.publish(&|attrs| {
            let mut qualified = attrs.clone();
            qualified.inode = InodeAddress::encode(shard, attrs.inode)?;
            check(&qualified)
        })
    }
}

impl FileSystem for UnifiedExports {
    fn export_id(&self) -> [u8; 16] {
        self.base.export_id()
    }

    fn fsid(&self, inode: u64) -> NfsResult<[u8; 16]> {
        if inode == self.proj_dir_inode {
            return Ok(self.export_id());
        }
        if let Some(res) = self.with_projection(inode, false, |_, local, e| e.fsid(local))? {
            return Ok(res);
        }
        self.base.fsid(inode)
    }

    fn root(&self) -> u64 {
        self.base.root()
    }

    fn getattr(&self, inode: u64) -> NfsResult<Attributes> {
        if inode == EXPORT_ROOT {
            let mut attrs = self.base.getattr(EXPORT_ROOT)?;
            if self.projections.is_some() {
                attrs.nlink = attrs.nlink.saturating_add(1);
            }
            return Ok(attrs);
        }
        if inode == self.proj_dir_inode {
            let state = self.proj_state()?;
            let count = state.list_accessible()?.len();
            return Ok(Attributes {
                inode: self.proj_dir_inode,
                generation: 1,
                kind: Kind::Directory,
                size: 0,
                mode: 0o555,
                uid: 0,
                gid: 0,
                nlink: 2 + count as u32,
                change: (count as u64).max(1),
                atime: nfs::Time::default(),
                mtime: nfs::Time::default(),
                ctime: nfs::Time::default(),
                exclusive_verifier: None,
            });
        }
        if let Some(mut attrs) =
            self.with_projection(inode, false, |_, local, e| e.getattr(local))?
        {
            attrs.inode = inode;
            return Ok(attrs);
        }
        self.base.getattr(inode)
    }

    fn lookup(&self, directory: u64, name: &str) -> NfsResult<u64> {
        if directory == EXPORT_ROOT && name == "proj" && self.projections.is_some() {
            return match self.base.lookup(EXPORT_ROOT, "proj") {
                Ok(existing) => Ok(existing),
                Err(NfsError(NOENT)) => Ok(self.proj_dir_inode),
                Err(err) => Err(err),
            };
        }
        if directory == self.proj_dir_inode {
            let state = self.proj_state()?;
            if name == "." {
                return Ok(self.proj_dir_inode);
            }
            if name == ".." {
                return Ok(EXPORT_ROOT);
            }
            let id = ProjectionId::parse(name).map_err(|_| NfsError(NOENT))?;
            let (shard, export) = state.export_for_id(&id)?;
            // Enforce RBAC read permission at mountpoint lookup time.
            let _ = export.getattr(export.root())?;
            return InodeAddress::encode(shard, export.root());
        }
        let addr = InodeAddress::decode(directory)?;
        if addr.shard.0 >= PROJ_FIRST_SHARD {
            let state = self.proj_state()?;
            let export = state.export_for_shard(addr.shard)?;
            if name == ".." && addr.local == export.root() {
                return Ok(self.proj_dir_inode);
            }
            let child = export.lookup(addr.local, name)?;
            return InodeAddress::encode(addr.shard, child);
        }
        self.base.lookup(directory, name)
    }

    fn parent(&self, inode: u64) -> NfsResult<u64> {
        if inode == self.proj_dir_inode {
            return Ok(EXPORT_ROOT);
        }
        if let Some(res) = self.with_projection(inode, false, |shard, local, e| {
            if local == e.root() {
                Ok(self.proj_dir_inode)
            } else {
                InodeAddress::encode(shard, e.parent(local)?)
            }
        })? {
            return Ok(res);
        }
        self.base.parent(inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> NfsResult<DirectoryPage> {
        if limit == 0 || limit > DIRECTORY_PAGE_MAX {
            return Err(NfsError(INVAL));
        }
        if directory == EXPORT_ROOT {
            if after_cookie >= PROJ_ROOT_COOKIE {
                return Ok(DirectoryPage {
                    entries: Vec::new(),
                    eof: true,
                });
            }
            let mut page = self.base.readdir(EXPORT_ROOT, after_cookie, limit)?;
            if self.projections.is_some() && page.eof {
                if page.entries.len() < limit {
                    page.entries.push(DirectoryEntry {
                        cookie: PROJ_ROOT_COOKIE,
                        name: "proj".to_owned(),
                        inode: self.proj_dir_inode,
                    });
                } else {
                    page.eof = false;
                }
            }
            return Ok(page);
        }
        if directory == self.proj_dir_inode {
            let state = self.proj_state()?;
            let accessible = state.list_accessible()?;
            let mut entries = Vec::new();
            for (id, shard, export) in accessible {
                let cookie = u64::from(shard.0);
                if cookie <= after_cookie {
                    continue;
                }
                if entries.len() == limit {
                    return Ok(DirectoryPage {
                        entries,
                        eof: false,
                    });
                }
                entries.push(DirectoryEntry {
                    cookie,
                    name: id.as_str().to_owned(),
                    inode: InodeAddress::encode(shard, export.root())?,
                });
            }
            return Ok(DirectoryPage { entries, eof: true });
        }
        if let Some(mut page) = self.with_projection(directory, false, |shard, local, e| {
            let mut page = e.readdir(local, after_cookie, limit)?;
            for entry in &mut page.entries {
                entry.inode = InodeAddress::encode(shard, entry.inode)?;
            }
            Ok(page)
        })? {
            if page.entries.len() > limit {
                page.entries.truncate(limit);
                page.eof = false;
            }
            return Ok(page);
        }
        self.base.readdir(directory, after_cookie, limit)
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: Kind,
        attributes: &SetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> NfsResult<u64> {
        if directory == EXPORT_ROOT && name == "proj" && self.projections.is_some() {
            return Err(NfsError(EXIST));
        }
        if directory == self.proj_dir_inode {
            return Err(NfsError(ROFS));
        }
        if let Some(inode) = self.with_projection(directory, true, |shard, local, e| {
            let created = e.create(local, name, kind, attributes, exclusive_verifier)?;
            InodeAddress::encode(shard, created)
        })? {
            return Ok(inode);
        }
        self.base
            .create(directory, name, kind, attributes, exclusive_verifier)
    }

    fn remove(&self, directory: u64, name: &str) -> NfsResult<()> {
        if directory == EXPORT_ROOT && name == "proj" && self.projections.is_some() {
            return Err(NfsError(ROFS));
        }
        if directory == self.proj_dir_inode {
            return Err(NfsError(ROFS));
        }
        if let Some(()) =
            self.with_projection(directory, true, |_, local, e| e.remove(local, name))?
        {
            return Ok(());
        }
        self.base.remove(directory, name)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> NfsResult<()> {
        if source_directory == self.proj_dir_inode || target_directory == self.proj_dir_inode {
            return Err(NfsError(ROFS));
        }
        let src_addr = InodeAddress::decode(source_directory)?;
        let dst_addr = InodeAddress::decode(target_directory)?;
        if src_addr.shard.0 >= PROJ_FIRST_SHARD || dst_addr.shard.0 >= PROJ_FIRST_SHARD {
            if src_addr.shard != dst_addr.shard {
                return Err(NfsError(XDEV));
            }
            return self
                .with_projection(source_directory, true, |_, local, e| {
                    e.rename(local, source, dst_addr.local, target)
                })?
                .ok_or(NfsError(STALE));
        }
        self.base
            .rename(source_directory, source, target_directory, target)
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> NfsResult<usize> {
        if let Some(n) =
            self.with_projection(inode, false, |_, local, e| e.read(local, offset, output))?
        {
            return Ok(n);
        }
        self.base.read(inode, offset, output)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> NfsResult<usize> {
        if let Some(n) =
            self.with_projection(inode, true, |_, local, e| e.write(local, offset, input))?
        {
            return Ok(n);
        }
        self.base.write(inode, offset, input)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> NfsResult<usize> {
        if let Some(n) = self.with_projection(inode, true, |_, local, e| {
            e.write_checked(local, generation, change, offset, input)
        })? {
            return Ok(n);
        }
        self.base
            .write_checked(inode, generation, change, offset, input)
    }

    fn write_batch_limit(&self, inode: u64) -> Option<NfsResult<usize>> {
        match InodeAddress::decode(inode) {
            Ok(addr) if addr.shard.0 >= PROJ_FIRST_SHARD => self
                .with_projection(inode, true, |_, local, e| {
                    e.write_batch_limit(local).transpose()
                })
                .transpose()
                .and_then(|res| res.transpose()),
            _ => self.base.write_batch_limit(inode),
        }
    }

    fn prepare_write_batch<'a>(
        &self,
        inode: u64,
        writes: &[(u64, &'a [u8])],
    ) -> Option<NfsResult<Box<dyn PreparedWriteBatch + 'a>>> {
        let Ok(addr) = InodeAddress::decode(inode) else {
            return self.base.prepare_write_batch(inode, writes);
        };
        if addr.shard.0 < PROJ_FIRST_SHARD {
            return self.base.prepare_write_batch(inode, writes);
        }
        let Ok(state) = self.proj_state() else {
            return Some(Err(NfsError(STALE)));
        };
        if state.read_only {
            return Some(Err(NfsError(ROFS)));
        }
        let export = match state.export_for_shard(addr.shard) {
            Ok(e) => e,
            Err(err) => return Some(Err(err)),
        };
        export.prepare_write_batch(addr.local, writes).map(|res| {
            res.map(|inner| {
                Box::new(ProjPreparedBatch {
                    inner,
                    shard: addr.shard,
                }) as Box<dyn PreparedWriteBatch + 'a>
            })
        })
    }

    fn setattr(&self, inode: u64, attributes: &SetAttributes) -> NfsResult<()> {
        if let Some(()) =
            self.with_projection(inode, true, |_, local, e| e.setattr(local, attributes))?
        {
            return Ok(());
        }
        self.base.setattr(inode, attributes)
    }

    fn commit(&self, inode: u64, offset: u64, count: u32) -> NfsResult<()> {
        if let Some(()) =
            self.with_projection(inode, true, |_, local, e| e.commit(local, offset, count))?
        {
            return Ok(());
        }
        self.base.commit(inode, offset, count)
    }

    fn readlink(&self, inode: u64) -> NfsResult<String> {
        if let Some(target) = self.with_projection(inode, false, |_, local, e| e.readlink(local))? {
            return Ok(target);
        }
        self.base.readlink(inode)
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> NfsResult<()> {
        if inode == self.proj_dir_inode || directory == self.proj_dir_inode {
            return Err(NfsError(ROFS));
        }
        let src_addr = InodeAddress::decode(inode)?;
        let dst_addr = InodeAddress::decode(directory)?;
        if src_addr.shard.0 >= PROJ_FIRST_SHARD || dst_addr.shard.0 >= PROJ_FIRST_SHARD {
            if src_addr.shard != dst_addr.shard {
                return Err(NfsError(XDEV));
            }
            return self
                .with_projection(inode, true, |_, local, e| {
                    e.link(local, dst_addr.local, name)
                })?
                .ok_or(NfsError(STALE));
        }
        self.base.link(inode, directory, name)
    }

    fn open(&self, inode: u64) -> NfsResult<()> {
        if let Some(()) = self.with_projection(inode, false, |_, local, e| e.open(local))? {
            return Ok(());
        }
        self.base.open(inode)
    }

    fn close(&self, inode: u64) -> NfsResult<()> {
        if let Some(()) = self.with_projection(inode, false, |_, local, e| e.close(local))? {
            return Ok(());
        }
        self.base.close(inode)
    }
}

fn map_model_to_nfs(error: Error) -> NfsError {
    nfs::remote::map_files_error(map_proj_error(error))
}
