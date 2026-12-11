//! Projection mount RBAC context and wait-free `ArcSwap`-backed shard/export slot table.

use super::{PROJ_FIRST_SHARD, PROJ_MAX_SHARD};
use crate::quarantine::QuarantineFilesDecorator;
use arc_swap::ArcSwap;
use contracts::files::ROOT_INODE;
use contracts::{
    QuarantineSet,
    files::FilesPort,
    routing::ShardId,
    unified_view::{ProjectionId, ProjectionPort, files_adapter::ProjectedFilesAdapter},
};
use gateway_kit::security::SecuritySyncTracker;
use nfs::{
    FileSystem,
    remote::RemoteExport,
    wire::{NfsError, RESOURCE, Result as NfsResult, STALE},
};
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc};

const PROJ_SHARD_SPAN: u32 = PROJ_MAX_SHARD - PROJ_FIRST_SHARD + 1;

fn deterministic_base_shard(id: &ProjectionId) -> u32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja/nfs/projection-shard/v1\0");
    hasher.update(id.as_str().as_bytes());
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let raw = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    PROJ_FIRST_SHARD + (raw % PROJ_SHARD_SPAN)
}

fn allocate_deterministic_shard(
    by_shard: &BTreeMap<ShardId, (ProjectionId, Arc<RemoteExport>)>,
    id: &ProjectionId,
) -> NfsResult<ShardId> {
    let base_offset = deterministic_base_shard(id) - PROJ_FIRST_SHARD;
    for probe in 0..PROJ_SHARD_SPAN {
        let candidate = ShardId(PROJ_FIRST_SHARD + ((base_offset + probe) % PROJ_SHARD_SPAN));
        match by_shard.get(&candidate) {
            None => return Ok(candidate),
            Some((owner, _)) if owner == id => return Ok(candidate),
            Some(_) => {}
        }
    }
    Err(NfsError(RESOURCE))
}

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

    fn identity_for(&self, id: &ProjectionId) -> (&str, &[String]) {
        match self.per_projection_principals.get(id) {
            Some((principal, roles)) => (principal.as_str(), roles.as_slice()),
            None => (self.principal.as_str(), self.roles.as_slice()),
        }
    }
}

#[derive(Clone)]
struct SlotTable {
    by_id: BTreeMap<ProjectionId, (ShardId, Arc<RemoteExport>)>,
    by_shard: BTreeMap<ShardId, (ProjectionId, Arc<RemoteExport>)>,
}

pub(super) struct ProjectionExportsState {
    ctx: ProjectionMountContext,
    slots: ArcSwap<SlotTable>,
    mount_lock: Mutex<()>,
    pub(super) read_only: bool,
    quarantine: Arc<QuarantineSet>,
    sync_tracker: Arc<SecuritySyncTracker>,
}

impl ProjectionExportsState {
    pub(super) fn new(
        ctx: ProjectionMountContext,
        read_only: bool,
        quarantine: Arc<QuarantineSet>,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Self {
        Self {
            ctx,
            slots: ArcSwap::from_pointee(SlotTable {
                by_id: BTreeMap::new(),
                by_shard: BTreeMap::new(),
            }),
            mount_lock: Mutex::new(()),
            read_only,
            quarantine,
            sync_tracker,
        }
    }

    fn sync_known_projections(&self) -> NfsResult<Vec<ProjectionId>> {
        let mut projections = self.ctx.port.list_projections().map_err(NfsError::from)?;
        projections.sort_unstable_by(|a, b| a.projection_id.as_str().cmp(b.projection_id.as_str()));
        let ids: Vec<ProjectionId> = projections.into_iter().map(|p| p.projection_id).collect();
        if ids.is_empty() {
            return Ok(ids);
        }
        let current = self.slots.load();
        if ids.iter().all(|id| current.by_id.contains_key(id)) {
            return Ok(ids);
        }
        let mut built = Vec::new();
        for id in &ids {
            if !current.by_id.contains_key(id) {
                built.push((id.clone(), self.build_export(id)?));
            }
        }
        let _mount = self.mount_lock.lock();
        let current = self.slots.load();
        let mut next = (**current).clone();
        let mut changed = false;
        for (id, export) in built {
            if next.by_id.contains_key(&id) {
                continue;
            }
            let shard = allocate_deterministic_shard(&next.by_shard, &id)?;
            next.by_id.insert(id.clone(), (shard, Arc::clone(&export)));
            next.by_shard.insert(shard, (id, export));
            changed = true;
        }
        if changed {
            self.slots.store(Arc::new(next));
        }
        Ok(ids)
    }

    pub(super) fn export_for_id(
        &self,
        id: &ProjectionId,
    ) -> NfsResult<(ShardId, Arc<RemoteExport>)> {
        if let Some((shard, export)) = self.slots.load().by_id.get(id) {
            return Ok((*shard, Arc::clone(export)));
        }
        let _ = self.sync_known_projections()?;
        if let Some((shard, export)) = self.slots.load().by_id.get(id) {
            return Ok((*shard, Arc::clone(export)));
        }
        let export = self.build_export(id)?;
        let _mount = self.mount_lock.lock();
        let current = self.slots.load();
        if let Some((shard, existing)) = current.by_id.get(id) {
            return Ok((*shard, Arc::clone(existing)));
        }
        let mut next = (**current).clone();
        let shard = allocate_deterministic_shard(&next.by_shard, id)?;
        next.by_id.insert(id.clone(), (shard, Arc::clone(&export)));
        next.by_shard
            .insert(shard, (id.clone(), Arc::clone(&export)));
        self.slots.store(Arc::new(next));
        Ok((shard, export))
    }

    fn build_export(&self, id: &ProjectionId) -> NfsResult<Arc<RemoteExport>> {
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
            Arc::clone(&self.sync_tracker),
        )) as Arc<dyn FilesPort>;
        Ok(Arc::new(RemoteExport::new(port)?))
    }

    pub(super) fn export_for_shard(&self, shard: ShardId) -> NfsResult<Arc<RemoteExport>> {
        if let Some((_, export)) = self.slots.load().by_shard.get(&shard) {
            return Ok(Arc::clone(export));
        }
        let _ = self.sync_known_projections()?;
        self.slots
            .load()
            .by_shard
            .get(&shard)
            .map(|(_, export)| Arc::clone(export))
            .ok_or(NfsError(STALE))
    }

    pub(super) fn list_accessible(
        &self,
    ) -> NfsResult<Vec<(ProjectionId, ShardId, Arc<RemoteExport>)>> {
        let ids = self.sync_known_projections()?;
        let table = self.slots.load();
        let mut out = Vec::new();
        for id in ids {
            let (shard, export) = match table.by_id.get(&id) {
                Some((shard, export)) => (*shard, Arc::clone(export)),
                None => self.export_for_id(&id)?,
            };
            if export.getattr(ROOT_INODE).is_ok() {
                out.push((id, shard, export));
            }
        }
        out.sort_unstable_by_key(|(_, shard, _)| shard.0);
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use contracts::{
        BranchId,
        unified_view::{
            CreateProjectionReq, DeleteProjectionReq, ProjectedDirPage, ProjectedInode,
            ProjectedInodeKind, ProjectionActor, ProjectionMode, ProjectionRbacScope,
            ProjectionRef, ProjectionSource,
        },
    };
    use model::Error;
    use std::{io::Write, sync::Barrier};

    macro_rules! stubs {
        ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
            $(fn $n(&self, $(_: $a),*) -> $r { $e })*
        };
    }

    pub(crate) struct StubProjectionPort {
        pub owner: &'static str,
        pub file: Option<ProjectedInode>,
    }
    impl StubProjectionPort {
        pub fn with_doc(owner: &'static str) -> Self {
            Self {
                owner,
                file: Some(ProjectedInode {
                    inode: 2,
                    parent_inode: 1,
                    name: "doc.txt".into(),
                    full_path: "/doc.txt".into(),
                    kind: ProjectedInodeKind::File,
                    size_bytes: 5,
                    mode: 0o644,
                    mtime_secs: 1,
                    spans: vec![],
                }),
            }
        }
    }
    impl ProjectionPort for StubProjectionPort {
        fn get_projection(&self, id: &ProjectionId) -> model::Result<ProjectionRef> {
            Ok(ProjectionRef {
                projection_id: id.clone(),
                export_path: format!("/proj/{}", id.as_str()),
                source: ProjectionSource::S3Bucket {
                    bucket: "b".into(),
                    prefix: "".into(),
                },
                mode: ProjectionMode::CowBranchOverlay {
                    branch_id: BranchId::parse("dev").unwrap(),
                },
                rbac: ProjectionRbacScope {
                    owner_principal: self.owner.into(),
                    allowed_principals: vec![],
                    allow_read_roles: vec![],
                    allow_write_roles: vec![],
                    read_only_for_non_owners: true,
                },
                file_count: u64::from(self.file.is_some()),
                dir_count: 1,
                total_bytes: self.file.as_ref().map_or(0, |f| f.size_bytes),
                copied_bytes: 0,
                created_at_ms: 0,
            })
        }
        fn getattr(
            &self,
            _: &ProjectionId,
            inode: u64,
            _: &str,
            _: &[String],
        ) -> model::Result<ProjectedInode> {
            if inode == ROOT_INODE {
                return Ok(ProjectedInode {
                    inode: ROOT_INODE,
                    parent_inode: ROOT_INODE,
                    name: "/".into(),
                    full_path: "/".into(),
                    kind: ProjectedInodeKind::Directory,
                    size_bytes: 0,
                    mode: 0o755,
                    mtime_secs: 1,
                    spans: vec![],
                });
            }
            self.file
                .clone()
                .filter(|f| f.inode == inode)
                .ok_or(Error::NotFound)
        }
        fn lookup(
            &self,
            _: &ProjectionId,
            parent: u64,
            name: &str,
            _: &str,
            _: &[String],
        ) -> model::Result<ProjectedInode> {
            (parent == 1)
                .then(|| self.file.clone().filter(|f| f.name == name))
                .flatten()
                .ok_or(Error::NotFound)
        }
        fn readdir(
            &self,
            _: &ProjectionId,
            _: u64,
            _: &str,
            _: &[String],
        ) -> model::Result<Vec<ProjectedInode>> {
            Ok(self.file.clone().into_iter().collect())
        }
        fn readdir_page(
            &self,
            id: &ProjectionId,
            dir: u64,
            after: Option<&str>,
            lim: usize,
            p: &str,
            roles: &[String],
        ) -> model::Result<ProjectedDirPage> {
            let entries = self
                .file
                .clone()
                .into_iter()
                .filter(|f| after.is_none_or(|c| f.name.as_str() > c))
                .take(lim)
                .collect();
            Ok(ProjectedDirPage {
                directory: self.getattr(id, dir, p, roles)?,
                entries,
                eof: true,
            })
        }
        fn read_range(
            &self,
            _: &ProjectionId,
            _: u64,
            _: u64,
            _: u64,
            _: ProjectionActor<'_>,
            out: &mut dyn Write,
        ) -> model::Result<u64> {
            out.write_all(b"hello")?;
            Ok(5)
        }
        fn write_overlay(
            &self,
            _: &ProjectionId,
            _: u64,
            _: u64,
            d: &[u8],
            _: ProjectionActor<'_>,
        ) -> model::Result<u64> {
            Ok(d.len() as u64)
        }
        stubs! {
            fn create_projection(&CreateProjectionReq) -> model::Result<ProjectionRef> = Err(Error::InvalidArgument("unused".into()));
            fn list_projections() -> model::Result<Vec<ProjectionRef>> = Ok(vec![]);
            fn delete_projection(&DeleteProjectionReq) -> model::Result<()> = Ok(());
            fn create_overlay_file(&ProjectionId, u64, &str, u32, &str, &[String]) -> model::Result<ProjectedInode> = Err(Error::Unauthorized);
            fn mkdir_overlay(&ProjectionId, u64, &str, u32, &str, &[String]) -> model::Result<ProjectedInode> = Err(Error::Unauthorized);
            fn unlink_overlay(&ProjectionId, u64, &str, &str, &[String]) -> model::Result<()> = Err(Error::Unauthorized);
            fn rename_overlay(&ProjectionId, u64, &str, u64, &str, ProjectionActor<'_>) -> model::Result<()> = Err(Error::Unauthorized);
        }
    }

    #[test]
    fn concurrent_slot_lookups_and_cold_mount_assign_single_shard() {
        let port = Arc::new(StubProjectionPort {
            owner: "alice",
            file: None,
        });
        let state = ProjectionExportsState::new(
            ProjectionMountContext::new(port, "alice", vec![]),
            false,
            Arc::new(QuarantineSet::default()),
            Arc::new(SecuritySyncTracker::default()),
        );
        let id = ProjectionId::parse("dataset-a").unwrap();
        let (shard, _) = state.export_for_id(&id).unwrap();
        let _held = state.slots.load();
        let b1 = Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    b1.wait();
                    for _ in 0..64 {
                        assert_eq!(state.export_for_shard(shard).unwrap().root(), ROOT_INODE);
                        assert_eq!(state.export_for_id(&id).unwrap().0, shard);
                    }
                });
            }
        });
        assert!(shard.0 >= PROJ_FIRST_SHARD && shard.0 <= PROJ_MAX_SHARD);
        let unused_shard = ShardId(if shard.0 == PROJ_MAX_SHARD {
            PROJ_FIRST_SHARD
        } else {
            PROJ_MAX_SHARD
        });
        assert!(matches!(
            state.export_for_shard(unused_shard),
            Err(NfsError(STALE))
        ));

        let cold = ProjectionId::parse("dataset-cold").unwrap();
        let b2 = Barrier::new(8);
        let shards: Vec<_> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        b2.wait();
                        state.export_for_id(&cold).unwrap().0
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let expected_cold = ShardId(deterministic_base_shard(&cold));
        assert!(shards.iter().all(|&x| x == expected_cold));
        assert_ne!(shard, expected_cold);
        assert_eq!(state.slots.load().by_id.len(), 2);
    }

    struct ListedProjectionPort {
        inner: StubProjectionPort,
        ids: Vec<ProjectionId>,
    }

    impl ProjectionPort for ListedProjectionPort {
        fn create_projection(&self, req: &CreateProjectionReq) -> model::Result<ProjectionRef> {
            self.inner.create_projection(req)
        }
        fn get_projection(&self, id: &ProjectionId) -> model::Result<ProjectionRef> {
            self.inner.get_projection(id)
        }
        fn list_projections(&self) -> model::Result<Vec<ProjectionRef>> {
            self.ids
                .iter()
                .map(|id| self.inner.get_projection(id))
                .collect()
        }
        fn delete_projection(&self, req: &DeleteProjectionReq) -> model::Result<()> {
            self.inner.delete_projection(req)
        }
        fn getattr(
            &self,
            id: &ProjectionId,
            inode: u64,
            p: &str,
            r: &[String],
        ) -> model::Result<ProjectedInode> {
            self.inner.getattr(id, inode, p, r)
        }
        fn lookup(
            &self,
            id: &ProjectionId,
            parent: u64,
            name: &str,
            p: &str,
            r: &[String],
        ) -> model::Result<ProjectedInode> {
            self.inner.lookup(id, parent, name, p, r)
        }
        fn readdir(
            &self,
            id: &ProjectionId,
            dir: u64,
            p: &str,
            r: &[String],
        ) -> model::Result<Vec<ProjectedInode>> {
            self.inner.readdir(id, dir, p, r)
        }
        fn readdir_page(
            &self,
            id: &ProjectionId,
            dir: u64,
            after: Option<&str>,
            lim: usize,
            p: &str,
            r: &[String],
        ) -> model::Result<ProjectedDirPage> {
            self.inner.readdir_page(id, dir, after, lim, p, r)
        }
        fn read_range(
            &self,
            id: &ProjectionId,
            inode: u64,
            off: u64,
            len: u64,
            actor: ProjectionActor<'_>,
            out: &mut dyn Write,
        ) -> model::Result<u64> {
            self.inner.read_range(id, inode, off, len, actor, out)
        }
        fn create_overlay_file(
            &self,
            id: &ProjectionId,
            dir: u64,
            name: &str,
            mode: u32,
            p: &str,
            r: &[String],
        ) -> model::Result<ProjectedInode> {
            self.inner.create_overlay_file(id, dir, name, mode, p, r)
        }
        fn mkdir_overlay(
            &self,
            id: &ProjectionId,
            dir: u64,
            name: &str,
            mode: u32,
            p: &str,
            r: &[String],
        ) -> model::Result<ProjectedInode> {
            self.inner.mkdir_overlay(id, dir, name, mode, p, r)
        }
        fn unlink_overlay(
            &self,
            id: &ProjectionId,
            dir: u64,
            name: &str,
            p: &str,
            r: &[String],
        ) -> model::Result<()> {
            self.inner.unlink_overlay(id, dir, name, p, r)
        }
        fn rename_overlay(
            &self,
            id: &ProjectionId,
            sd: u64,
            sn: &str,
            td: u64,
            tn: &str,
            actor: ProjectionActor<'_>,
        ) -> model::Result<()> {
            self.inner.rename_overlay(id, sd, sn, td, tn, actor)
        }
        fn write_overlay(
            &self,
            id: &ProjectionId,
            inode: u64,
            off: u64,
            d: &[u8],
            actor: ProjectionActor<'_>,
        ) -> model::Result<u64> {
            self.inner.write_overlay(id, inode, off, d, actor)
        }
    }

    #[test]
    fn projection_shard_ids_survive_restarts_replicas_and_collisions() {
        let id_a = ProjectionId::parse("alpha-proj").unwrap();
        let id_b = ProjectionId::parse("beta-proj").unwrap();
        let id_c = ProjectionId::parse("gamma-proj").unwrap();

        let port1 = Arc::new(ListedProjectionPort {
            inner: StubProjectionPort::with_doc("alice"),
            ids: vec![id_c.clone(), id_a.clone(), id_b.clone()],
        });
        let replica_a = ProjectionExportsState::new(
            ProjectionMountContext::new(port1, "alice", vec![]),
            false,
            Arc::new(QuarantineSet::default()),
            Arc::new(SecuritySyncTracker::default()),
        );
        // Replica A accesses in order C -> A -> B.
        let shard_c1 = replica_a.export_for_id(&id_c).unwrap().0;
        let shard_a1 = replica_a.export_for_id(&id_a).unwrap().0;
        let shard_b1 = replica_a.export_for_id(&id_b).unwrap().0;

        // Replica B (or fresh restart) accesses in reverse order B -> A -> C.
        let port2 = Arc::new(ListedProjectionPort {
            inner: StubProjectionPort::with_doc("alice"),
            ids: vec![id_a.clone(), id_b.clone(), id_c.clone()],
        });
        let replica_b = ProjectionExportsState::new(
            ProjectionMountContext::new(port2, "alice", vec![]),
            false,
            Arc::new(QuarantineSet::default()),
            Arc::new(SecuritySyncTracker::default()),
        );
        assert_eq!(replica_b.export_for_id(&id_b).unwrap().0, shard_b1);
        assert_eq!(replica_b.export_for_id(&id_a).unwrap().0, shard_a1);
        assert_eq!(replica_b.export_for_id(&id_c).unwrap().0, shard_c1);

        // Fresh restart immediately serving a cached NFS filehandle by ShardId (no prior LOOKUP/READDIR)
        // must hydrate cleanly instead of failing with ESTALE.
        let port3 = Arc::new(ListedProjectionPort {
            inner: StubProjectionPort::with_doc("alice"),
            ids: vec![id_b.clone(), id_a.clone(), id_c.clone()],
        });
        let restarted = ProjectionExportsState::new(
            ProjectionMountContext::new(port3, "alice", vec![]),
            false,
            Arc::new(QuarantineSet::default()),
            Arc::new(SecuritySyncTracker::default()),
        );
        assert_eq!(
            restarted.export_for_shard(shard_a1).unwrap().root(),
            ROOT_INODE
        );
        assert_eq!(
            restarted.export_for_shard(shard_b1).unwrap().root(),
            ROOT_INODE
        );
        assert_eq!(
            restarted.export_for_shard(shard_c1).unwrap().root(),
            ROOT_INODE
        );

        // Collision probing resolves deterministically without overwriting existing owners.
        let dummy_export = restarted.build_export(&id_a).unwrap();
        let mut by_shard = BTreeMap::new();
        let base_b = ShardId(deterministic_base_shard(&id_b));
        by_shard.insert(base_b, (id_a.clone(), Arc::clone(&dummy_export)));
        let probed_b = allocate_deterministic_shard(&by_shard, &id_b).unwrap();
        assert_ne!(probed_b, base_b);
        assert!(probed_b.0 >= PROJ_FIRST_SHARD && probed_b.0 <= PROJ_MAX_SHARD);
    }
}
