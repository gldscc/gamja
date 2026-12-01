//! Projection mount RBAC context and wait-free `ArcSwap`-backed shard/export slot table.

use super::{PROJ_FIRST_SHARD, PROJ_MAX_SHARD, ROOT_INODE, quarantine::QuarantineFilesDecorator};
use crate::shield::QuarantineSet;
use arc_swap::ArcSwap;
use contracts::{
    files::FilesPort,
    routing::ShardId,
    unified_view::{
        ProjectionId, ProjectionPort,
        files_adapter::{ProjectedFilesAdapter, map_proj_error},
    },
};
use model::{Error, MutexExt};
use nfs::{
    FileSystem,
    remote::RemoteExport,
    wire::{NfsError, RESOURCE, Result as NfsResult, STALE},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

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

#[derive(Clone)]
struct SlotTable {
    next_shard: u32,
    by_id: BTreeMap<ProjectionId, (ShardId, Arc<RemoteExport>)>,
    by_shard: BTreeMap<ShardId, Arc<RemoteExport>>,
}

pub(super) struct ProjectionExportsState {
    ctx: ProjectionMountContext,
    slots: ArcSwap<SlotTable>,
    mount_lock: Mutex<()>,
    pub(super) read_only: bool,
    quarantine: Arc<QuarantineSet>,
}

impl ProjectionExportsState {
    pub(super) fn new(
        ctx: ProjectionMountContext,
        read_only: bool,
        quarantine: Arc<QuarantineSet>,
    ) -> Self {
        Self {
            ctx,
            slots: ArcSwap::from_pointee(SlotTable {
                next_shard: PROJ_FIRST_SHARD,
                by_id: BTreeMap::new(),
                by_shard: BTreeMap::new(),
            }),
            mount_lock: Mutex::new(()),
            read_only,
            quarantine,
        }
    }

    pub(super) fn export_for_id(
        &self,
        id: &ProjectionId,
    ) -> NfsResult<(ShardId, Arc<RemoteExport>)> {
        {
            let table = self.slots.load();
            if let Some((shard, export)) = table.by_id.get(id) {
                return Ok((*shard, Arc::clone(export)));
            }
            if table.next_shard > PROJ_MAX_SHARD {
                return Err(NfsError(RESOURCE));
            }
        }
        let export = self.build_export(id)?;
        let _mount = self.mount_lock.lock_or_recover();
        let current = self.slots.load();
        if let Some((shard, existing)) = current.by_id.get(id) {
            return Ok((*shard, Arc::clone(existing)));
        }
        if current.next_shard > PROJ_MAX_SHARD {
            return Err(NfsError(RESOURCE));
        }
        let mut next = (**current).clone();
        let shard = ShardId(next.next_shard);
        next.next_shard += 1;
        next.by_id.insert(id.clone(), (shard, Arc::clone(&export)));
        next.by_shard.insert(shard, Arc::clone(&export));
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
        )) as Arc<dyn FilesPort>;
        Ok(Arc::new(RemoteExport::new(port)?))
    }

    pub(super) fn export_for_shard(&self, shard: ShardId) -> NfsResult<Arc<RemoteExport>> {
        self.slots
            .load()
            .by_shard
            .get(&shard)
            .map(Arc::clone)
            .ok_or(NfsError(STALE))
    }

    pub(super) fn list_accessible(
        &self,
    ) -> NfsResult<Vec<(ProjectionId, ShardId, Arc<RemoteExport>)>> {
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

fn map_model_to_nfs(error: Error) -> NfsError {
    nfs::remote::map_files_error(map_proj_error(error))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use contracts::{
        BranchId,
        unified_view::{
            CreateProjectionReq, DeleteProjectionReq, ProjectedDirPage, ProjectedInode,
            ProjectedInodeKind, ProjectionActor, ProjectionMode, ProjectionRbacScope,
            ProjectionRef, ProjectionSource,
        },
    };
    use std::{io::Write, sync::Barrier};

    macro_rules! stubs {
        ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
            $(fn $n(&self, $(_: $a),*) -> $r { $e })*
        };
    }

    pub(in crate::projection) struct StubProjectionPort {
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
            _: &ProjectionId,
            _: u64,
            after: Option<&str>,
            lim: usize,
            _: &str,
            _: &[String],
        ) -> model::Result<ProjectedDirPage> {
            let entries = self
                .file
                .clone()
                .into_iter()
                .filter(|f| after.is_none_or(|c| f.name.as_str() > c))
                .take(lim)
                .collect();
            Ok(ProjectedDirPage { entries, eof: true })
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
            fn create_projection(&CreateProjectionReq) -> model::Result<ProjectionRef> = Err(Error::InvalidArgument("unused"));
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
        assert!(matches!(
            state.export_for_shard(ShardId(PROJ_MAX_SHARD)),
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
        assert!(shards.iter().all(|&x| x == ShardId(PROJ_FIRST_SHARD + 1)));
        assert_eq!(state.slots.load().next_shard, PROJ_FIRST_SHARD + 2);
    }
}
