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
mod tests {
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

    struct StubProjectionPort;

    impl ProjectionPort for StubProjectionPort {
        fn create_projection(&self, _req: &CreateProjectionReq) -> model::Result<ProjectionRef> {
            Err(Error::InvalidArgument("unused"))
        }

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
                    owner_principal: "alice".into(),
                    allowed_principals: Vec::new(),
                    allow_read_roles: Vec::new(),
                    allow_write_roles: Vec::new(),
                    read_only_for_non_owners: true,
                },
                file_count: 0,
                dir_count: 1,
                total_bytes: 0,
                copied_bytes: 0,
                created_at_ms: 0,
            })
        }

        fn list_projections(&self) -> model::Result<Vec<ProjectionRef>> {
            Ok(Vec::new())
        }

        fn delete_projection(&self, _req: &DeleteProjectionReq) -> model::Result<()> {
            Ok(())
        }

        fn getattr(
            &self,
            _id: &ProjectionId,
            inode: u64,
            _p: &str,
            _r: &[String],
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
                    spans: Vec::new(),
                });
            }
            Err(Error::NotFound)
        }

        fn lookup(
            &self,
            _id: &ProjectionId,
            _parent: u64,
            _name: &str,
            _p: &str,
            _r: &[String],
        ) -> model::Result<ProjectedInode> {
            Err(Error::NotFound)
        }

        fn readdir(
            &self,
            _id: &ProjectionId,
            _dir: u64,
            _p: &str,
            _r: &[String],
        ) -> model::Result<Vec<ProjectedInode>> {
            Ok(Vec::new())
        }

        fn readdir_page(
            &self,
            _id: &ProjectionId,
            _dir: u64,
            _after: Option<&str>,
            _limit: usize,
            _p: &str,
            _r: &[String],
        ) -> model::Result<ProjectedDirPage> {
            Ok(ProjectedDirPage {
                entries: Vec::new(),
                eof: true,
            })
        }

        fn read_range(
            &self,
            _id: &ProjectionId,
            _inode: u64,
            _offset: u64,
            _length: u64,
            _actor: ProjectionActor<'_>,
            _out: &mut dyn Write,
        ) -> model::Result<u64> {
            Ok(0)
        }

        fn write_overlay(
            &self,
            _id: &ProjectionId,
            _inode: u64,
            _offset: u64,
            data: &[u8],
            _actor: ProjectionActor<'_>,
        ) -> model::Result<u64> {
            Ok(data.len() as u64)
        }

        fn create_overlay_file(
            &self,
            _id: &ProjectionId,
            _parent: u64,
            _name: &str,
            _mode: u32,
            _p: &str,
            _r: &[String],
        ) -> model::Result<ProjectedInode> {
            Err(Error::Unauthorized)
        }

        fn mkdir_overlay(
            &self,
            _id: &ProjectionId,
            _parent: u64,
            _name: &str,
            _mode: u32,
            _p: &str,
            _r: &[String],
        ) -> model::Result<ProjectedInode> {
            Err(Error::Unauthorized)
        }

        fn unlink_overlay(
            &self,
            _id: &ProjectionId,
            _parent: u64,
            _name: &str,
            _p: &str,
            _r: &[String],
        ) -> model::Result<()> {
            Err(Error::Unauthorized)
        }

        fn rename_overlay(
            &self,
            _id: &ProjectionId,
            _src_parent: u64,
            _src_name: &str,
            _dst_parent: u64,
            _dst_name: &str,
            _actor: ProjectionActor<'_>,
        ) -> model::Result<()> {
            Err(Error::Unauthorized)
        }
    }

    fn test_state() -> ProjectionExportsState {
        let ctx = ProjectionMountContext::new(Arc::new(StubProjectionPort), "alice", Vec::new());
        ProjectionExportsState::new(ctx, false, Arc::new(QuarantineSet::default()))
    }

    #[test]
    fn concurrent_shared_read_slot_lookups_do_not_block() {
        let state = test_state();
        let id = ProjectionId::parse("dataset-a").unwrap();
        let (shard, _) = state.export_for_id(&id).unwrap();

        // Hold a loaded snapshot guard across concurrent worker lookups: with wait-free
        // ArcSwap `.load()`, all readers complete concurrently without blocking/deadlocking.
        let _held_snapshot = state.slots.load();
        let barrier = Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    barrier.wait();
                    for _ in 0..64 {
                        let export = state.export_for_shard(shard).unwrap();
                        assert_eq!(export.root(), ROOT_INODE);
                        let (hit_shard, _) = state.export_for_id(&id).unwrap();
                        assert_eq!(hit_shard, shard);
                    }
                });
            }
        });
        assert!(matches!(
            state.export_for_shard(ShardId(PROJ_MAX_SHARD)),
            Err(NfsError(STALE))
        ));
    }

    #[test]
    fn concurrent_cold_mount_assigns_single_shard() {
        let state = test_state();
        let id = ProjectionId::parse("dataset-cold").unwrap();
        let barrier = Barrier::new(8);
        let shards: Vec<ShardId> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        state.export_for_id(&id).unwrap().0
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(shards.iter().all(|&s| s == ShardId(PROJ_FIRST_SHARD)));
        assert_eq!(state.slots.load().next_shard, PROJ_FIRST_SHARD + 1);
    }
}
