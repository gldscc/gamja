#![forbid(unsafe_code)]
//! Typed `:7000` `ProjectionRpcHandler` routing `pool::projection::ProjectionStore`
//! operations deterministically in `O(1)` by `projection_id` across healthy [`pool::MicroStoreShard`]s
//! through each shard's replicated `KvDurabilityPort`.

use crate::catalog::Catalog;
use contracts::{
    containers::Directory,
    projection_rpc::{ProjectionRpcReq, ProjectionRpcResp},
    unified_view::{CreateProjectionReq, ProjectionId, ProjectionRef, ProjectionSource},
};
use model::{Error, Result};
use parking_lot::Mutex;
use pool::{MicroStoreRouter, MicroStoreShard, projection::ProjectionStore};
use std::{collections::BTreeMap, sync::Arc};
use transport::ProjectionRpcHandler;

/// Typed `:7000` handler routing `/v1/projection/{read,write}` deterministically in `O(1)`
/// across [`MicroStoreRouter`] shards by [`ProjectionId`].
pub struct AgentProjectionRpc {
    router: Arc<MicroStoreRouter>,
    catalog: Arc<Catalog>,
    /// Serializes Create/Delete route pin transitions so a concurrent Delete cannot unpin
    /// a newly recreated projection with the same ID.
    mutation_lock: Mutex<()>,
}

impl AgentProjectionRpc {
    pub fn new(router: Arc<MicroStoreRouter>, catalog: Arc<Catalog>) -> Self {
        Self {
            router,
            catalog,
            mutation_lock: Mutex::new(()),
        }
    }

    fn validate_source(&self, source: &ProjectionSource) -> Result<()> {
        match source {
            ProjectionSource::S3Bucket { bucket, .. } => {
                let _ = self.catalog.bucket(bucket)?;
                Ok(())
            }
            ProjectionSource::OciRepositoryTag { .. } => Ok(()),
        }
    }

    /// Deterministically resolve the single owning healthy [`MicroStoreShard`] for `id` in `O(1)`.
    pub fn shard_for_projection(&self, id: &ProjectionId) -> Result<Arc<MicroStoreShard>> {
        self.router.shard_for_key_healthy(id.as_str().as_bytes())
    }

    fn store_for_shard(shard: &MicroStoreShard) -> ProjectionStore {
        shard.projection_store()
    }

    fn is_definite_create_rejection(err: &Error) -> bool {
        matches!(
            err,
            Error::InvalidArgument(_)
                | Error::NotFound
                | Error::Unauthorized
                | Error::Conflict(_)
                | Error::ResourceExhausted(_)
        )
    }

    /// Reconcile a newly reserved route pin after `create_projection` fails, while still holding
    /// [`Self::mutation_lock`]. Only definite rejections with confirmed absence on the shard
    /// remove the newly reserved pin; pre-existing pins, unknown outcomes, and committed outcomes
    /// preserve routing.
    fn reconcile_failed_create(
        &self,
        shard: &MicroStoreShard,
        projection_id: &ProjectionId,
        route_key: &[u8],
        newly_pinned: bool,
        cause: Error,
    ) -> Error {
        if !newly_pinned || !Self::is_definite_create_rejection(&cause) {
            return cause;
        }
        match Self::store_for_shard(shard).get_projection(projection_id) {
            Err(Error::NotFound) => match self.router.unpin_key(route_key) {
                Ok(()) => cause,
                Err(unpin_err) => {
                    model::log::warn(
                        "gamja-agent",
                        "failed to unpin projection route after definite create failure",
                        &[
                            model::log::Field::display("projection_id", projection_id),
                            model::log::Field::display("cause", &cause),
                            model::log::Field::display("error", &unpin_err),
                        ],
                    );
                    Error::OutcomeUnknown(
                        format!(
                            "projection '{projection_id}' create failed ({cause}) and route unpin failed ({unpin_err})"
                        )
                        .into(),
                    )
                }
            },
            Ok(_) | Err(_) => cause,
        }
    }

    fn create_projection_with<F>(
        &self,
        req: &CreateProjectionReq,
        create_on_shard: F,
    ) -> Result<ProjectionRef>
    where
        F: FnOnce(&MicroStoreShard, &CreateProjectionReq) -> Result<ProjectionRef>,
    {
        req.validate()?;
        self.validate_source(&req.spec.source)?;
        let _guard = self.mutation_lock.lock();
        let route_key = req.spec.projection_id.as_str().as_bytes();
        let (shard, newly_pinned) = self.router.pin_key_healthy_with_status(route_key)?;
        match create_on_shard(&shard, req) {
            Ok(proj) => Ok(proj),
            Err(cause) => Err(self.reconcile_failed_create(
                &shard,
                &req.spec.projection_id,
                route_key,
                newly_pinned,
                cause,
            )),
        }
    }
}

impl ProjectionRpcHandler for AgentProjectionRpc {
    fn handle(&self, req: ProjectionRpcReq) -> Result<ProjectionRpcResp> {
        match req {
            ProjectionRpcReq::List => {
                let mut by_id = BTreeMap::new();
                for shard in self.router.healthy_shards() {
                    for proj in Self::store_for_shard(&shard).list_projections()? {
                        by_id.insert(proj.projection_id.as_str().to_owned(), proj);
                    }
                }
                Ok(ProjectionRpcResp::List(by_id.into_values().collect()))
            }
            ProjectionRpcReq::Get(id) => {
                let shard = self.shard_for_projection(&id)?;
                match Self::store_for_shard(&shard).get_projection(&id) {
                    Ok(proj) => Ok(ProjectionRpcResp::Get(Some(proj))),
                    Err(Error::NotFound) => Ok(ProjectionRpcResp::Get(None)),
                    Err(err) => Err(err),
                }
            }
            ProjectionRpcReq::Create(req) => {
                let proj = self.create_projection_with(&req, |shard, req| {
                    Self::store_for_shard(shard).create_projection(req)
                })?;
                Ok(ProjectionRpcResp::Create(proj))
            }
            ProjectionRpcReq::Delete(req) => {
                req.validate()?;
                let _guard = self.mutation_lock.lock();
                let shard = self.shard_for_projection(&req.projection_id)?;
                match Self::store_for_shard(&shard).delete_projection(&req) {
                    Ok(()) => {
                        self.router
                            .unpin_key(req.projection_id.as_str().as_bytes())?;
                        Ok(ProjectionRpcResp::Unit)
                    }
                    Err(Error::NotFound) => {
                        self.router
                            .unpin_key(req.projection_id.as_str().as_bytes())?;
                        Err(Error::NotFound)
                    }
                    Err(err) => Err(err),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        branch::{BranchId, BranchScope, CreateBranchReq, MergeBranchReq, MergeStrategy},
        containers::UploadActivity,
        unified_view::{MountProjectionSpec, ProjectionMode, ProjectionRbacScope},
    };
    use model::DatasetId;
    use placement::MediaClass;
    use pool::{DiskSpec, MicroStoreConfig};
    use tempfile::TempDir;

    type ErrorFactory = fn() -> Error;

    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }

    struct TestEnv {
        workers: crate::lifecycle::ApprovalWorkers,
        rpc: AgentProjectionRpc,
        router: Arc<MicroStoreRouter>,
        _owner: Arc<pool::approval::Owner>,
        dir: TempDir,
        shard_count: usize,
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = self.workers.shutdown();
        }
    }

    impl TestEnv {
        fn disk_specs(root: &std::path::Path, shard_count: usize) -> Vec<DiskSpec> {
            (0..shard_count)
                .map(|i| DiskSpec {
                    disk_id: format!("disk-{i}"),
                    control_path: root.join(format!("disk-{i}")),
                    devices: Vec::new(),
                    media_class: MediaClass::Nvme,
                    shards_override: Some(1),
                })
                .collect()
        }

        fn open(shard_count: usize) -> Result<Self> {
            let dir = TempDir::new()?;
            let limits = volume::Limits::default();
            let primary_img = dir.path().join("primary.img");
            drop(pool::Pool::create_image(
                &primary_img,
                16 << 20,
                limits.clone(),
            )?);
            let owner = Arc::new(pool::approval::Owner::open_for_serving(
                std::slice::from_ref(&primary_img),
                limits.clone(),
            )?);
            let router = Arc::new(MicroStoreRouter::open_with_fabric(
                MicroStoreConfig {
                    limits,
                    ..MicroStoreConfig::default()
                },
                Self::disk_specs(dir.path(), shard_count),
                16 << 20,
                None,
            )?);
            let shards_guard = router.shards();
            let mut specs: Vec<(&pool::approval::Owner, usize)> =
                Vec::with_capacity(shards_guard.len() + 1);
            specs.push((owner.as_ref(), 1));
            for s in shards_guard.iter() {
                specs.push((s.owner.as_ref(), 1));
            }
            let workers = crate::lifecycle::ApprovalWorkers::start(&specs)?;
            drop(shards_guard);

            let cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
            let catalog = Catalog::open(
                Arc::clone(&owner),
                Arc::clone(&router),
                &cfg,
                None,
                Arc::new(NoUploads),
            )?;
            let rpc = AgentProjectionRpc::new(Arc::clone(&router), catalog);
            Ok(Self {
                workers,
                rpc,
                router,
                _owner: owner,
                dir,
                shard_count,
            })
        }

        fn reopen_router(mut self) -> Result<(TempDir, MicroStoreRouter)> {
            let _ = self.workers.shutdown();
            let shard_count = self.shard_count;
            // Move out `dir` by replacing it with a dummy TempDir so `self` can drop cleanly
            // before reopening the router on the original disk paths.
            let dir = std::mem::replace(&mut self.dir, TempDir::new()?);
            drop(self);
            let reopened = MicroStoreRouter::open_with_fabric(
                MicroStoreConfig::default(),
                Self::disk_specs(dir.path(), shard_count),
                16 << 20,
                None,
            )?;
            Ok((dir, reopened))
        }
    }

    fn make_create_req(id: &str, mode: ProjectionMode) -> CreateProjectionReq {
        CreateProjectionReq::new(MountProjectionSpec {
            projection_id: ProjectionId::parse(id).expect("valid projection id"),
            export_path: format!("/exports/{id}"),
            source: ProjectionSource::OciRepositoryTag {
                repository: "repo/app".into(),
                reference: "v1".into(),
            },
            mode,
            rbac: ProjectionRbacScope {
                owner_principal: "root".into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            entries: Vec::new(),
        })
    }

    #[test]
    fn definite_catalog_failure_reconciles_new_pin_and_leaves_no_orphan_after_reopen() -> Result<()>
    {
        let env = TestEnv::open(4)?;
        let baseline_pins = env.router.pinned_route_count();

        // 1. Injected definite rejections after route reservation leave zero orphan pins.
        let cases: [(&str, ErrorFactory); 3] = [
            ("proj-fail-conflict", || {
                Error::Conflict("injected definite conflict".into())
            }),
            ("proj-fail-invalid", || {
                Error::InvalidArgument("injected invalid spec".into())
            }),
            ("proj-fail-exhausted", || {
                Error::ResourceExhausted("injected capacity limit".into())
            }),
        ];
        for (id, make_err) in cases {
            let req = make_create_req(id, ProjectionMode::ReadOnly);
            let err = env
                .rpc
                .create_projection_with(&req, |_shard, _req| Err(make_err()))
                .expect_err("definite failure must propagate");
            assert_eq!(err.kind(), make_err().kind());
            assert!(
                !env.router.is_key_pinned(id.as_bytes()),
                "pin for {id} must be removed on definite rejection"
            );
            assert_eq!(env.router.pinned_route_count(), baseline_pins);
        }

        // 2. Real ProjectionStore definite rejection (CowBranchOverlay with non-active branch)
        //    through ProjectionRpcHandler::handle leaves no orphan pin.
        let cow_id = "proj-fail-inactive-branch";
        let branch_id = BranchId::parse("archived-branch")?;
        let target_shard = env.router.shard_for_key_healthy(cow_id.as_bytes())?;
        let branches = target_shard.branch_store();
        branches.create_branch(&CreateBranchReq {
            branch_id: branch_id.clone(),
            parent_branch: None,
            scope: BranchScope::Namespace("test".into()),
            as_of: None,
        })?;
        branches.merge_branch(&MergeBranchReq {
            source_branch: branch_id.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FastForward,
        })?;
        drop(branches);
        drop(target_shard);

        let cow_req = make_create_req(
            cow_id,
            ProjectionMode::CowBranchOverlay {
                branch_id: branch_id.clone(),
            },
        );
        let err = env
            .rpc
            .handle(ProjectionRpcReq::Create(Box::new(cow_req)))
            .expect_err("inactive branch must fail create");
        assert!(matches!(err, Error::Conflict(_)));
        assert!(!env.router.is_key_pinned(cow_id.as_bytes()));
        assert_eq!(env.router.pinned_route_count(), baseline_pins);

        // 3. Reopen router from disk and confirm zero orphan pins persisted.
        let (_dir, reopened) = env.reopen_router()?;
        for (id, _) in cases {
            assert!(!reopened.is_key_pinned(id.as_bytes()));
        }
        assert!(!reopened.is_key_pinned(cow_id.as_bytes()));
        assert_eq!(reopened.pinned_route_count(), baseline_pins);
        Ok(())
    }

    #[test]
    fn unknown_committed_and_existing_pin_outcomes_preserve_routing_across_reopen() -> Result<()> {
        let env = TestEnv::open(4)?;

        // 1. Unknown / indeterminate outcomes preserve newly reserved pins.
        let unknown_cases: [(&str, ErrorFactory); 3] = [
            ("proj-outcome-unknown", || {
                Error::OutcomeUnknown("commit status ambiguous".into())
            }),
            ("proj-outcome-io", || {
                Error::Io(std::io::Error::other("transient disk io"))
            }),
            ("proj-outcome-backend", || {
                Error::Backend(Box::new(std::io::Error::other("transient backend")))
            }),
        ];
        for (id, make_err) in unknown_cases {
            let req = make_create_req(id, ProjectionMode::ReadOnly);
            let err = env
                .rpc
                .create_projection_with(&req, |_shard, _req| Err(make_err()))
                .expect_err("unknown error must propagate");
            assert_eq!(err.kind(), make_err().kind());
            assert!(
                env.router.is_key_pinned(id.as_bytes()),
                "pin for {id} must be preserved on indeterminate outcome"
            );
        }

        // 2. Committed outcome (projection exists on shard despite definite error) preserves pin.
        let committed_id = "proj-committed-conflict";
        let committed_req = make_create_req(committed_id, ProjectionMode::ReadOnly);
        let err = env
            .rpc
            .create_projection_with(&committed_req, |shard, req| {
                let _ = AgentProjectionRpc::store_for_shard(shard).create_projection(req)?;
                Err(Error::Conflict("post-commit conflict".into()))
            })
            .expect_err("injected conflict must propagate");
        assert!(matches!(err, Error::Conflict(_)));
        assert!(env.router.is_key_pinned(committed_id.as_bytes()));

        // 3. Pre-existing pin (`newly_pinned == false`) is never removed even on definite rejection.
        let existing_id = "proj-existing-pin";
        let _ = env.router.pin_key_healthy(existing_id.as_bytes())?;
        let existing_req = make_create_req(existing_id, ProjectionMode::ReadOnly);
        let err = env
            .rpc
            .create_projection_with(&existing_req, |_shard, _req| {
                Err(Error::InvalidArgument("rejected on pre-pinned key".into()))
            })
            .expect_err("definite rejection must propagate");
        assert!(matches!(err, Error::InvalidArgument(_)));
        assert!(env.router.is_key_pinned(existing_id.as_bytes()));

        // 4. Reopen router from disk and confirm all preserved pins survive restart.
        let (_dir, reopened) = env.reopen_router()?;
        for (id, _) in unknown_cases {
            assert!(reopened.is_key_pinned(id.as_bytes()));
        }
        assert!(reopened.is_key_pinned(committed_id.as_bytes()));
        assert!(reopened.is_key_pinned(existing_id.as_bytes()));
        Ok(())
    }

    #[test]
    fn unpin_failure_after_definite_rejection_promotes_to_outcome_unknown() -> Result<()> {
        let env = TestEnv::open(4)?;
        let id = "proj-unpin-fenced";
        let req = make_create_req(id, ProjectionMode::ReadOnly);
        let err = env
            .rpc
            .create_projection_with(&req, |shard, _req| {
                shard.fence("simulated disk fault before unpin");
                Err(Error::Conflict("definite failure before fence".into()))
            })
            .expect_err("failed unpin must return error");
        assert!(
            matches!(err, Error::OutcomeUnknown(_)),
            "expected OutcomeUnknown when unpin fails, got {err:?}"
        );
        assert!(env.router.is_key_pinned(id.as_bytes()));
        Ok(())
    }
}
