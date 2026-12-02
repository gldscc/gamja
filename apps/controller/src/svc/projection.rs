//! Control-plane unified projection catalog service backed by [`ConsensusEngine`].

use crate::{
    consensus::ConsensusEngine, service_ctx::ControllerServiceCtx, store::ControllerCommand,
};
use contracts::{
    controller::PeerRole,
    unified_view::{CreateProjectionReq, DeleteProjectionReq, ProjectionId, ProjectionRef},
};
use model::Result;
use pki::unix_now_ms;
use std::sync::Arc;

/// Synchronous control-plane projection catalog service backed by controller Raft state.
pub struct ProjectionService<'a> {
    ctx: ControllerServiceCtx<'a>,
}

impl<'a> ProjectionService<'a> {
    pub fn new(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
    ) -> Self {
        Self {
            ctx: ControllerServiceCtx::new(consensus, actor, actor_role),
        }
    }

    /// Persist a new projection catalog entry across controller quorum.
    pub fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        req.validate()?;
        self.ctx.require_leader()?;
        let now_ms = unix_now_ms();
        let audit = self.ctx.audit(
            now_ms,
            "projection_create",
            req.spec.projection_id.as_str(),
            format!(
                "source={} export={}",
                req.spec.source.kind_str(),
                req.spec.export_path
            ),
        );
        let outcome = self.ctx.propose(ControllerCommand::CreateProjection {
            req: Box::new(req.clone()),
            now_ms,
            audit: Box::new(audit),
        })?;
        outcome.into_result()?;
        self.get_projection(&req.spec.projection_id)
    }

    /// Fetch a single projection catalog entry by ID.
    pub fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef> {
        self.ctx.require_readable_quorum()?;
        self.ctx.store().get_projection(projection_id)
    }

    /// Fetch a single projection catalog entry as a shared `Arc` without deep cloning.
    pub(crate) fn get_projection_arc(
        &self,
        projection_id: &ProjectionId,
    ) -> Result<Arc<ProjectionRef>> {
        self.ctx.require_readable_quorum()?;
        self.ctx.store().get_projection_arc(projection_id)
    }

    /// List all persisted projection catalog entries.
    pub fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        self.ctx.require_readable_quorum()?;
        self.ctx.store().list_projections()
    }

    /// List all persisted projection catalog entries as shared `Arc`s without deep cloning.
    pub(crate) fn list_projections_arc(&self) -> Result<Vec<Arc<ProjectionRef>>> {
        self.ctx.require_readable_quorum()?;
        self.ctx.store().list_projections_arc()
    }

    /// Delete a projection catalog entry across controller quorum.
    pub fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        req.validate()?;
        self.ctx.require_leader()?;
        let now_ms = unix_now_ms();
        let audit = self.ctx.audit(
            now_ms,
            "projection_delete",
            req.projection_id.as_str(),
            "deleted projection catalog entry".to_owned(),
        );
        let outcome = self.ctx.propose(ControllerCommand::DeleteProjection {
            req: req.clone(),
            audit: Box::new(audit),
        })?;
        outcome.into_result()?;
        Ok(())
    }
}
