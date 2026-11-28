//! Control-plane unified projection catalog service backed by [`ConsensusEngine`].

use crate::{
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::ControllerCommand,
};
use contracts::{
    controller::PeerRole,
    unified_view::{CreateProjectionReq, DeleteProjectionReq, ProjectionId, ProjectionRef},
};
use model::{Error, Result};
use std::sync::Arc;
use transport::pki::unix_now_ms;

/// Synchronous control-plane projection catalog service backed by controller Raft state.
pub struct ControllerProjectionService<'a> {
    consensus: &'a ConsensusEngine,
    actor: String,
    actor_role: PeerRole,
}

impl<'a> ControllerProjectionService<'a> {
    pub fn new(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
    ) -> Self {
        Self {
            consensus,
            actor: actor.into(),
            actor_role,
        }
    }

    fn map_propose_err(err: ProposeError) -> Error {
        match err {
            ProposeError::NotLeader(_) | ProposeError::NoQuorum(_) => {
                Error::ResourceExhausted("controller leader or quorum unavailable".into())
            }
            ProposeError::Other(e) => e,
        }
    }

    fn audit(&self, now_ms: u64, action: &str, target: &str, detail: String) -> AuditInput {
        AuditInput {
            timestamp_ms: now_ms,
            actor: self.actor.clone(),
            actor_role: self.actor_role,
            action: action.to_owned(),
            target: target.to_owned(),
            confirmation_digest: None,
            outcome: "ok".to_owned(),
            detail,
        }
    }

    /// Persist a new projection catalog entry across controller quorum.
    pub fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        req.validate()?;
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "projection_create",
            req.spec.projection_id.as_str(),
            format!(
                "source={} export={}",
                req.spec.source.kind_str(),
                req.spec.export_path
            ),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::CreateProjection {
                req: req.clone(),
                now_ms,
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        self.get_projection(&req.spec.projection_id)
    }

    /// Fetch a single projection catalog entry by ID.
    pub fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        self.consensus.store().get_projection(projection_id)
    }

    /// Fetch a single projection catalog entry as a shared `Arc` without deep cloning.
    pub(crate) fn get_projection_arc(
        &self,
        projection_id: &ProjectionId,
    ) -> Result<Arc<ProjectionRef>> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        self.consensus.store().get_projection_arc(projection_id)
    }

    /// List all persisted projection catalog entries.
    pub fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        self.consensus.store().list_projections()
    }

    /// List all persisted projection catalog entries as shared `Arc`s without deep cloning.
    pub(crate) fn list_projections_arc(&self) -> Result<Vec<Arc<ProjectionRef>>> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        self.consensus.store().list_projections_arc()
    }

    /// Delete a projection catalog entry across controller quorum.
    pub fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        req.validate()?;
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "projection_delete",
            req.projection_id.as_str(),
            "deleted projection catalog entry".to_owned(),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::DeleteProjection {
                req: req.clone(),
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        Ok(())
    }
}
