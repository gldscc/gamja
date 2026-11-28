//! Control-plane [`contracts::branch::BranchPort`] service backed by [`ConsensusEngine`].

use crate::{
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::ControllerCommand,
};
use contracts::{
    branch::{
        AsOfPoint, BranchDiffEntry, BranchId, BranchPort, BranchRef, BranchScope, BranchStatus,
        CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
    },
    controller::PeerRole,
};
use model::{Error, Result};
use std::sync::Arc;
use transport::pki::unix_now_ms;

/// Synchronous control-plane branch catalog service implementing [`BranchPort`].
pub struct ControllerBranchService<'a> {
    consensus: &'a ConsensusEngine,
    actor: String,
    actor_role: PeerRole,
}

impl<'a> ControllerBranchService<'a> {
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

    /// Fetch a single branch entry as a shared `Arc` without deep cloning.
    pub(crate) fn get_branch_arc(&self, branch_id: &BranchId) -> Result<Arc<BranchRef>> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        self.consensus.store().get_branch_arc(branch_id)
    }

    /// List branch entries as shared `Arc`s without deep cloning.
    pub(crate) fn list_branches_arc(
        &self,
        scope: Option<&BranchScope>,
    ) -> Result<Vec<Arc<BranchRef>>> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        self.consensus.store().list_branches_arc(scope)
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
}

impl BranchPort for ControllerBranchService<'_> {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "branch_create",
            req.branch_id.as_str(),
            format!("scope={}:{}", req.scope.kind_str(), req.scope.target()),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::CreateBranch {
                req: req.clone(),
                now_ms,
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        self.get_branch(&req.branch_id)
    }

    fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        self.consensus.store().get_branch(branch_id)
    }

    fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        self.consensus.store().list_branches(scope)
    }

    fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "branch_delete",
            req.branch_id.as_str(),
            "deleted branch catalog entry".to_owned(),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::DeleteBranch {
                req: req.clone(),
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        Ok(())
    }

    fn diff_branches(&self, req: &DiffBranchReq) -> Result<Vec<BranchDiffEntry>> {
        req.validate()?;
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        let store = self.consensus.store();
        let _src = store.get_branch_arc(&req.source_branch)?;
        let _dst = store.get_branch_arc(&req.target_branch)?;
        Ok(Vec::new())
    }

    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        req.validate()?;
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let store = self.consensus.store();
        let src_ref = store.get_branch_arc(&req.source_branch)?;
        if src_ref.status != BranchStatus::Active {
            return Err(Error::Conflict(format!(
                "source branch '{}' is not active",
                req.source_branch
            )));
        }
        if !req.target_branch.is_main() {
            let dst_ref = store.get_branch_arc(&req.target_branch)?;
            if dst_ref.status != BranchStatus::Active {
                return Err(Error::Conflict(format!(
                    "target branch '{}' is not active",
                    req.target_branch
                )));
            }
        }
        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "branch_merge",
            req.source_branch.as_str(),
            format!("target={} strategy={:?}", req.target_branch, req.strategy),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::MergeBranch {
                req: req.clone(),
                now_ms,
                audit,
            })
            .map_err(Self::map_propose_err)?;
        let (revision, _) = outcome.into_result()?;
        Ok(MergeReport {
            source_branch: req.source_branch.clone(),
            target_branch: req.target_branch.clone(),
            strategy: req.strategy,
            merged_keys: src_ref.overlay_key_count,
            deleted_keys: 0,
            overwritten_keys: 0,
            conflicts: Vec::new(),
            committed_generation: Some(revision),
            merged_at_ms: now_ms,
        })
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        self.consensus.store().resolve_branch_as_of(as_of)
    }
}
