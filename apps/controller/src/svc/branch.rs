//! Control-plane [`contracts::branch::BranchPort`] service backed by [`ConsensusEngine`].

use crate::{
    consensus::ConsensusEngine, service_ctx::ControllerServiceCtx, store::ControllerCommand,
};
use contracts::{
    branch::{
        AsOfPoint, BranchDiffEntry, BranchId, BranchPort, BranchRef, BranchScope, BranchStatus,
        CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
    },
    controller::PeerRole,
};
use model::{Error, Result};
use pki::unix_now_ms;
use std::sync::Arc;

/// Synchronous control-plane branch catalog service implementing [`BranchPort`].
pub struct BranchService<'a> {
    ctx: ControllerServiceCtx<'a>,
}

impl<'a> BranchService<'a> {
    pub fn new(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
    ) -> Self {
        Self {
            ctx: ControllerServiceCtx::new(consensus, actor, actor_role),
        }
    }

    /// Fetch a single branch entry as a shared `Arc` without deep cloning.
    pub(crate) fn get_branch_arc(&self, branch_id: &BranchId) -> Result<Arc<BranchRef>> {
        self.ctx.require_readable_quorum()?;
        self.ctx.store().get_branch_arc(branch_id)
    }

    /// List branch entries as shared `Arc`s without deep cloning.
    pub(crate) fn list_branches_arc(
        &self,
        scope: Option<&BranchScope>,
    ) -> Result<Vec<Arc<BranchRef>>> {
        self.ctx.require_readable_quorum()?;
        self.ctx.store().list_branches_arc(scope)
    }
}

impl BranchPort for BranchService<'_> {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        self.ctx.require_leader()?;
        let now_ms = unix_now_ms();
        let audit = self.ctx.audit(
            now_ms,
            "branch_create",
            req.branch_id.as_str(),
            format!("scope={}:{}", req.scope.kind_str(), req.scope.target()),
        );
        let outcome = self.ctx.propose(ControllerCommand::CreateBranch {
            req: Box::new(req.clone()),
            now_ms,
            audit: Box::new(audit),
        })?;
        outcome.into_result()?;
        self.get_branch(&req.branch_id)
    }

    fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        self.ctx.require_readable_quorum()?;
        self.ctx.store().get_branch(branch_id)
    }

    fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        self.ctx.require_readable_quorum()?;
        self.ctx.store().list_branches(scope)
    }

    fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        self.ctx.require_leader()?;
        let now_ms = unix_now_ms();
        let audit = self.ctx.audit(
            now_ms,
            "branch_delete",
            req.branch_id.as_str(),
            "deleted branch catalog entry".to_owned(),
        );
        let outcome = self.ctx.propose(ControllerCommand::DeleteBranch {
            req: req.clone(),
            audit: Box::new(audit),
        })?;
        outcome.into_result()?;
        Ok(())
    }

    fn diff_branches(&self, req: &DiffBranchReq) -> Result<Vec<BranchDiffEntry>> {
        req.validate()?;
        self.ctx.require_readable_quorum()?;
        let store = self.ctx.store();
        let _src = store.get_branch_arc(&req.source_branch)?;
        let _dst = store.get_branch_arc(&req.target_branch)?;
        Ok(Vec::new())
    }

    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        req.validate()?;
        self.ctx.require_leader()?;
        let store = self.ctx.store();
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
        let audit = self.ctx.audit(
            now_ms,
            "branch_merge",
            req.source_branch.as_str(),
            format!("target={} strategy={:?}", req.target_branch, req.strategy),
        );
        let outcome = self.ctx.propose(ControllerCommand::MergeBranch {
            req: Box::new(req.clone()),
            now_ms,
            audit: Box::new(audit),
        })?;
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
        self.ctx.require_readable_quorum()?;
        self.ctx.store().resolve_branch_as_of(as_of)
    }
}
