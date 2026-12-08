use super::AgentAdminService;
use contracts::{
    agent::{
        NodeState, NodeStateRequest, PromoteTermReply, PromoteTermRequest, SealSegmentReport,
        SealSegmentRequest, StepDownReply, StepDownRequest,
    },
    replication::{AuthorityTerm, ReconcileReport, ReplicaGroupId, ReplicaRole, ReplicationStatus},
};
use model::{Error, Result};
use std::sync::Arc;

pub(super) struct ReplicationView {
    pub(super) role: ReplicaRole,
    pub(super) group_id: Option<ReplicaGroupId>,
    pub(super) last_term: AuthorityTerm,
    pub(super) last_order: u64,
    pub(super) committed_order: u64,
    pub(super) applied_order: u64,
}

impl AgentAdminService {
    pub(super) fn resolve_replication_view(
        &self,
        repl_status: Option<&ReplicationStatus>,
    ) -> ReplicationView {
        if let Some(r) = repl_status {
            ReplicationView {
                role: r.role,
                group_id: Some(r.group),
                last_term: r.term,
                last_order: r.committed_order.max(r.applied_order),
                committed_order: r.committed_order,
                applied_order: r.applied_order,
            }
        } else {
            let primary = self.microstore_router.primary_owner();
            let runtime = primary.runtime();
            let last_order = runtime.last_order();
            ReplicationView {
                role: ReplicaRole::Standalone,
                group_id: None,
                last_term: AuthorityTerm(runtime.last_term()),
                last_order,
                committed_order: last_order,
                applied_order: last_order,
            }
        }
    }

    pub(super) fn replication_status_inner(&self) -> Result<Option<ReplicationStatus>> {
        self.replication.as_ref().map(|r| r.status()).transpose()
    }

    pub(super) fn trigger_reconcile_inner(&self) -> Result<ReconcileReport> {
        let repl = self.replication.as_ref().ok_or(Error::InvalidArgument(
            "replication is not configured".into(),
        ))?;
        repl.trigger_reconcile()
    }

    pub(super) fn set_node_state_inner(&self, request: NodeStateRequest) -> Result<NodeState> {
        request.validate()?;
        if self.microstore_router.all_shards_fenced() && request.state != NodeState::Fenced {
            return Err(Error::Conflict(
                "fenced storage store cannot return to active state without recovery".into(),
            ));
        }
        self.set_state_local(request.state);
        Ok(request.state)
    }

    pub(super) fn planned_step_down_inner(
        &self,
        request: StepDownRequest,
    ) -> Result<StepDownReply> {
        let repl = self.replication.as_ref().ok_or(Error::InvalidArgument(
            "replication is not configured".into(),
        ))?;
        let reply = repl.planned_step_down(request)?;
        self.set_state_local(NodeState::Fenced);
        Ok(reply)
    }

    pub(super) fn promote_term_inner(
        &self,
        request: PromoteTermRequest,
    ) -> Result<PromoteTermReply> {
        let repl = self.replication.as_ref().ok_or(Error::InvalidArgument(
            "replication is not configured".into(),
        ))?;
        let reply = repl.promote_term(request)?;
        if !self.microstore_router.all_shards_fenced()
            && self.current_node_state() == NodeState::Fenced
        {
            let _guard = self.node_state_lock.lock();
            if !self.microstore_router.all_shards_fenced()
                && **self.node_state.load() == NodeState::Fenced
            {
                self.node_state.store(Arc::new(NodeState::Active));
            }
        }
        self.wake_heartbeat();
        Ok(reply)
    }

    pub(super) fn seal_segment_inner(
        &self,
        request: SealSegmentRequest,
    ) -> Result<SealSegmentReport> {
        let repl = self.replication.as_ref().ok_or(Error::InvalidArgument(
            "replication is not configured".into(),
        ))?;
        repl.seal_segment(request)
    }
}
