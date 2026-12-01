#![forbid(unsafe_code)]
//! Shared Raft quorum-guard, proposal error-mapping, and audit-record context for
//! synchronous control-plane services (`autorag_ctrl`, `branch_ctrl`, `projection_ctrl`, `shield_ctrl`).

use crate::{
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{ApplyOutcome, ControllerCommand, ControllerStore},
};
use contracts::controller::PeerRole;
use model::{Error, Result};
use std::sync::Arc;

/// Shared Raft consensus and audit actor context for control-plane catalog services.
pub(crate) struct ControllerServiceCtx<'a> {
    consensus: &'a ConsensusEngine,
    actor: String,
    actor_role: PeerRole,
}

impl<'a> ControllerServiceCtx<'a> {
    pub(crate) fn new(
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

    pub(crate) fn actor(&self) -> &str {
        &self.actor
    }

    pub(crate) fn store(&self) -> &Arc<ControllerStore> {
        self.consensus.store()
    }

    pub(crate) fn require_leader(&self) -> Result<()> {
        self.consensus
            .require_leader()
            .map(|_| ())
            .map_err(map_propose_err)
    }

    pub(crate) fn require_readable_quorum(&self) -> Result<()> {
        self.consensus
            .require_readable_quorum()
            .map(|_| ())
            .map_err(map_propose_err)
    }

    pub(crate) fn propose(&self, command: ControllerCommand) -> Result<ApplyOutcome> {
        self.consensus.propose(command).map_err(map_propose_err)
    }

    pub(crate) fn audit(
        &self,
        now_ms: u64,
        action: &str,
        target: &str,
        detail: String,
    ) -> AuditInput {
        build_ok_audit(&self.actor, self.actor_role, now_ms, action, target, detail)
    }
}

pub(crate) fn map_propose_err(err: ProposeError) -> Error {
    match err {
        ProposeError::NotLeader(_) | ProposeError::NoQuorum(_) => {
            Error::ResourceExhausted("controller leader or quorum unavailable".into())
        }
        ProposeError::Other(e) => e,
    }
}

pub(crate) fn build_ok_audit(
    actor: &str,
    actor_role: PeerRole,
    now_ms: u64,
    action: &str,
    target: &str,
    detail: String,
) -> AuditInput {
    AuditInput {
        timestamp_ms: now_ms,
        actor: actor.to_owned(),
        actor_role,
        action: action.to_owned(),
        target: target.to_owned(),
        confirmation_digest: None,
        outcome: "ok".to_owned(),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::controller::LeaderRedirect;

    #[test]
    fn map_propose_err_normalizes_leader_and_quorum_failures() {
        let not_leader = ProposeError::NotLeader(LeaderRedirect {
            term: contracts::replication::AuthorityTerm(2),
            leader_id: Some(contracts::replication::ReplicaId([1u8; 16])),
            leader_addr: Some("127.0.0.1:7443".into()),
            message: "redirect".into(),
        });
        assert!(matches!(
            map_propose_err(not_leader),
            Error::ResourceExhausted(_)
        ));
        assert!(matches!(
            map_propose_err(ProposeError::NoQuorum("split".into())),
            Error::ResourceExhausted(_)
        ));
        assert!(matches!(
            map_propose_err(ProposeError::Other(Error::NotFound)),
            Error::NotFound
        ));
    }

    #[test]
    fn build_ok_audit_populates_canonical_fields() {
        let entry = build_ok_audit(
            "ops:alice",
            PeerRole::CliAdmin,
            1_700_000_000_000,
            "branch_create",
            "dev",
            "scope=table:users".into(),
        );
        assert_eq!(entry.timestamp_ms, 1_700_000_000_000);
        assert_eq!(entry.actor, "ops:alice");
        assert_eq!(entry.actor_role, PeerRole::CliAdmin);
        assert_eq!(entry.action, "branch_create");
        assert_eq!(entry.target, "dev");
        assert_eq!(entry.outcome, "ok");
        assert!(entry.confirmation_digest.is_none());
        assert_eq!(entry.detail, "scope=table:users");
    }
}
