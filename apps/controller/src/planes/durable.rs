//! Explicit Port/Facade trait for the durable, Raft-replicated control plane.

use crate::{
    config::ControllerConfig,
    consensus::{ConsensusEngine, ConsensusRole, ProposeError},
    store::{ApplyOutcome, ControllerCommand, ControllerStore},
};
use contracts::{
    controller::LeaderRedirect,
    replication::{AuthorityTerm, ReplicaId},
};
use std::sync::Arc;
use tokio::sync::watch;

/// Explicit Facade/Port trait isolating durable Raft-replicated controller state from
/// high-churn ephemeral runtime state ([`super::EphemeralControlPlane`]).
///
/// Durable control-plane services (`BranchService`, `ProjectionService`, `AutoRagService`,
/// `ShieldService`, PKI/CA, audit log, table catalog) depend strictly on this port.
pub trait DurableControlPlane: Send + Sync {
    /// Static controller replica configuration.
    fn config(&self) -> &ControllerConfig;

    /// Current Raft consensus role (`Follower`, `Candidate`, `Leader`).
    fn role(&self) -> ConsensusRole;

    /// Whether this controller replica is currently the elected Raft leader.
    fn is_leader(&self) -> bool {
        self.role() == ConsensusRole::Leader
    }

    /// Whether this replica currently holds an active healthy quorum lease.
    fn has_active_quorum(&self) -> bool;

    /// Verify active Raft leader status with a valid quorum lease.
    fn require_leader(&self) -> std::result::Result<AuthorityTerm, ProposeError>;

    /// Verify a readable quorum lease (Leader or healthy Follower) for wait-free snapshot reads.
    fn require_readable_quorum(
        &self,
    ) -> std::result::Result<(AuthorityTerm, ReplicaId, String), ProposeError>;

    /// Build a leader-redirect hint for non-leader responses.
    fn leader_redirect(&self, message: &str) -> LeaderRedirect;

    /// Propose and quorum-commit a deterministic [`ControllerCommand`] through Raft group-commit.
    fn propose(
        &self,
        command: ControllerCommand,
    ) -> std::result::Result<ApplyOutcome, ProposeError>;

    /// Access the durable [`ControllerStore`] (KV/WAL + wait-free `ArcSwap` projections).
    fn store(&self) -> &Arc<ControllerStore>;

    /// Subscribe to monotonic durable revision notifications for long-poll discovery/watch.
    fn subscribe_revision(&self) -> watch::Receiver<u64>;
}

impl DurableControlPlane for ConsensusEngine {
    fn config(&self) -> &ControllerConfig {
        ConsensusEngine::config(self)
    }

    fn role(&self) -> ConsensusRole {
        ConsensusEngine::role(self)
    }

    fn has_active_quorum(&self) -> bool {
        ConsensusEngine::has_active_quorum(self)
    }

    fn require_leader(&self) -> std::result::Result<AuthorityTerm, ProposeError> {
        ConsensusEngine::require_leader(self)
    }

    fn require_readable_quorum(
        &self,
    ) -> std::result::Result<(AuthorityTerm, ReplicaId, String), ProposeError> {
        ConsensusEngine::require_readable_quorum(self)
    }

    fn leader_redirect(&self, message: &str) -> LeaderRedirect {
        ConsensusEngine::leader_redirect(self, message)
    }

    fn propose(
        &self,
        command: ControllerCommand,
    ) -> std::result::Result<ApplyOutcome, ProposeError> {
        ConsensusEngine::propose(self, command)
    }

    fn store(&self) -> &Arc<ControllerStore> {
        ConsensusEngine::store(self)
    }

    fn subscribe_revision(&self) -> watch::Receiver<u64> {
        ConsensusEngine::subscribe_revision(self)
    }
}
