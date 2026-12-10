//! Tier 1 Quorum coordinator with `r - 1` persistent bounded peer-sender threads.
//!
//! Guarantees that a dead or slow minority replica never stalls quorum progress,
//! enforces strict monotonic authority terms on step-down, repairs lagging or divergent peers
//! on `LogGap` from [`super::ReplicatedLog`], and provides quorum `read_fence`.

mod coordinator;
mod dispatch;
#[cfg(test)]
mod read_fence_tests;
mod state;
mod step_down;
mod worker;

pub use coordinator::QuorumCoordinator;
pub use state::BatchGuard;

use contracts::replication::{AuthorityTerm, QuorumReplica, ReplicaGroupId, ReplicaId};
use model::{Error, Result};
use std::{sync::Arc, time::Duration};

pub(super) const MAX_PEER_QUEUE: usize = 64;
pub(super) const MAX_LOG_GAP_BACKFILL_ROUNDS: usize = 64;
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for a Tier 1 Primary [`QuorumCoordinator`].
#[derive(Clone, Debug)]
pub struct QuorumConfig {
    pub group: ReplicaGroupId,
    pub replica: ReplicaId,
    pub term: AuthorityTerm,
    pub rpc_timeout: Duration,
}

impl QuorumConfig {
    pub fn new(group: ReplicaGroupId, replica: ReplicaId, term: AuthorityTerm) -> Self {
        Self {
            group,
            replica,
            term,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.replica.validate()?;
        self.term.validate()?;
        if self.rpc_timeout.is_zero() {
            return Err(Error::InvalidArgument(
                "quorum rpc_timeout must be greater than zero".into(),
            ));
        }
        Ok(())
    }
}

/// One remote (or in-process) Tier 1 peer replica managed by [`QuorumCoordinator`].
#[derive(Clone)]
pub struct QuorumPeer {
    pub replica: ReplicaId,
    pub node: String,
    pub client: Arc<dyn QuorumReplica>,
}
