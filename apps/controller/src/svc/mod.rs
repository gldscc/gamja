//! Synchronous control-plane services for `gamja-controller`.

pub mod autopilot;
pub mod autorag;
pub mod branch;
pub(crate) mod hooks;
pub(crate) mod ops;
pub mod projection;
pub mod shield;

use crate::consensus::ConsensusEngine;
use contracts::{agent::NodeState, controller::AgentRecord, replication::ReplicaRole};
use model::{Error, Result};
use std::sync::Arc;

/// Resolve online storage agents (`Active` or `Cordoned`), ordered deterministically
/// with `Primary` replicas first, or fail closed if zero online agents exist.
pub(crate) fn online_storage_agents(
    consensus: &ConsensusEngine,
    domain: &str,
    op: &str,
) -> Result<Vec<Arc<AgentRecord>>> {
    let mut agents: Vec<Arc<AgentRecord>> = consensus
        .ephemeral()
        .merge_agents(&consensus.store().list_agents_arc())
        .into_iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .collect();
    if agents.is_empty() {
        return Err(Error::resource_exhausted(format!(
            "no online storage agents available for {domain} {op}"
        )));
    }
    agents.sort_by(|a, b| {
        (a.role != ReplicaRole::Primary, &a.node_id, a.replica_id).cmp(&(
            b.role != ReplicaRole::Primary,
            &b.node_id,
            b.replica_id,
        ))
    });
    Ok(agents)
}
