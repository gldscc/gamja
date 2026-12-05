//! Bidirectional `k = 32` deterministic overlay tree (`contracts::controller::compute_tree_position`)
//! for 10,000+ node `ClusterMapEpoch` fanout and upward `AggregatedLivenessReport` ingestion.

use crate::{
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::ConsensusEngine,
    planes::{DurableControlPlane, EphemeralControlPlane},
    store::{AdvanceClusterEpochCmd, ControllerCommand},
    svc::autopilot,
};
use contracts::{
    agent::NodeState,
    controller::{
        AgentRecord, AggregatedLivenessReport, ClusterMapEpoch, PeerRole, compute_tree_position,
        validate_node_id,
    },
    replication::ReplicaId,
};
use model::Result;
use pki::{PeerPrincipal, now_ms};
use std::{collections::BTreeMap, sync::Arc};
use transport::{
    ControllerHttpResponse, control::LivenessDeltaReply, control::TreePositionReply,
    control::TreePositionRequest,
};

/// Build the sorted, deduplicated list of live (non-`Fenced`) node IDs for deterministic `k = 32` tree routing.
pub fn compute_sorted_live_nodes(agents: &[AgentRecord]) -> Vec<String> {
    let mut nodes: Vec<String> = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Fenced))
        .map(|a| a.node_id.clone())
        .collect();
    nodes.sort();
    nodes.dedup();
    nodes
}

/// Build the current epoch-stamped `ClusterMapEpoch` merged with ephemeral liveness leases.
pub fn build_cluster_map_epoch(consensus: &ConsensusEngine) -> Result<ClusterMapEpoch> {
    consensus.ephemeral().cluster_map_epoch(consensus)
}

/// Build the current epoch-stamped `ClusterMapEpoch` strictly from the durable and ephemeral plane ports.
pub(crate) fn build_cluster_map_epoch_from_planes(
    durable: &dyn DurableControlPlane,
    ephemeral: &dyn EphemeralControlPlane,
) -> Result<ClusterMapEpoch> {
    let store = durable.store();
    let meta = store.raft_meta();
    let agents = ephemeral.merge_agents(&store.list_agents_arc());
    let unavailable_replicas: Vec<ReplicaId> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance))
        .map(|a| a.replica_id)
        .collect();
    let epoch = meta.cluster_epoch.max(1);
    Ok(ClusterMapEpoch {
        epoch,
        revision: meta.revision,
        min_term: epoch,
        agents: agents.into_iter().map(Arc::unwrap_or_clone).collect(),
        unavailable_replicas,
    })
}

/// Serve `POST /v1/ctrl/tree-position` from wait-free snapshot (allowed on Leader & healthy Followers).
pub(crate) fn handle_tree_position(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    req: TreePositionRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_readable_quorum() {
        return propose_error_response(err);
    }
    let target_node = req.node_id.unwrap_or_else(|| peer.node_id.clone());
    if let Err(err) = validate_node_id(&target_node) {
        return error_response(err);
    }
    let cluster_map_epoch = match build_cluster_map_epoch(consensus) {
        Ok(map) => map,
        Err(err) => return error_response(err),
    };
    let live_nodes = compute_sorted_live_nodes(&cluster_map_epoch.agents);
    let position = compute_tree_position(&live_nodes, &target_node);
    ok_json(&TreePositionReply {
        epoch: cluster_map_epoch.epoch,
        revision: cluster_map_epoch.revision,
        cluster_size: live_nodes.len(),
        position,
        cluster_map_epoch,
    })
}

/// Serve `POST /v1/ctrl/liveness-delta` accepting upward `AggregatedLivenessReport` from tree parents.
///
/// Updates `LivenessLeaseTable` in RAM (0 Raft commits) for steady-state alive nodes and proposes
/// Raft state transitions ONLY for genuine Alive <-> Dead/Degraded changes.
pub(crate) fn handle_liveness_delta(
    consensus: &ConsensusEngine,
    req: AggregatedLivenessReport,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }

    let store = consensus.store();
    let now_ms = now_ms();
    let agents = store.list_agents_arc();
    let by_node: BTreeMap<&str, &AgentRecord> = agents
        .iter()
        .map(|rec| (rec.node_id.as_str(), rec.as_ref()))
        .collect();

    // Refresh reporter & alive nodes purely in RAM (0 Raft commits, 0 revision bumps).
    let mut accepted_alive = 0usize;
    if let Some(reporter) = by_node.get(req.reporter_node_id.as_str()) {
        consensus
            .ephemeral()
            .record_alive(reporter.replica_id, &reporter.node_id, now_ms);
    }
    let mut recover_to_active = Vec::new();
    for node_id in &req.alive_nodes {
        if let Some(agent) = by_node.get(node_id.as_str()) {
            consensus
                .ephemeral()
                .record_alive(agent.replica_id, node_id, now_ms);
            accepted_alive += 1;
            if agent.node_state == NodeState::Degraded {
                recover_to_active.push((agent.replica_id, NodeState::Active));
            }
        }
    }

    let mut transitions_committed = 0usize;

    // Recover previously Degraded nodes that are now reported Alive.
    if !recover_to_active.is_empty() {
        let count = recover_to_active.len();
        let audit = AuditInput {
            timestamp_ms: now_ms,
            actor: req.reporter_node_id.clone(),
            actor_role: PeerRole::Agent,
            action: "liveness_recover_active".into(),
            target: req.reporter_node_id.clone(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: format!("recovered {count} degraded node(s) to active"),
        };
        match consensus.propose(ControllerCommand::SetAgentsState {
            updates: recover_to_active,
            audit: Some(Box::new(audit)),
        }) {
            Ok(outcome) => {
                if let Err(err) = outcome.into_result() {
                    return error_response(err);
                }
                transitions_committed += count;
            }
            Err(err) => return propose_error_response(err),
        }
    }

    // Evaluate genuine Active -> Degraded reports through Hard Cascading Isolation Brake.
    let degraded_candidates: Vec<ReplicaId> = req
        .degraded_nodes
        .iter()
        .filter_map(|node_id| by_node.get(node_id.as_str()))
        .filter(|agent| agent.node_state == NodeState::Active)
        .map(|agent| agent.replica_id)
        .collect();
    if !degraded_candidates.is_empty() {
        match autopilot::isolate_gray_failure_candidates(
            consensus,
            &degraded_candidates,
            &format!(
                "tree liveness-delta degraded report from {}",
                req.reporter_node_id
            ),
        ) {
            Ok(decision) => {
                transitions_committed += decision.allowed.len();
            }
            Err(err) => return error_response(err),
        }
    }

    // Evaluate genuine Alive -> Dead reports via 1-commit AdvanceClusterEpoch (skipping during leader_grace_window).
    if !consensus.ephemeral().in_leader_grace_window() {
        let mut dead_replicas: Vec<ReplicaId> = req
            .dead_nodes
            .iter()
            .filter_map(|node_id| by_node.get(node_id.as_str()))
            .filter(|agent| !matches!(agent.node_state, NodeState::Fenced | NodeState::Maintenance))
            .map(|agent| agent.replica_id)
            .collect();
        dead_replicas.sort();
        dead_replicas.dedup();
        if !dead_replicas.is_empty() {
            let dead_count = dead_replicas.len();
            let audit = AuditInput {
                timestamp_ms: now_ms,
                actor: req.reporter_node_id.clone(),
                actor_role: PeerRole::Agent,
                action: "cluster_epoch_advance".into(),
                target: format!("failed_agents={dead_count}"),
                confirmation_digest: None,
                outcome: "ok".into(),
                detail: format!(
                    "tree liveness-delta dead report from {} ({dead_count} node(s))",
                    req.reporter_node_id
                ),
            };
            match consensus.propose(ControllerCommand::AdvanceClusterEpoch(Box::new(
                AdvanceClusterEpochCmd {
                    failed_agents: dead_replicas,
                    reason: format!("tree liveness-delta from {}", req.reporter_node_id),
                    now_ms,
                    audit,
                },
            ))) {
                Ok(outcome) => {
                    if let Err(err) = outcome.into_result() {
                        return error_response(err);
                    }
                    transitions_committed += dead_count;
                }
                Err(err) => return propose_error_response(err),
            }
        }
    }

    let meta = store.raft_meta();
    ok_json(&LivenessDeltaReply {
        revision: meta.revision,
        epoch: meta.cluster_epoch.max(1),
        accepted_alive,
        transitions_committed,
    })
}
