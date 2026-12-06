use super::{
    ApiState,
    response::{error_json, error_response, ok_json, propose_error_response},
};
use crate::{
    store::{ControllerCommand, ControllerStore},
    svc::autopilot,
};
use contracts::{
    agent::{AgentStatus, NodeState},
    controller::{AgentRecord, HeartbeatReply, HeartbeatRequest, PeerRole, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaRole},
};
use pki::{PeerPrincipal, now_ms};
use std::sync::Arc;
use transport::ControllerHttpResponse;

pub(super) fn handle_agent_heartbeat(
    state: &ApiState,
    peer: PeerPrincipal,
    req: HeartbeatRequest,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    if peer.role != PeerRole::Agent || peer.node_id() != req.status.node_id {
        return error_json(
            403,
            "heartbeat node_id does not match authenticated mTLS Agent PeerPrincipal",
        );
    }

    let now_ms = now_ms();
    let store = state.consensus.store();
    let existing = store
        .find_agent_by_node_id(&req.status.node_id)
        .ok()
        .flatten();
    let existing_group = req
        .status
        .group_id
        .and_then(|gid| store.find_replica_group(gid).ok().flatten());
    if req.status.group_id.is_some() {
        let authorized_term = existing_group.as_ref().map_or_else(
            || AuthorityTerm(store.raft_meta().cluster_epoch.max(1)),
            |g| g.term,
        );
        if req.status.last_term > authorized_term {
            return error_json(
                403,
                "heartbeat last_term exceeds controller-authorized term",
            );
        }
    }
    let desired_state = existing.as_ref().map(|a| a.node_state);

    let mut effective_state =
        resolve_effective_state(desired_state, &req.status, existing_group.as_deref());
    if desired_state == Some(NodeState::Active) && effective_state == NodeState::Degraded {
        effective_state = apply_gray_failure_brake(state, store, &req.status);
    }

    let maintenance = if !req.in_flight_maintenance.is_empty() {
        req.in_flight_maintenance.clone()
    } else {
        req.status.in_flight_maintenance.clone()
    };

    // Record volatile liveness/telemetry in EphemeralControlPlane RAM (0 Raft WAL fsyncs, 0 revision bumps).
    state.ephemeral.record_heartbeat(
        req.status.replica_id,
        &req.status.node_id,
        now_ms,
        maintenance,
        Some(req.status.clone()),
        req.status.node_state == NodeState::Degraded,
    );

    let expected_role = resolve_expected_role(existing_group.as_deref(), &req.status);
    let group_needs_upsert =
        group_requires_upsert(existing.as_deref(), existing_group.as_deref(), &req.status);
    let durable_changed =
        agent_durable_fields_changed(existing.as_deref(), &req, expected_role, effective_state);

    if !durable_changed && !group_needs_upsert {
        let meta = store.raft_meta();
        return ok_json(&HeartbeatReply {
            revision: meta.revision,
            server_time_ms: now_ms,
            desired_state: desired_state.map(|_| effective_state),
            domain_revisions: meta.domain_revisions,
        });
    }

    let group_id = req.status.group_id;
    let replica_id = req.status.replica_id;
    let reported_role = req.status.role;
    let last_term = req.status.last_term;
    let record = build_agent_record(req, expected_role, effective_state, now_ms);
    if let Err(err) = record.validate() {
        return error_response(err);
    }

    let command = build_heartbeat_command(
        group_id.filter(|_| group_needs_upsert),
        replica_id,
        reported_role,
        last_term,
        existing_group,
        record,
    );
    let committed = match state.consensus.propose(command) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    let (revision, _) = match committed.into_result() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let domain_revisions = store.raft_meta().domain_revisions;
    ok_json(&HeartbeatReply {
        revision,
        server_time_ms: now_ms,
        desired_state: desired_state.map(|_| effective_state),
        domain_revisions,
    })
}

fn resolve_effective_state(
    desired_state: Option<NodeState>,
    status: &AgentStatus,
    existing_group: Option<&ReplicaGroupRecord>,
) -> NodeState {
    match (desired_state, status.node_state) {
        (_, NodeState::Fenced) => NodeState::Fenced,
        (Some(NodeState::Fenced), NodeState::Active) => {
            // Allow a restarted/recovered Follower (or current leader) at >= group.term
            // to clear a stale Fenced state once healthy again.
            let valid_term = existing_group.is_none_or(|g| {
                status.last_term >= g.term
                    && (status.role == ReplicaRole::Follower
                        || status.replica_id == g.leader_replica)
            });
            if valid_term {
                NodeState::Active
            } else {
                NodeState::Fenced
            }
        }
        (Some(NodeState::Active), NodeState::Degraded) => NodeState::Degraded,
        (Some(NodeState::Degraded), NodeState::Active) => NodeState::Active,
        (Some(prev), _) => prev,
        (None, reported) => reported,
    }
}

/// Enforce Hard Cascading Isolation Brake if agent transitions `Active -> Degraded`.
fn apply_gray_failure_brake(
    state: &ApiState,
    store: &ControllerStore,
    status: &AgentStatus,
) -> NodeState {
    let all_agents = state.ephemeral.merge_agents(&store.list_agents_arc());
    let all_groups = store.list_replica_groups_arc().unwrap_or_default();
    let decision = autopilot::evaluate_gray_failure_brake(
        &state.consensus,
        &all_agents,
        &all_groups,
        &[status.replica_id],
        "agent heartbeat degraded signal",
    );
    if decision.allowed.is_empty() {
        for evt in decision.events {
            let _ = state
                .consensus
                .propose(ControllerCommand::RecordOutboxEvent {
                    created_at_ms: evt.time_ms,
                    event: Box::new(evt),
                });
        }
        NodeState::Active
    } else {
        NodeState::Degraded
    }
}

fn resolve_expected_role(
    existing_group: Option<&ReplicaGroupRecord>,
    status: &AgentStatus,
) -> ReplicaRole {
    match (existing_group, status.role) {
        (Some(grp), ReplicaRole::Primary)
            if status.replica_id != grp.leader_replica
                && (status.last_term < grp.term
                    || (status.last_term == grp.term && grp.last_promotion_ms > 0)) =>
        {
            ReplicaRole::Follower
        }
        (_, r) => r,
    }
}

fn group_requires_upsert(
    existing: Option<&AgentRecord>,
    existing_group: Option<&ReplicaGroupRecord>,
    status: &AgentStatus,
) -> bool {
    match (status.group_id, existing_group) {
        (Some(_), None) => {
            status.role != ReplicaRole::Standalone && status.role == ReplicaRole::Primary
        }
        (Some(_), Some(grp)) if status.role != ReplicaRole::Standalone => {
            !grp.members.contains(&status.replica_id)
                || (status.last_term < grp.term
                    && status.role == ReplicaRole::Primary
                    && existing.is_none_or(|e| e.node_state != NodeState::Fenced))
                || (status.last_term == grp.term
                    && status.role == ReplicaRole::Primary
                    && status.replica_id != grp.leader_replica
                    && grp.last_promotion_ms == 0)
        }
        _ => false,
    }
}

fn agent_durable_fields_changed(
    existing: Option<&AgentRecord>,
    req: &HeartbeatRequest,
    expected_role: ReplicaRole,
    effective_state: NodeState,
) -> bool {
    existing.is_none_or(|ex| {
        ex.replica_id != req.status.replica_id
            || ex.pool_id != req.status.pool_id
            || ex.node_id != req.status.node_id
            || ex.rack != req.status.rack
            || ex.rpc_addr != req.status.rpc_addr
            || ex.metrics_addr != req.status.metrics_addr
            || ex.role != expected_role
            || ex.node_state != effective_state
            || ex.zone != req.zone
            || ex.media_class != req.media_class
            || ex.tier_role != req.tier_role
            || ex.labels != req.labels
            || ex.primary_affinity != req.primary_affinity
    })
}

fn build_agent_record(
    req: HeartbeatRequest,
    expected_role: ReplicaRole,
    effective_state: NodeState,
    now_ms: u64,
) -> AgentRecord {
    AgentRecord {
        replica_id: req.status.replica_id,
        pool_id: req.status.pool_id.clone(),
        node_id: req.status.node_id.clone(),
        rack: req.status.rack.clone(),
        rpc_addr: req.status.rpc_addr.clone(),
        metrics_addr: req.status.metrics_addr.clone(),
        role: expected_role,
        node_state: effective_state,
        last_heartbeat_ms: now_ms,
        last_status: Some(req.status),
        zone: req.zone,
        media_class: req.media_class,
        tier_role: req.tier_role,
        labels: req.labels,
        primary_affinity: req.primary_affinity,
    }
}

fn build_heartbeat_command(
    upsert_group_id: Option<contracts::replication::ReplicaGroupId>,
    replica_id: contracts::replication::ReplicaId,
    reported_role: ReplicaRole,
    last_term: contracts::replication::AuthorityTerm,
    existing_group: Option<Arc<ReplicaGroupRecord>>,
    record: AgentRecord,
) -> ControllerCommand {
    let Some(group_id) = upsert_group_id else {
        return ControllerCommand::UpsertAgent {
            record: Box::new(record),
        };
    };

    let mut group = existing_group
        .as_deref()
        .cloned()
        .unwrap_or(ReplicaGroupRecord {
            group_id,
            leader_replica: replica_id,
            term: last_term,
            members: vec![replica_id],
            erasure: None,
            last_promotion_ms: 0,
            sub_quorum_fail_closed: false,
        });
    if !group.members.contains(&replica_id) {
        group.members.push(replica_id);
        group.members.sort();
    }
    if reported_role == ReplicaRole::Primary
        && last_term == group.term
        && group.last_promotion_ms == 0
    {
        group.leader_replica = replica_id;
    }
    ControllerCommand::Batch {
        commands: vec![
            ControllerCommand::UpsertAgent {
                record: Box::new(record),
            },
            ControllerCommand::UpsertReplicaGroup {
                record: Box::new(group),
            },
        ],
    }
}
