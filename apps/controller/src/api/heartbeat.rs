use super::{
    ApiState,
    response::{error_json, error_response, ok_json, propose_error_response},
};
use crate::{autopilot_ctrl, store::ControllerCommand};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, HeartbeatReply, HeartbeatRequest, PeerRole, ReplicaGroupRecord},
    replication::ReplicaRole,
};
use transport::{
    ControllerHttpResponse,
    pki::{PeerPrincipal, unix_now_ms},
};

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
    if peer.role == PeerRole::Agent && peer.node_id != req.status.node_id {
        return error_json(
            403,
            "agent heartbeat node_id does not match SPIFFE principal",
        );
    }
    let now_ms = unix_now_ms();
    let store = state.consensus.store();
    let existing = store
        .find_agent_by_node_id(&req.status.node_id)
        .ok()
        .flatten();
    let existing_group = req
        .status
        .group_id
        .and_then(|gid| store.find_replica_group(gid).ok().flatten());
    let desired_state = existing.as_ref().map(|a| a.node_state);
    let mut effective_state = match (desired_state, req.status.node_state) {
        (_, NodeState::Fenced) => NodeState::Fenced,
        (Some(NodeState::Fenced), NodeState::Active) => {
            // Allow a restarted/recovered Follower (or current leader) at >= group.term
            // to clear a stale Fenced state once healthy again.
            let valid_term = existing_group.as_ref().is_none_or(|g| {
                req.status.last_term >= g.term
                    && (req.status.role == ReplicaRole::Follower
                        || req.status.replica_id == g.leader_replica)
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
    };

    // Enforce Hard Cascading Isolation Brake if agent transitions Active -> Degraded.
    if desired_state == Some(NodeState::Active) && effective_state == NodeState::Degraded {
        let all_agents = state
            .consensus
            .liveness()
            .merge_agents(store.list_agents().unwrap_or_default());
        let all_groups = store.list_replica_groups().unwrap_or_default();
        let decision = autopilot_ctrl::evaluate_gray_failure_brake(
            &state.consensus,
            &all_agents,
            &all_groups,
            &[req.status.replica_id],
            "agent heartbeat degraded signal",
        );
        if decision.allowed.is_empty() {
            effective_state = NodeState::Active;
            for evt in decision.events {
                let _ = state
                    .consensus
                    .propose(ControllerCommand::RecordOutboxEvent {
                        created_at_ms: evt.time_ms,
                        event: evt,
                    });
            }
        }
    }

    let maintenance = if !req.in_flight_maintenance.is_empty() {
        req.in_flight_maintenance.clone()
    } else {
        req.status.in_flight_maintenance.clone()
    };

    // Record volatile liveness/telemetry in Leader RAM (0 Raft WAL fsyncs, 0 revision bumps).
    state.consensus.liveness().record_heartbeat(
        req.status.replica_id,
        &req.status.node_id,
        now_ms,
        maintenance,
        Some(req.status.clone()),
        req.status.node_state == NodeState::Degraded,
    );

    let expected_role = match (&existing_group, req.status.role) {
        (Some(grp), ReplicaRole::Primary)
            if req.status.replica_id != grp.leader_replica
                && (req.status.last_term < grp.term
                    || (req.status.last_term == grp.term && grp.last_promotion_ms > 0)) =>
        {
            ReplicaRole::Follower
        }
        (_, r) => r,
    };

    let group_needs_upsert = match (req.status.group_id, &existing_group) {
        (Some(_), None) => {
            req.status.role != ReplicaRole::Standalone && req.status.role == ReplicaRole::Primary
        }
        (Some(_), Some(grp)) if req.status.role != ReplicaRole::Standalone => {
            !grp.members.contains(&req.status.replica_id)
                || (req.status.last_term > grp.term && req.status.role == ReplicaRole::Primary)
                || (req.status.last_term < grp.term
                    && req.status.role == ReplicaRole::Primary
                    && existing
                        .as_ref()
                        .is_none_or(|e| e.node_state != NodeState::Fenced))
                || (req.status.last_term == grp.term
                    && req.status.role == ReplicaRole::Primary
                    && req.status.replica_id != grp.leader_replica
                    && grp.last_promotion_ms == 0)
        }
        _ => false,
    };

    let durable_changed = existing.as_ref().is_none_or(|ex| {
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
    });

    if !durable_changed && !group_needs_upsert {
        let revision = store.raft_meta().revision;
        return ok_json(&HeartbeatReply {
            revision,
            server_time_ms: now_ms,
            desired_state: desired_state.map(|_| effective_state),
        });
    }

    let record = AgentRecord {
        replica_id: req.status.replica_id,
        pool_id: req.status.pool_id.clone(),
        node_id: req.status.node_id.clone(),
        rack: req.status.rack.clone(),
        rpc_addr: req.status.rpc_addr.clone(),
        metrics_addr: req.status.metrics_addr.clone(),
        role: expected_role,
        node_state: effective_state,
        last_heartbeat_ms: now_ms,
        last_status: Some(req.status.clone()),
        zone: req.zone,
        media_class: req.media_class,
        tier_role: req.tier_role,
        labels: req.labels,
        primary_affinity: req.primary_affinity,
    };
    if let Err(err) = record.validate() {
        return error_response(err);
    }

    let command = if let (Some(group_id), true) = (req.status.group_id, group_needs_upsert) {
        let mut group = existing_group
            .as_deref()
            .cloned()
            .unwrap_or(ReplicaGroupRecord {
                group_id,
                leader_replica: req.status.replica_id,
                term: req.status.last_term,
                members: vec![req.status.replica_id],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            });
        if !group.members.contains(&req.status.replica_id) {
            group.members.push(req.status.replica_id);
            group.members.sort();
        }
        if req.status.role == ReplicaRole::Primary
            && (req.status.last_term > group.term
                || (req.status.last_term == group.term && group.last_promotion_ms == 0))
        {
            group.leader_replica = req.status.replica_id;
            group.term = req.status.last_term;
        }
        ControllerCommand::Batch {
            commands: vec![
                ControllerCommand::UpsertAgent {
                    record: Box::new(record),
                },
                ControllerCommand::UpsertReplicaGroup { record: group },
            ],
        }
    } else {
        ControllerCommand::UpsertAgent {
            record: Box::new(record),
        }
    };

    let committed = match state.consensus.propose(command) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    let (revision, _) = match committed.into_result() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    ok_json(&HeartbeatReply {
        revision,
        server_time_ms: now_ms,
        desired_state: desired_state.map(|_| effective_state),
    })
}
