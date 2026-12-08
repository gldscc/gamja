use super::{
    ApiState,
    response::{error_json, error_response, ok_binary, propose_error_response},
};
use crate::{
    store::{ControllerCommand, ControllerStore, PrimaryClaimOutcome, ReplicaTermPolicy},
    svc::autopilot,
};
use contracts::{
    agent::{
        AgentStatus, DiskGcStats, ElasticMemoryStats, MaintenanceKind, NodeState, StoreActivity,
    },
    controller::{
        AgentRecord, DesiredNodeState, HeartbeatBatchReply, HeartbeatBatchRequest, HeartbeatItem,
        NodeDescriptor, PeerRole, ReplicaGroupRecord, binary_codec, maintenance_mask_to_kinds,
    },
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use pki::{PeerPrincipal, now_ms};
use std::sync::Arc;
use transport::ControllerHttpResponse;

pub(super) fn handle_agent_heartbeat_batch(
    state: &ApiState,
    peer: PeerPrincipal,
    req: HeartbeatBatchRequest,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    if peer.role != PeerRole::Agent {
        return error_json(
            403,
            "heartbeat requires an authenticated mTLS Agent PeerPrincipal",
        );
    }

    let now_ms = now_ms();
    let store = state.consensus.store();
    let single_node = req.entries.len() == 1;
    let mut desired_states = Vec::new();
    let mut missing_descriptors = Vec::new();
    let mut pending_commands = Vec::new();

    for mut item in req.entries {
        let descriptor = match item.descriptor.take() {
            Some(desc) => {
                state
                    .descriptor_cache
                    .insert(item.replica_id, (item.descriptor_hash, desc.clone()));
                desc
            }
            None => match state.descriptor_cache.get(&item.replica_id) {
                Some((cached_hash, desc)) if cached_hash == item.descriptor_hash => desc,
                _ => {
                    missing_descriptors.push(item.replica_id);
                    continue;
                }
            },
        };

        if single_node && peer.node_id() != descriptor.node_id {
            return error_json(
                403,
                "heartbeat node_id does not match authenticated mTLS Agent PeerPrincipal",
            );
        }

        let maintenance = match maintenance_mask_to_kinds(item.in_flight_maintenance) {
            Ok(kinds) => kinds,
            Err(err) => return error_response(err),
        };

        let existing = store
            .find_agent_by_node_id(&descriptor.node_id)
            .ok()
            .flatten();
        let existing_group = descriptor
            .group_id
            .and_then(|gid| store.find_replica_group(gid).ok().flatten())
            .or_else(|| {
                existing
                    .as_ref()
                    .and_then(|a| a.last_status.as_ref())
                    .and_then(|s| s.group_id)
                    .and_then(|gid| store.find_replica_group(gid).ok().flatten())
            })
            .or_else(|| store.find_replica_group_by_replica(item.replica_id));
        let group_id = descriptor
            .group_id
            .or_else(|| existing_group.as_ref().map(|g| g.group_id));
        let last_term = AuthorityTerm(item.last_term);
        if group_id.is_some()
            && !ReplicaTermPolicy::is_heartbeat_term_authorized(
                existing_group.as_deref(),
                store.raft_meta().cluster_epoch,
                last_term,
            )
        {
            return error_json(
                403,
                "heartbeat last_term exceeds controller-authorized term",
            );
        }

        let status = build_agent_status(&item, &descriptor, group_id, &maintenance);
        let leader_is_follower = existing_group.as_deref().is_some_and(|grp| {
            status.role == ReplicaRole::Primary
                && status.last_term == grp.term
                && status.replica_id != grp.leader_replica
                && grp.last_promotion_ms == 0
                && store
                    .find_agent_by_replica_id(grp.leader_replica)
                    .ok()
                    .flatten()
                    .is_some_and(|a| a.role == ReplicaRole::Follower)
        });
        let desired_state = existing.as_ref().map(|a| a.node_state);

        let mut effective_state = resolve_effective_state(
            desired_state,
            &status,
            existing_group.as_deref(),
            leader_is_follower,
        );
        if desired_state == Some(NodeState::Active) && effective_state == NodeState::Degraded {
            effective_state = apply_gray_failure_brake(state, store, &status);
        } else if status.node_state == NodeState::Active {
            state.ephemeral.clear_gray_failure_brake(status.replica_id);
        }

        // Record volatile liveness/telemetry in EphemeralControlPlane RAM (0 Raft WAL fsyncs, 0 revision bumps).
        state.ephemeral.record_heartbeat(
            status.replica_id,
            &status.node_id,
            now_ms,
            maintenance,
            Some(status.clone()),
            status.node_state == NodeState::Degraded,
        );

        if desired_state.is_some() {
            desired_states.push(DesiredNodeState {
                replica_id: status.replica_id,
                desired_state: effective_state,
            });
        }

        let expected_role = ReplicaTermPolicy::effective_role(
            existing_group.as_deref(),
            status.replica_id,
            status.role,
            status.last_term,
            leader_is_follower,
        );
        let group_needs_upsert =
            group_requires_upsert(existing_group.as_deref(), &status, leader_is_follower);
        let durable_changed = agent_durable_fields_changed(
            existing.as_deref(),
            status.replica_id,
            &descriptor,
            expected_role,
            effective_state,
        );

        if durable_changed || group_needs_upsert {
            let group_id = status.group_id;
            let replica_id = status.replica_id;
            let reported_role = status.role;
            let record =
                build_agent_record(descriptor, status, expected_role, effective_state, now_ms);
            if let Err(err) = record.validate() {
                return error_response(err);
            }
            push_heartbeat_commands(
                &mut pending_commands,
                group_id.filter(|_| group_needs_upsert),
                replica_id,
                reported_role,
                last_term,
                existing_group,
                record,
            );
        }
    }

    if pending_commands.is_empty() {
        let meta = store.raft_meta();
        return ok_binary(
            &HeartbeatBatchReply {
                revision: meta.revision,
                epoch: meta.cluster_epoch.max(1),
                server_time_ms: now_ms,
                domain_revisions: meta.domain_revisions,
                desired_states,
                missing_descriptors,
            },
            binary_codec::encode_heartbeat_batch_reply,
        );
    }

    let command = if pending_commands.len() == 1
        && let Some(single) = pending_commands.pop()
    {
        single
    } else {
        ControllerCommand::Batch {
            commands: pending_commands,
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
    let meta = store.raft_meta();
    ok_binary(
        &HeartbeatBatchReply {
            revision,
            epoch: meta.cluster_epoch.max(1),
            server_time_ms: now_ms,
            domain_revisions: meta.domain_revisions,
            desired_states,
            missing_descriptors,
        },
        binary_codec::encode_heartbeat_batch_reply,
    )
}

fn build_agent_status(
    item: &HeartbeatItem,
    descriptor: &NodeDescriptor,
    group_id: Option<ReplicaGroupId>,
    maintenance: &[MaintenanceKind],
) -> AgentStatus {
    AgentStatus {
        replica_id: item.replica_id,
        pool_id: descriptor.pool_id.clone(),
        node_id: descriptor.node_id.clone(),
        rack: descriptor.rack.clone(),
        node_state: item.node_state,
        role: item.role,
        group_id,
        last_term: AuthorityTerm(item.last_term),
        last_order: item.durable_order,
        committed_order: item.durable_order,
        applied_order: item.durable_order,
        generation: 0,
        uptime_secs: 0,
        version: String::new(),
        disk: DiskGcStats {
            capacity_bytes: item.capacity_bytes,
            committed_bytes: item.committed_bytes,
            ..DiskGcStats::default()
        },
        memory: ElasticMemoryStats {
            budget_bytes: item.memory_budget_bytes,
            used_bytes: item.memory_used_bytes,
            ..ElasticMemoryStats::default()
        },
        replication: None,
        activity: StoreActivity::default(),
        rpc_addr: descriptor.rpc_addr.clone(),
        metrics_addr: descriptor.metrics_addr.clone(),
        in_flight_maintenance: maintenance.to_vec(),
    }
}

fn resolve_effective_state(
    desired_state: Option<NodeState>,
    status: &AgentStatus,
    existing_group: Option<&ReplicaGroupRecord>,
    leader_is_follower: bool,
) -> NodeState {
    if let Some(grp) = existing_group
        && ReplicaTermPolicy::evaluate_primary_claim(
            grp,
            status.replica_id,
            status.role,
            status.last_term,
            leader_is_follower,
        ) == PrimaryClaimOutcome::FenceStaleOrRoguePrimary
    {
        return NodeState::Fenced;
    }
    match (desired_state, status.node_state) {
        (_, NodeState::Fenced) => NodeState::Fenced,
        (Some(NodeState::Fenced), NodeState::Active) => {
            if ReplicaTermPolicy::can_clear_fenced(
                existing_group,
                status.replica_id,
                status.role,
                status.last_term,
            ) {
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
    let all_agents = state.ephemeral.merge_agents(&store.agents_snapshot());
    let all_groups = store.list_replica_groups_arc().unwrap_or_default();
    let decision = autopilot::evaluate_gray_failure_brake(
        &state.consensus,
        &all_agents,
        &all_groups,
        &[status.replica_id],
        "agent heartbeat degraded signal",
    );
    if decision.allowed.is_empty() {
        autopilot::record_gray_failure_brake_events(&state.consensus, &decision.events);
        NodeState::Active
    } else {
        NodeState::Degraded
    }
}

fn group_requires_upsert(
    existing_group: Option<&ReplicaGroupRecord>,
    status: &AgentStatus,
    leader_is_follower: bool,
) -> bool {
    match (status.group_id, existing_group) {
        (Some(_), None) => status.role == ReplicaRole::Primary,
        (Some(_), Some(grp)) if status.role != ReplicaRole::Standalone => {
            !grp.members.contains(&status.replica_id)
                || ReplicaTermPolicy::evaluate_primary_claim(
                    grp,
                    status.replica_id,
                    status.role,
                    status.last_term,
                    leader_is_follower,
                ) == PrimaryClaimOutcome::PromoteEqualTermHandoff
        }
        _ => false,
    }
}

fn agent_durable_fields_changed(
    existing: Option<&AgentRecord>,
    replica_id: ReplicaId,
    descriptor: &NodeDescriptor,
    expected_role: ReplicaRole,
    effective_state: NodeState,
) -> bool {
    existing.is_none_or(|ex| {
        ex.replica_id != replica_id
            || ex.pool_id != descriptor.pool_id
            || ex.node_id != descriptor.node_id
            || ex.rack != descriptor.rack
            || ex.rpc_addr != descriptor.rpc_addr
            || ex.metrics_addr != descriptor.metrics_addr
            || ex.role != expected_role
            || ex.node_state != effective_state
            || ex.zone != descriptor.zone
            || ex.media_class != descriptor.media_class
            || ex.tier_role != descriptor.tier_role
            || ex.labels != descriptor.labels
            || ex.primary_affinity != descriptor.primary_affinity
    })
}

fn build_agent_record(
    descriptor: NodeDescriptor,
    status: AgentStatus,
    expected_role: ReplicaRole,
    effective_state: NodeState,
    now_ms: u64,
) -> AgentRecord {
    AgentRecord {
        replica_id: status.replica_id,
        pool_id: descriptor.pool_id,
        node_id: descriptor.node_id,
        rack: descriptor.rack,
        rpc_addr: descriptor.rpc_addr,
        metrics_addr: descriptor.metrics_addr,
        role: expected_role,
        node_state: effective_state,
        last_heartbeat_ms: now_ms,
        last_status: Some(status),
        zone: descriptor.zone,
        media_class: descriptor.media_class,
        tier_role: descriptor.tier_role,
        labels: descriptor.labels,
        primary_affinity: descriptor.primary_affinity,
    }
}

fn push_heartbeat_commands(
    commands: &mut Vec<ControllerCommand>,
    upsert_group_id: Option<ReplicaGroupId>,
    replica_id: ReplicaId,
    reported_role: ReplicaRole,
    last_term: AuthorityTerm,
    existing_group: Option<Arc<ReplicaGroupRecord>>,
    record: AgentRecord,
) {
    commands.push(ControllerCommand::UpsertAgent {
        record: Box::new(record),
    });
    let Some(group_id) = upsert_group_id else {
        return;
    };
    let mut group = existing_group
        .as_deref()
        .cloned()
        .unwrap_or(ReplicaGroupRecord {
            group_id,
            leader_replica: replica_id,
            term: ReplicaTermPolicy::bootstrap_term(last_term),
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
    commands.push(ControllerCommand::UpsertReplicaGroup {
        record: Box::new(group),
    });
}
