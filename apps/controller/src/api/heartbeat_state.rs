use crate::store::{PrimaryClaimOutcome, ReplicaTermPolicy};
use contracts::{
    agent::{AgentStatus, MaintenanceKind, NodeState},
    controller::{AgentRecord, HeartbeatItem, NodeDescriptor, ReplicaGroupRecord},
    replication::{
        AuthorityTerm, AutoSealStats, OrphanShardGcStats, ReconcileReport, ReplicaGroupId,
        ReplicaId, ReplicaRole, ReplicationStatus,
    },
};

pub(super) fn build_agent_status(
    item: &HeartbeatItem,
    descriptor: &NodeDescriptor,
    group_id: Option<ReplicaGroupId>,
    maintenance: &[MaintenanceKind],
    existing_status: Option<&AgentStatus>,
) -> AgentStatus {
    let has_reconcile = item.reconcile_stripes_healthy > 0 || item.reconcile_stripes_degraded > 0;
    let replication = match (
        existing_status.and_then(|s| s.replication.clone()),
        has_reconcile,
    ) {
        (Some(mut repl), true) => {
            let mut rec = repl.last_reconcile.unwrap_or_default();
            rec.stripes_healthy = item.reconcile_stripes_healthy;
            rec.stripes_degraded = item.reconcile_stripes_degraded;
            repl.last_reconcile = Some(rec);
            Some(repl)
        }
        (Some(repl), false) => Some(repl),
        (None, true) => Some(ReplicationStatus {
            role: item.role,
            group: group_id.unwrap_or(ReplicaGroupId(item.replica_id.0)),
            replica: item.replica_id,
            term: AuthorityTerm(item.last_term),
            committed_order: item.durable_order,
            applied_order: item.durable_order,
            fenced: item.node_state == NodeState::Fenced,
            peers: Vec::new(),
            local_shards: 0,
            local_shard_bytes: 0,
            stripe_manifests: 0,
            last_reconcile: Some(ReconcileReport {
                stripes_healthy: item.reconcile_stripes_healthy,
                stripes_degraded: item.reconcile_stripes_degraded,
                ..ReconcileReport::default()
            }),
            auto_seal: AutoSealStats::default(),
            orphan_gc: OrphanShardGcStats::default(),
        }),
        (None, false) => None,
    };
    let (mut disk, mut memory, mut activity) =
        existing_status.map_or_else(Default::default, |s| (s.disk, s.memory, s.activity));
    (disk.capacity_bytes, disk.committed_bytes) = (item.capacity_bytes, item.committed_bytes);
    (
        memory.budget_bytes,
        memory.used_bytes,
        memory.s3_fifo_hits_total,
    ) = (
        item.memory_budget_bytes,
        item.memory_used_bytes,
        item.s3_fifo_hits_total,
    );
    (
        activity.transactions,
        activity.read_views,
        activity.write_waiters,
        activity.journal_waiters,
    ) = (
        item.activity_transactions as usize,
        item.activity_read_views as usize,
        item.activity_write_waiters as usize,
        item.activity_journal_waiters as usize,
    );

    let version = if !descriptor.version.is_empty() {
        descriptor.version.clone()
    } else {
        existing_status
            .map(|s| s.version.clone())
            .unwrap_or_default()
    };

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
        generation: existing_status.map_or(0, |s| s.generation),
        uptime_secs: existing_status.map_or(0, |s| s.uptime_secs),
        version,
        disk,
        memory,
        replication,
        activity,
        rpc_addr: descriptor.rpc_addr.clone(),
        metrics_addr: descriptor.metrics_addr.clone(),
        in_flight_maintenance: maintenance.to_vec(),
    }
}

pub(super) fn resolve_effective_state(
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

pub(super) fn group_requires_upsert(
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

pub(super) fn agent_durable_fields_changed(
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
            || (!descriptor.version.is_empty()
                && ex
                    .last_status
                    .as_ref()
                    .map(|s| s.version.as_str())
                    .unwrap_or("")
                    != descriptor.version)
    })
}

pub(super) fn build_agent_record(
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
