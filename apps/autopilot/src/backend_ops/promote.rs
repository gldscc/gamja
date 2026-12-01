//! Snapshot resolution, maintenance conflict checks, and erasure policy parsing for backend ops.

use contracts::{
    agent::{NodeState, PromotePeer, PromoteTermRequest},
    controller::{AgentRecord, ClusterSnapshot, ReplicaGroupRecord},
    replication::{AuthorityTerm, ErasurePolicy, ErasureScheme, ReplicaGroupId},
};

pub(super) fn resolve_promote_term_request(
    snap: &ClusterSnapshot,
    group_id_str: &str,
    target_hint: &str,
    force_subquorum: bool,
) -> Result<(String, PromoteTermRequest), String> {
    let group = find_replica_group(snap, group_id_str)?;
    let target_agent = find_target_agent(snap, group, target_hint)?;
    let peers = collect_promote_peers(snap, group, target_agent);

    let new_term = AuthorityTerm(group.term.0.max(snap.term.0).saturating_add(1).max(1));
    let min_required_order = target_agent
        .last_status
        .as_ref()
        .map_or(0, |s| s.applied_order);

    let request = PromoteTermRequest {
        group: group.group_id,
        new_term,
        min_required_order,
        peers,
        force_subquorum,
    };
    request.validate().map_err(|e| e.to_string())?;
    Ok((target_agent.node_id.clone(), request))
}

fn find_replica_group<'a>(
    snap: &'a ClusterSnapshot,
    group_id_str: &str,
) -> Result<&'a ReplicaGroupRecord, String> {
    if let Ok(gid) = ReplicaGroupId::from_hex(group_id_str) {
        return snap
            .replica_groups
            .iter()
            .find(|g| g.group_id == gid)
            .ok_or_else(|| {
                format!("replica group '{group_id_str}' not found in cluster snapshot")
            });
    }

    snap.agents
        .iter()
        .find(|a| a.node_id == group_id_str)
        .and_then(|a| a.last_status.as_ref().and_then(|s| s.group_id))
        .and_then(|gid| snap.replica_groups.iter().find(|g| g.group_id == gid))
        .or_else(|| {
            (snap.replica_groups.len() == 1
                && matches!(group_id_str, "unspecified" | "cluster" | ""))
            .then(|| &snap.replica_groups[0])
        })
        .ok_or_else(|| format!("replica group '{group_id_str}' not found in cluster snapshot"))
}

fn find_target_agent<'a>(
    snap: &'a ClusterSnapshot,
    group: &ReplicaGroupRecord,
    target_hint: &str,
) -> Result<&'a AgentRecord, String> {
    if let Some(exact) = snap
        .agents
        .iter()
        .find(|a| a.node_id == target_hint || a.replica_id.to_hex() == target_hint)
    {
        return Ok(exact);
    }

    if !matches!(
        target_hint,
        "healthy-replica" | "standby-auto" | "unspecified" | ""
    ) {
        return Err(format!(
            "target replica '{target_hint}' not found in cluster snapshot"
        ));
    }

    group
        .members
        .iter()
        .filter(|id| **id != group.leader_replica)
        .filter_map(|id| snap.agents.iter().find(|a| a.replica_id == *id))
        .find(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .or_else(|| {
            group
                .members
                .iter()
                .filter_map(|id| snap.agents.iter().find(|a| a.replica_id == *id))
                .next()
        })
        .ok_or_else(|| format!("target replica '{target_hint}' not found in cluster snapshot"))
}

fn collect_promote_peers(
    snap: &ClusterSnapshot,
    group: &ReplicaGroupRecord,
    target_agent: &AgentRecord,
) -> Vec<PromotePeer> {
    snap.agents
        .iter()
        .filter(|a| {
            a.replica_id != target_agent.replica_id
                && group.members.contains(&a.replica_id)
                && !a.rpc_addr.is_empty()
        })
        .map(|a| PromotePeer {
            replica: a.replica_id,
            node: a.node_id.clone(),
            rpc_addr: a.rpc_addr.clone(),
        })
        .collect()
}

pub(crate) fn find_maintenance_conflict(
    snap: &ClusterSnapshot,
    target_node: Option<&str>,
) -> Option<String> {
    for agent in &snap.agents {
        if target_node.is_some_and(|t| agent.node_id != t) {
            continue;
        }
        let kinds = agent
            .last_status
            .as_ref()
            .map(|s| s.in_flight_maintenance.as_slice())
            .unwrap_or(&[]);
        if !kinds.is_empty() {
            let names: Vec<_> = kinds.iter().map(|k| k.as_str()).collect();
            return Some(format!(
                "node={} kinds=[{}]",
                agent.node_id,
                names.join(",")
            ));
        }
        if matches!(
            agent.node_state,
            NodeState::Draining | NodeState::Maintenance
        ) {
            return Some(format!("node={} state={}", agent.node_id, agent.node_state));
        }
    }
    None
}

pub(super) fn parse_erasure_policy(raw: &str) -> ErasurePolicy {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => ErasurePolicy::Auto,
        "rs_2_1" | "rs(2,1)" => ErasurePolicy::Manual(ErasureScheme::RS_2_1),
        "rs_4_2" | "rs(4,2)" => ErasurePolicy::Manual(ErasureScheme::RS_4_2),
        "rs_8_2" | "rs(8,2)" => ErasurePolicy::Manual(ErasureScheme::RS_8_2),
        "lrc_12_2_2" | "lrc(12,2,2)" => ErasurePolicy::Manual(ErasureScheme::LRC_12_2_2),
        _ => ErasurePolicy::Auto,
    }
}
