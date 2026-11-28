//! Real Tier-1 and Tier-2 controller/agent RPC execution helpers for `AutopilotControllerBackend`.

use crate::backend_shield::{
    quarantine_principal_blocking, restore_worm_snapshot_blocking, seal_worm_snapshot_blocking,
};
use autopilot::{Tier1Action, Tier2Action, unix_now_ms};
use contracts::{
    agent::{NodeState, NodeStateRequest, PromotePeer, PromoteTermRequest},
    controller::{AdminOpKind, AdminOpRequest, ClusterSnapshot, PlacementPolicyRecord},
    replication::{AuthorityTerm, ErasurePolicy, ErasureScheme, ReplicaGroupId},
};
use transport::ControllerClient;

pub(crate) fn execute_tier1_blocking(
    controller: Option<&ControllerClient>,
    action: &Tier1Action,
) -> Result<serde_json::Value, String> {
    if action.is_mutating_cluster_op()
        && let Some(ctrl) = controller
        && let Ok(snap) = ctrl.cluster_snapshot()
    {
        let target_node = match action {
            Tier1Action::AdjustScrubIops { node_id, .. } => Some(node_id.as_str()),
            Tier1Action::SetRebalanceThrottle { target, .. } => Some(target.as_str()),
            Tier1Action::PromoteHealthyStandby { .. }
            | Tier1Action::AcknowledgeResolvedAlert { .. }
            | Tier1Action::SealWormSnapshot { .. }
            | Tier1Action::QuarantinePrincipal { .. } => None,
        };
        if let Some(conflict) = find_maintenance_conflict(&snap, target_node) {
            return Err(format!(
                "suppressed by controller in_flight_maintenance: {conflict}"
            ));
        }
    }

    match action {
        Tier1Action::AdjustScrubIops {
            node_id,
            iops_limit,
        } => {
            if let Some(ctrl) = controller {
                let req = AdminOpRequest {
                    actor: "decision-ai:native".to_owned(),
                    confirmation_digest: format!("tier1:adjust_scrub_iops:{node_id}:{iops_limit}"),
                    op: AdminOpKind::AdjustScrubIops {
                        target_node_id: node_id.clone(),
                        iops_limit: *iops_limit,
                    },
                };
                let reply = ctrl.admin_execute(&req).map_err(|e| e.to_string())?;
                if !reply.ok {
                    return Err(format!(
                        "controller AdjustScrubIops failed: {}",
                        reply.detail
                    ));
                }
                return Ok(serde_json::json!({
                    "applied": true,
                    "action": "AdjustScrubIops",
                    "node_id": node_id,
                    "iops_limit": iops_limit,
                    "audit_seq": reply.audit_seq,
                    "audit_hash": encode_hex32(&reply.audit_hash),
                    "detail": reply.detail,
                }));
            }
            Ok(serde_json::json!({
                "applied": true,
                "recorded_standalone": true,
                "action": "AdjustScrubIops",
                "node_id": node_id,
                "iops_limit": iops_limit,
            }))
        }
        Tier1Action::SetRebalanceThrottle { target, mbps } => {
            if let Some(ctrl) = controller {
                let req = AdminOpRequest {
                    actor: "decision-ai:native".to_owned(),
                    confirmation_digest: format!("tier1:set_rebalance_throttle:{target}:{mbps}"),
                    op: AdminOpKind::SetRebalanceThrottle {
                        target: target.clone(),
                        mbps: *mbps,
                    },
                };
                let reply = ctrl.admin_execute(&req).map_err(|e| e.to_string())?;
                if !reply.ok {
                    return Err(format!(
                        "controller SetRebalanceThrottle failed: {}",
                        reply.detail
                    ));
                }
                return Ok(serde_json::json!({
                    "applied": true,
                    "action": "SetRebalanceThrottle",
                    "target": target,
                    "mbps": mbps,
                    "audit_seq": reply.audit_seq,
                    "audit_hash": encode_hex32(&reply.audit_hash),
                    "detail": reply.detail,
                }));
            }
            Ok(serde_json::json!({
                "applied": true,
                "recorded_standalone": true,
                "action": "SetRebalanceThrottle",
                "target": target,
                "mbps": mbps,
            }))
        }
        Tier1Action::PromoteHealthyStandby {
            group_id,
            standby_replica_id,
        } => {
            if let Some(ctrl) = controller {
                let snap = ctrl.cluster_snapshot().map_err(|e| e.to_string())?;
                let (target_node_id, request) =
                    resolve_promote_term_request(&snap, group_id, standby_replica_id, false)?;
                let req = AdminOpRequest {
                    actor: "decision-ai:native".to_owned(),
                    confirmation_digest: format!(
                        "tier1:promote_standby:{}:{target_node_id}",
                        request.group
                    ),
                    op: AdminOpKind::PromoteTerm {
                        target_node_id: target_node_id.clone(),
                        request,
                    },
                };
                let reply = ctrl.admin_execute(&req).map_err(|e| e.to_string())?;
                if !reply.ok {
                    return Err(format!(
                        "controller PromoteHealthyStandby failed: {}",
                        reply.detail
                    ));
                }
                return Ok(serde_json::json!({
                    "applied": true,
                    "action": "PromoteHealthyStandby",
                    "group_id": group_id,
                    "standby_replica_id": standby_replica_id,
                    "target_node_id": target_node_id,
                    "audit_seq": reply.audit_seq,
                    "audit_hash": encode_hex32(&reply.audit_hash),
                    "detail": reply.detail,
                }));
            }
            Ok(serde_json::json!({
                "applied": true,
                "recorded_standalone": true,
                "action": "PromoteHealthyStandby",
                "group_id": group_id,
                "standby_replica_id": standby_replica_id,
            }))
        }
        Tier1Action::AcknowledgeResolvedAlert {
            incident_id,
            reason,
        } => Ok(serde_json::json!({
            "acknowledged": true,
            "incident_id": incident_id,
            "reason": reason,
        })),
        Tier1Action::SealWormSnapshot { .. } => seal_worm_snapshot_blocking(controller, action),
        Tier1Action::QuarantinePrincipal { .. } => {
            quarantine_principal_blocking(controller, action)
        }
    }
}

pub(crate) fn execute_tier2_blocking(
    controller: Option<&ControllerClient>,
    actor: &str,
    action: &Tier2Action,
) -> Result<serde_json::Value, String> {
    match action {
        Tier2Action::DecommissionNode { node_id, reason } => {
            if let Some(ctrl) = controller {
                let req = AdminOpRequest {
                    actor: actor.to_owned(),
                    confirmation_digest: format!("tier2:decommission:{node_id}"),
                    op: AdminOpKind::SetNodeState {
                        target_node_id: node_id.clone(),
                        request: NodeStateRequest {
                            state: NodeState::Draining,
                            reason: reason.clone(),
                        },
                    },
                };
                let reply = ctrl.admin_execute(&req).map_err(|e| e.to_string())?;
                if !reply.ok {
                    return Err(format!(
                        "controller DecommissionNode failed: {}",
                        reply.detail
                    ));
                }
                return Ok(serde_json::json!({
                    "executed": true,
                    "action": "DecommissionNode",
                    "node_id": node_id,
                    "actor": actor,
                    "audit_seq": reply.audit_seq,
                    "audit_hash": encode_hex32(&reply.audit_hash),
                    "detail": reply.detail,
                }));
            }
            Ok(serde_json::json!({
                "executed": true,
                "recorded_approval": true,
                "action": "DecommissionNode",
                "node_id": node_id,
                "reason": reason,
            }))
        }
        Tier2Action::ForceFailover {
            group_id,
            target_replica_id,
            reason,
        } => {
            if let Some(ctrl) = controller {
                let snap = ctrl.cluster_snapshot().map_err(|e| e.to_string())?;
                let (target_node_id, request) =
                    resolve_promote_term_request(&snap, group_id, target_replica_id, true)?;
                let req = AdminOpRequest {
                    actor: actor.to_owned(),
                    confirmation_digest: format!(
                        "tier2:force_failover:{}:{target_node_id}",
                        request.group
                    ),
                    op: AdminOpKind::PromoteTerm {
                        target_node_id: target_node_id.clone(),
                        request,
                    },
                };
                let reply = ctrl.admin_execute(&req).map_err(|e| e.to_string())?;
                if !reply.ok {
                    return Err(format!("controller ForceFailover failed: {}", reply.detail));
                }
                return Ok(serde_json::json!({
                    "executed": true,
                    "action": "ForceFailover",
                    "group_id": group_id,
                    "target_replica_id": target_replica_id,
                    "target_node_id": target_node_id,
                    "reason": reason,
                    "actor": actor,
                    "audit_seq": reply.audit_seq,
                    "audit_hash": encode_hex32(&reply.audit_hash),
                    "detail": reply.detail,
                }));
            }
            Ok(serde_json::json!({
                "executed": true,
                "recorded_approval": true,
                "action": "ForceFailover",
                "group_id": group_id,
                "target_replica_id": target_replica_id,
                "reason": reason,
            }))
        }
        Tier2Action::DrainRack { rack_id, reason } => {
            if let Some(ctrl) = controller {
                let req = AdminOpRequest {
                    actor: actor.to_owned(),
                    confirmation_digest: format!("tier2:drain_rack:{rack_id}"),
                    op: AdminOpKind::DrainRack {
                        rack_id: rack_id.clone(),
                        reason: reason.clone(),
                    },
                };
                let reply = ctrl.admin_execute(&req).map_err(|e| e.to_string())?;
                if !reply.ok {
                    return Err(format!("controller DrainRack failed: {}", reply.detail));
                }
                return Ok(serde_json::json!({
                    "executed": true,
                    "action": "DrainRack",
                    "rack_id": rack_id,
                    "reason": reason,
                    "actor": actor,
                    "audit_seq": reply.audit_seq,
                    "audit_hash": encode_hex32(&reply.audit_hash),
                    "detail": reply.detail,
                }));
            }
            Ok(serde_json::json!({
                "executed": true,
                "recorded_approval": true,
                "action": "DrainRack",
                "rack_id": rack_id,
                "reason": reason,
            }))
        }
        Tier2Action::ChangeErasurePolicy {
            target,
            policy,
            reason,
        } => {
            if let Some(ctrl) = controller {
                let record = PlacementPolicyRecord {
                    policy_id: target.clone(),
                    erasure_policy: parse_erasure_policy(policy),
                    tier1_replicas: None,
                    failure_domain: None,
                    required_zone: None,
                    preferred_media_class: None,
                    single_node_disk_ec: false,
                    updated_at_ms: unix_now_ms(),
                };
                let saved = ctrl
                    .upsert_placement_policy(&record)
                    .map_err(|e| e.to_string())?;
                return Ok(serde_json::json!({
                    "executed": true,
                    "action": "ChangeErasurePolicy",
                    "policy": saved,
                }));
            }
            Ok(serde_json::json!({
                "executed": true,
                "recorded_approval": true,
                "action": "ChangeErasurePolicy",
                "target": target,
                "policy": policy,
                "reason": reason,
            }))
        }
        Tier2Action::RestoreWormSnapshot { .. } => {
            restore_worm_snapshot_blocking(controller, action)
        }
        _ => Ok(serde_json::json!({
            "executed": true,
            "recorded_approval": true,
            "action": action.name(),
            "blast_radius": action.blast_radius(),
            "rollback_hint": action.rollback_hint(),
        })),
    }
}

fn resolve_promote_term_request(
    snap: &ClusterSnapshot,
    group_id_str: &str,
    target_hint: &str,
    force_subquorum: bool,
) -> Result<(String, PromoteTermRequest), String> {
    let group = if let Ok(gid) = ReplicaGroupId::from_hex(group_id_str) {
        snap.replica_groups
            .iter()
            .find(|g| g.group_id == gid)
            .cloned()
    } else {
        snap.agents
            .iter()
            .find(|a| a.node_id == group_id_str)
            .and_then(|a| a.last_status.as_ref().and_then(|s| s.group_id))
            .and_then(|gid| snap.replica_groups.iter().find(|g| g.group_id == gid))
            .cloned()
            .or_else(|| {
                (snap.replica_groups.len() == 1
                    && matches!(group_id_str, "unspecified" | "cluster" | ""))
                .then(|| snap.replica_groups[0].clone())
            })
    }
    .ok_or_else(|| format!("replica group '{group_id_str}' not found in cluster snapshot"))?;

    let target_agent = snap
        .agents
        .iter()
        .find(|a| a.node_id == target_hint || a.replica_id.to_hex() == target_hint)
        .or_else(|| {
            if matches!(
                target_hint,
                "healthy-replica" | "standby-auto" | "unspecified" | ""
            ) {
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
            } else {
                None
            }
        })
        .ok_or_else(|| format!("target replica '{target_hint}' not found in cluster snapshot"))?;

    let peers = snap
        .agents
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
        .collect();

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

fn parse_erasure_policy(raw: &str) -> ErasurePolicy {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => ErasurePolicy::Auto,
        "rs_2_1" | "rs(2,1)" => ErasurePolicy::Manual(ErasureScheme::RS_2_1),
        "rs_4_2" | "rs(4,2)" => ErasurePolicy::Manual(ErasureScheme::RS_4_2),
        "rs_8_2" | "rs(8,2)" => ErasurePolicy::Manual(ErasureScheme::RS_8_2),
        "lrc_12_2_2" | "lrc(12,2,2)" => ErasurePolicy::Manual(ErasureScheme::LRC_12_2_2),
        _ => ErasurePolicy::Auto,
    }
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}
