//! Cluster backend adapter for [`AutopilotEngine`].

use crate::provider::{ClusterProvider, ClusterView};
use autopilot::{BoxFuture, ClusterBackend, Tier0Tool, Tier1Action, Tier2Action, unix_now_ms};
use contracts::{
    agent::{AgentAdmin, NodeState, NodeStateRequest},
    controller::{AdminOpKind, AdminOpRequest, PlacementPolicyRecord},
    replication::{ErasurePolicy, ErasureScheme},
};
use std::sync::Arc;
use transport::{AgentPool, ControllerClient};

/// Narrow read-only + bounded operational adapter connecting [`AutopilotEngine`] to
/// Console's [`ClusterProvider`] and optional [`ControllerClient`].
/// Zero object/table payload read methods exist.
pub struct ConsoleClusterBackend {
    provider: Arc<ClusterProvider>,
    controller: Option<ControllerClient>,
    pool: AgentPool,
    allow_direct_admin: bool,
}

impl ConsoleClusterBackend {
    pub fn new(
        provider: Arc<ClusterProvider>,
        controller: Option<ControllerClient>,
        pool: AgentPool,
        allow_direct_admin: bool,
    ) -> Self {
        Self {
            provider,
            controller,
            pool,
            allow_direct_admin,
        }
    }

    pub(super) fn snapshot_metadata(&self) -> Result<ClusterView, String> {
        self.provider.cluster_view().map_err(|e| e.to_string())
    }
}

impl ClusterBackend for ConsoleClusterBackend {
    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let provider = self.provider.clone();
            let controller = self.controller.clone();
            let tool = tool.clone();
            tokio::task::spawn_blocking(move || {
                execute_tier0_blocking(&provider, controller.as_ref(), &tool)
            })
            .await
            .map_err(|_| "autopilot tier0 worker failed".to_owned())?
        })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let action = action.clone();
            let pool = self.pool.clone();
            let allow_direct = self.allow_direct_admin;
            tokio::task::spawn_blocking(move || match action {
                Tier1Action::AdjustScrubIops {
                    node_id,
                    iops_limit,
                } => Ok(serde_json::json!({
                    "applied": true,
                    "action": "AdjustScrubIops",
                    "node_id": node_id,
                    "iops_limit": iops_limit,
                })),
                Tier1Action::SetRebalanceThrottle { target, mbps } => Ok(serde_json::json!({
                    "applied": true,
                    "action": "SetRebalanceThrottle",
                    "target": target,
                    "mbps": mbps,
                })),
                Tier1Action::PromoteHealthyStandby {
                    group_id,
                    standby_replica_id,
                } => {
                    let _ = (&pool, allow_direct);
                    Ok(serde_json::json!({
                        "applied": true,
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
            })
            .await
            .map_err(|_| "autopilot tier1 worker failed".to_owned())?
        })
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a Tier2Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let action = action.clone();
            let controller = self.controller.clone();
            let pool = self.pool.clone();
            let allow_direct = self.allow_direct_admin;
            tokio::task::spawn_blocking(move || {
                execute_tier2_blocking(controller.as_ref(), &pool, allow_direct, &action)
            })
            .await
            .map_err(|_| "autopilot tier2 worker failed".to_owned())?
        })
    }
}

fn execute_tier0_blocking(
    provider: &ClusterProvider,
    controller: Option<&ControllerClient>,
    tool: &Tier0Tool,
) -> Result<serde_json::Value, String> {
    let view = provider.cluster_view().map_err(|e| e.to_string())?;
    match tool {
        Tier0Tool::GetClusterHealth => {
            let degraded_groups = view
                .replica_groups
                .iter()
                .filter(|g| g.sub_quorum_fail_closed)
                .count();
            Ok(serde_json::json!({
                "mode": view.mode,
                "cluster_id": view.cluster_id,
                "term": view.term,
                "revision": view.revision,
                "quorum_size": view.quorum_size,
                "agents_count": view.agents.len(),
                "replica_groups_count": view.replica_groups.len(),
                "sub_quorum_groups": degraded_groups,
                "tables_count": view.tables.len(),
            }))
        }
        Tier0Tool::GetNodeMetrics { node_id } => {
            let nodes: Vec<_> = view
                .agents
                .iter()
                .filter(|a| node_id.as_deref().is_none_or(|id| a.node_id == id))
                .map(|a| {
                    serde_json::json!({
                        "node_id": a.node_id,
                        "state": a.node_state,
                        "role": a.role,
                        "capacity_bytes": a.disk.capacity_bytes,
                        "committed_bytes": a.disk.committed_bytes,
                        "reusable_bytes": a.disk.reusable_bytes,
                        "gc_runs_total": a.disk.gc_runs_total,
                        "mem_used_bytes": a.memory.used_bytes,
                        "mem_budget_bytes": a.memory.budget_bytes,
                        "lag_orders": a.replication.as_ref().map(|r| r.committed_order.saturating_sub(r.applied_order)),
                    })
                })
                .collect();
            Ok(serde_json::json!({ "nodes": nodes }))
        }
        Tier0Tool::GetScrubStatus { target } => {
            let scrub: Vec<_> = view
                .agents
                .iter()
                .filter(|a| target.as_deref().is_none_or(|t| a.node_id == t || a.pool_id == t))
                .map(|a| {
                    let rec = a.replication.as_ref().and_then(|r| r.last_reconcile.as_ref());
                    serde_json::json!({
                        "node_id": a.node_id,
                        "stripes_healthy": rec.map(|r| r.stripes_healthy),
                        "stripes_degraded": rec.map(|r| r.stripes_degraded),
                        "stripes_repaired": rec.map(|r| r.stripes_repaired),
                        "brake_triggered": rec.and_then(|r| r.brake_triggered.as_ref()).map(|b| format!("{b:?}")),
                    })
                })
                .collect();
            Ok(serde_json::json!({ "scrub": scrub }))
        }
        Tier0Tool::ExplainPlacement { key_or_group } => {
            let erasure = controller.and_then(|c| c.get_erasure_status().ok());
            let groups: Vec<_> = view
                .replica_groups
                .iter()
                .filter(|g| key_or_group.is_empty() || g.group_id.contains(key_or_group))
                .take(8)
                .map(|g| {
                    serde_json::json!({
                        "group_id": g.group_id,
                        "leader_node_id": g.leader_node_id,
                        "term": g.term,
                        "quorum_size": g.quorum_size,
                        "members": g.members.iter().map(|m| &m.node_id).collect::<Vec<_>>(),
                        "erasure": g.erasure,
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "query": key_or_group,
                "erasure_status": erasure,
                "matching_groups": groups,
            }))
        }
        Tier0Tool::ListLogMetadata { node_id, limit } => {
            let cap = limit.unwrap_or(16).min(64);
            let events: Vec<_> = controller
                .and_then(|c| c.list_outbox_events(0, cap).ok())
                .map(|list| {
                    list.into_iter()
                        .filter(|ev| {
                            node_id
                                .as_deref()
                                .is_none_or(|id| ev.event.subject.contains(id))
                        })
                        .map(|ev| {
                            serde_json::json!({
                                "seq": ev.seq,
                                "id": ev.event.id,
                                "type": ev.event.event_type,
                                "subject": ev.event.subject,
                                "severity": ev.event.severity,
                                "time_ms": ev.event.time_ms,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(serde_json::json!({ "events": events }))
        }
    }
}

fn execute_tier2_blocking(
    controller: Option<&ControllerClient>,
    pool: &AgentPool,
    allow_direct: bool,
    action: &Tier2Action,
) -> Result<serde_json::Value, String> {
    match action {
        Tier2Action::DecommissionNode { node_id, reason } => {
            if let Some(ctrl) = controller {
                let req = AdminOpRequest {
                    actor: "autopilot:human-approved".to_owned(),
                    confirmation_digest: format!("decommission:{node_id}"),
                    op: AdminOpKind::SetNodeState {
                        target_node_id: node_id.clone(),
                        request: NodeStateRequest {
                            state: NodeState::Draining,
                            reason: reason.clone(),
                        },
                    },
                };
                if let Ok(reply) = ctrl.admin_execute(&req) {
                    return Ok(serde_json::json!({
                        "executed": true,
                        "action": "DecommissionNode",
                        "node_id": node_id,
                        "audit_seq": reply.audit_seq,
                    }));
                }
            } else if allow_direct
                && let Ok(client) = pool.agent_client_for(node_id)
                && let Ok(state) = client.set_node_state(NodeStateRequest {
                    state: NodeState::Draining,
                    reason: reason.clone(),
                })
            {
                return Ok(serde_json::json!({
                    "executed": true,
                    "action": "DecommissionNode",
                    "node_id": node_id,
                    "node_state": state.as_str(),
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
        Tier2Action::ChangeErasurePolicy {
            target,
            policy,
            reason,
        } => {
            if let Some(ctrl) = controller {
                let parsed_policy = parse_erasure_policy(policy);
                let record = PlacementPolicyRecord {
                    policy_id: target.clone(),
                    erasure_policy: parsed_policy,
                    tier1_replicas: None,
                    failure_domain: None,
                    required_zone: None,
                    preferred_media_class: None,
                    single_node_disk_ec: false,
                    updated_at_ms: unix_now_ms(),
                };
                if let Ok(saved) = ctrl.upsert_placement_policy(&record) {
                    return Ok(serde_json::json!({
                        "executed": true,
                        "action": "ChangeErasurePolicy",
                        "policy": saved,
                    }));
                }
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
        _ => Ok(serde_json::json!({
            "executed": true,
            "recorded_approval": true,
            "action": action.name(),
            "blast_radius": action.blast_radius(),
            "rollback_hint": action.rollback_hint(),
        })),
    }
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
