//! Read-only + bounded operational `ClusterBackend` over `transport::ControllerClient`.

use crate::{
    backend_ops::{execute_tier1_blocking, execute_tier2_blocking},
    backend_shield::{
        quarantine_principal_blocking, restore_worm_snapshot_blocking, seal_worm_snapshot_blocking,
    },
};
use autopilot::{
    BoxFuture, ClusterBackend, MaintenanceConflictGuard, MaintenanceKind as AutopilotMaintKind,
    MaintenanceMarker, Tier0Tool, Tier1Action, Tier2Action,
};
use contracts::{
    agent::{MaintenanceKind, NodeState},
    controller::ClusterSnapshot,
};
use std::sync::{Arc, RwLock};
use transport::ControllerClient;

const CTRL_MAINT_PREFIX: &str = "ctrl-maint:";
const DEFAULT_DECISION_AI_ACTOR: &str = "decision-ai:autopilot";

/// Narrow metadata-only + gated operational backend adapter over `ControllerClient`.
///
/// - Zero object/table/block data-body read methods exist.
/// - Checks `in_flight_maintenance` before suggesting or applying autonomous remediations.
/// - Executes Tier-1 safe actions and Decision AI / human-approved Tier-2 actions cleanly.
#[derive(Clone)]
pub struct AutopilotControllerBackend {
    controller: Option<ControllerClient>,
    active_actor: Arc<RwLock<String>>,
}

impl Default for AutopilotControllerBackend {
    fn default() -> Self {
        Self::new(None)
    }
}

impl AutopilotControllerBackend {
    pub fn new(controller: Option<ControllerClient>) -> Self {
        Self {
            controller,
            active_actor: Arc::new(RwLock::new(DEFAULT_DECISION_AI_ACTOR.to_owned())),
        }
    }

    pub fn controller(&self) -> Option<&ControllerClient> {
        self.controller.as_ref()
    }

    /// Set the active execution actor propagated into `AdminOpRequest.actor` for Tier-2 RPCs.
    pub fn set_active_actor(&self, actor: impl Into<String>) {
        let next = actor.into();
        let trimmed = next.trim();
        if !trimmed.is_empty()
            && let Ok(mut guard) = self.active_actor.write()
        {
            *guard = trimmed.to_owned();
        }
    }

    pub fn active_actor(&self) -> String {
        self.active_actor
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| DEFAULT_DECISION_AI_ACTOR.to_owned())
    }

    /// Capture scrubbed-ready cluster metadata snapshot (plus active `in_flight_maintenance` summary).
    pub fn snapshot_metadata(&self) -> Result<serde_json::Value, String> {
        let Some(ctrl) = &self.controller else {
            return Ok(serde_json::json!({
                "mode": "standalone_headless",
                "controller_connected": false,
                "in_flight_maintenance": [],
            }));
        };
        let snap = ctrl.cluster_snapshot().map_err(|e| e.to_string())?;
        let maint = collect_in_flight_maintenance(&snap);
        Ok(serde_json::json!({
            "mode": "cluster",
            "controller_connected": true,
            "cluster_id": snap.cluster_id,
            "term": snap.term.0,
            "revision": snap.revision,
            "quorum_size": snap.quorum_size,
            "agents": snap.agents.len(),
            "replica_groups": snap.replica_groups.len(),
            "in_flight_maintenance": maint,
        }))
    }

    /// Capture a live `ClusterFeatureVector` & `Tier2EvidenceDossier`-compatible snapshot
    /// from `ControllerClient` (`cluster_snapshot`, `list_outbox_events(0, 16)`, `preflight_report`).
    pub fn live_decision_snapshot(&self) -> (String, serde_json::Value) {
        let Some(ctrl) = &self.controller else {
            return ("default".to_owned(), serde_json::Value::Null);
        };
        let Ok(snap) = ctrl.cluster_snapshot() else {
            return ("default".to_owned(), serde_json::Value::Null);
        };
        let agents: Vec<serde_json::Value> = snap
            .agents
            .iter()
            .map(|a| {
                let st = a.last_status.as_ref();
                serde_json::json!({
                    "node_id": a.node_id,
                    "rack": a.rack,
                    "node_state": a.node_state,
                    "committed_bytes": st.map(|s| s.disk.committed_bytes).unwrap_or(0),
                    "capacity_bytes": st.map(|s| s.disk.capacity_bytes).unwrap_or(0),
                    "mem_used_bytes": st.map(|s| s.memory.used_bytes).unwrap_or(0),
                    "mem_budget_bytes": st.map(|s| s.memory.budget_bytes).unwrap_or(0),
                })
            })
            .collect();
        let groups: Vec<serde_json::Value> = snap
            .replica_groups
            .iter()
            .map(|g| {
                serde_json::json!({
                    "group_id": g.group_id.to_string(),
                    "sub_quorum_fail_closed": g.sub_quorum_fail_closed,
                })
            })
            .collect();
        let maint = collect_in_flight_maintenance(&snap);
        let outbox_events: Vec<serde_json::Value> = ctrl
            .list_outbox_events(0, 16)
            .unwrap_or_default()
            .into_iter()
            .map(|ev| {
                serde_json::json!({
                    "seq": ev.seq,
                    "type": ev.event.event_type,
                    "subject": ev.event.subject,
                    "severity": ev.event.severity,
                    "time_ms": ev.event.time_ms,
                })
            })
            .collect();
        let preflight = ctrl.preflight_report().ok();
        let cluster = if snap.cluster_id.trim().is_empty() {
            "default".to_owned()
        } else {
            snap.cluster_id
        };
        let details = serde_json::json!({
            "term": snap.term.0,
            "revision": snap.revision,
            "agents": agents,
            "replica_groups": groups,
            "quorum_size": snap.quorum_size,
            "in_flight_maintenance": maint,
            "recent_outbox_events": outbox_events,
            "preflight_ready": preflight.as_ref().map(|p| p.ready),
        });
        (cluster, details)
    }

    /// Synchronize live `in_flight_maintenance` flags from controller snapshot into
    /// `MaintenanceConflictGuard` so planned maintenance suppresses autonomous remediation.
    pub fn sync_maintenance_markers(
        &self,
        guard: &mut MaintenanceConflictGuard,
        cluster: &str,
        now_ms: u64,
    ) {
        let Some(ctrl) = &self.controller else {
            return;
        };
        let Ok(snap) = ctrl.cluster_snapshot() else {
            return;
        };
        let existing_ids: Vec<String> = guard
            .in_flight_markers()
            .iter()
            .filter(|m| m.marker_id.starts_with(CTRL_MAINT_PREFIX))
            .map(|m| m.marker_id.clone())
            .collect();
        for id in existing_ids {
            guard.clear_marker(&id);
        }

        for agent in &snap.agents {
            let active_kinds: Vec<MaintenanceKind> = agent
                .last_status
                .as_ref()
                .map(|s| s.in_flight_maintenance.clone())
                .unwrap_or_default();
            let mapped_kind = if let Some(first) = active_kinds.first() {
                Some(map_maintenance_kind(*first))
            } else {
                match agent.node_state {
                    NodeState::Draining => Some(AutopilotMaintKind::Drain),
                    NodeState::Maintenance => Some(AutopilotMaintKind::RollingUpgrade),
                    _ => None,
                }
            };
            if let Some(kind) = mapped_kind {
                let detail = if active_kinds.is_empty() {
                    format!("node_state={}", agent.node_state)
                } else {
                    active_kinds
                        .iter()
                        .map(|k| k.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                };
                guard.register_marker(MaintenanceMarker {
                    marker_id: format!("{CTRL_MAINT_PREFIX}{}", agent.node_id),
                    kind,
                    cluster: cluster.to_owned(),
                    zone: None,
                    subject: Some(agent.node_id.clone()),
                    started_at_ms: now_ms.saturating_sub(1),
                    expires_at_ms: Some(now_ms.saturating_add(60_000)),
                    reason: format!("controller in_flight_maintenance: {detail}"),
                });
            }
        }
    }
}

impl ClusterBackend for AutopilotControllerBackend {
    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let controller = self.controller.clone();
            let tool = tool.clone();
            tokio::task::spawn_blocking(move || execute_tier0_blocking(controller.as_ref(), &tool))
                .await
                .map_err(|_| "autopilot tier0 worker failed".to_owned())?
        })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let controller = self.controller.clone();
            let action = action.clone();
            tokio::task::spawn_blocking(move || {
                execute_tier1_blocking(controller.as_ref(), &action)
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
            let controller = self.controller.clone();
            let actor = self.active_actor();
            let action = action.clone();
            tokio::task::spawn_blocking(move || {
                execute_tier2_blocking(controller.as_ref(), &actor, &action)
            })
            .await
            .map_err(|_| "autopilot tier2 worker failed".to_owned())?
        })
    }

    fn seal_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let controller = self.controller.clone();
            let action = action.clone();
            tokio::task::spawn_blocking(move || {
                seal_worm_snapshot_blocking(controller.as_ref(), &action)
            })
            .await
            .map_err(|_| "autopilot seal_worm_snapshot worker failed".to_owned())?
        })
    }

    fn quarantine_principal<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let controller = self.controller.clone();
            let action = action.clone();
            tokio::task::spawn_blocking(move || {
                quarantine_principal_blocking(controller.as_ref(), &action)
            })
            .await
            .map_err(|_| "autopilot quarantine_principal worker failed".to_owned())?
        })
    }

    fn restore_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier2Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let controller = self.controller.clone();
            let action = action.clone();
            tokio::task::spawn_blocking(move || {
                restore_worm_snapshot_blocking(controller.as_ref(), &action)
            })
            .await
            .map_err(|_| "autopilot restore_worm_snapshot worker failed".to_owned())?
        })
    }
}

fn execute_tier0_blocking(
    controller: Option<&ControllerClient>,
    tool: &Tier0Tool,
) -> Result<serde_json::Value, String> {
    let Some(ctrl) = controller else {
        return Ok(standalone_tier0_fallback(tool));
    };

    match tool {
        Tier0Tool::GetClusterHealth => {
            let snap = ctrl.cluster_snapshot().map_err(|e| e.to_string())?;
            let sub_quorum_groups = snap
                .replica_groups
                .iter()
                .filter(|g| g.sub_quorum_fail_closed)
                .count();
            let degraded_nodes = snap
                .agents
                .iter()
                .filter(|a| matches!(a.node_state, NodeState::Degraded))
                .count();
            let offline_nodes = snap
                .agents
                .iter()
                .filter(|a| matches!(a.node_state, NodeState::Fenced))
                .count();
            let maintenance = collect_in_flight_maintenance(&snap);
            let preflight = ctrl.preflight_report().ok();
            let erasure = ctrl.get_erasure_status().ok();
            Ok(serde_json::json!({
                "mode": "cluster",
                "cluster_id": snap.cluster_id,
                "term": snap.term.0,
                "revision": snap.revision,
                "quorum_size": snap.quorum_size,
                "agents_count": snap.agents.len(),
                "degraded_nodes": degraded_nodes,
                "offline_nodes": offline_nodes,
                "replica_groups_count": snap.replica_groups.len(),
                "sub_quorum_groups": sub_quorum_groups,
                "in_flight_maintenance": maintenance,
                "preflight": preflight,
                "erasure_status": erasure,
            }))
        }
        Tier0Tool::GetNodeMetrics { node_id } => {
            let snap = ctrl.cluster_snapshot().map_err(|e| e.to_string())?;
            let matched: Vec<_> = snap
                .agents
                .iter()
                .filter(|a| {
                    node_id.as_deref().is_none_or(|id| {
                        a.node_id == id
                            || a.rack == id
                            || a.last_status
                                .as_ref()
                                .and_then(|s| s.group_id)
                                .is_some_and(|g| g.to_hex() == id)
                    })
                })
                .collect();
            let selected = if matched.is_empty() {
                snap.agents.iter().collect()
            } else {
                matched
            };
            let nodes: Vec<_> = selected
                .into_iter()
                .map(|a| {
                    let st = a.last_status.as_ref();
                    let cap = st.map(|s| s.disk.capacity_bytes).unwrap_or(0);
                    let used = st.map(|s| s.disk.committed_bytes).unwrap_or(0);
                    let disk_pct = used.saturating_mul(100).checked_div(cap).unwrap_or(0);
                    let mem_budget = st.map(|s| s.memory.budget_bytes).unwrap_or(0);
                    let mem_used = st.map(|s| s.memory.used_bytes).unwrap_or(0);
                    let mem_pct = mem_used
                        .saturating_mul(100)
                        .checked_div(mem_budget)
                        .unwrap_or(0);
                    serde_json::json!({
                        "node_id": a.node_id,
                        "pool_id": a.pool_id,
                        "rack": a.rack,
                        "group_id": st.and_then(|s| s.group_id).map(|g| g.to_hex()),
                        "state": a.node_state,
                        "role": a.role,
                        "capacity_bytes": st.map(|s| s.disk.capacity_bytes),
                        "committed_bytes": st.map(|s| s.disk.committed_bytes),
                        "disk_pressure_pct": disk_pct,
                        "reusable_bytes": st.map(|s| s.disk.reusable_bytes),
                        "gc_runs_total": st.map(|s| s.disk.gc_runs_total),
                        "mem_used_bytes": st.map(|s| s.memory.used_bytes),
                        "mem_budget_bytes": st.map(|s| s.memory.budget_bytes),
                        "mem_pressure_pct": mem_pct,
                        "lag_orders": st.and_then(|s| s.replication.as_ref()).map(|r| r.committed_order.saturating_sub(r.applied_order)),
                        "in_flight_maintenance": st.map(|s| &s.in_flight_maintenance),
                    })
                })
                .collect();
            Ok(serde_json::json!({ "nodes": nodes }))
        }
        Tier0Tool::GetScrubStatus { target } => {
            let snap = ctrl.cluster_snapshot().map_err(|e| e.to_string())?;
            let matched: Vec<_> = snap
                .agents
                .iter()
                .filter(|a| {
                    target
                        .as_deref()
                        .is_none_or(|t| a.node_id == t || a.pool_id == t || a.rack == t)
                })
                .collect();
            let selected = if matched.is_empty() {
                snap.agents.iter().collect()
            } else {
                matched
            };
            let scrub: Vec<_> = selected
                .into_iter()
                .map(|a| {
                    let st = a.last_status.as_ref();
                    let rec = st.and_then(|s| s.replication.as_ref()).and_then(|r| r.last_reconcile.as_ref());
                    serde_json::json!({
                        "node_id": a.node_id,
                        "in_flight_maintenance": st.map(|s| &s.in_flight_maintenance),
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
            let erasure = ctrl.get_erasure_status().ok();
            let snap = ctrl.cluster_snapshot().map_err(|e| e.to_string())?;
            let groups: Vec<_> = snap
                .replica_groups
                .iter()
                .filter(|g| {
                    key_or_group.is_empty() || g.group_id.to_string().contains(key_or_group)
                })
                .take(8)
                .map(|g| {
                    serde_json::json!({
                        "group_id": g.group_id,
                        "leader_replica": g.leader_replica,
                        "term": g.term.0,
                        "members": g.members,
                        "erasure": g.erasure,
                        "sub_quorum_fail_closed": g.sub_quorum_fail_closed,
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
            let cap = limit.unwrap_or(16).clamp(16, 64);
            let all_events = ctrl.list_outbox_events(0, cap).unwrap_or_default();
            let filtered: Vec<_> = all_events
                .iter()
                .filter(|ev| {
                    node_id
                        .as_deref()
                        .is_none_or(|id| ev.event.subject.contains(id))
                })
                .collect();
            let selected = if filtered.is_empty() {
                all_events.iter().collect()
            } else {
                filtered
            };
            let events: Vec<_> = selected
                .into_iter()
                .map(|ev| {
                    let summary = ev
                        .event
                        .data
                        .get("summary")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                        .unwrap_or_else(|| ev.event.data.to_string());
                    serde_json::json!({
                        "seq": ev.seq,
                        "id": ev.event.id,
                        "type": ev.event.event_type,
                        "subject": ev.event.subject,
                        "severity": ev.event.severity,
                        "time_ms": ev.event.time_ms,
                        "summary": summary,
                    })
                })
                .collect();
            Ok(serde_json::json!({ "events": events }))
        }
    }
}

fn standalone_tier0_fallback(tool: &Tier0Tool) -> serde_json::Value {
    match tool {
        Tier0Tool::GetClusterHealth => serde_json::json!({
            "mode": "standalone_headless",
            "controller_connected": false,
            "agents_count": 0,
            "in_flight_maintenance": [],
        }),
        Tier0Tool::GetNodeMetrics { .. } => serde_json::json!({ "nodes": [] }),
        Tier0Tool::GetScrubStatus { .. } => serde_json::json!({ "scrub": [] }),
        Tier0Tool::ExplainPlacement { key_or_group } => serde_json::json!({
            "query": key_or_group,
            "erasure_status": null,
            "matching_groups": [],
        }),
        Tier0Tool::ListLogMetadata { .. } => serde_json::json!({ "events": [] }),
    }
}

fn collect_in_flight_maintenance(snap: &ClusterSnapshot) -> Vec<serde_json::Value> {
    snap.agents
        .iter()
        .filter_map(|a| {
            let kinds = a
                .last_status
                .as_ref()
                .map(|s| s.in_flight_maintenance.clone())
                .unwrap_or_default();
            if kinds.is_empty()
                && !matches!(a.node_state, NodeState::Draining | NodeState::Maintenance)
            {
                return None;
            }
            Some(serde_json::json!({
                "node_id": a.node_id,
                "node_state": a.node_state,
                "kinds": kinds,
            }))
        })
        .collect()
}

fn map_maintenance_kind(kind: MaintenanceKind) -> AutopilotMaintKind {
    match kind {
        MaintenanceKind::Scrub => AutopilotMaintKind::ScrubWindow,
        MaintenanceKind::AutoSealer
        | MaintenanceKind::Rebalance
        | MaintenanceKind::OnlineGc
        | MaintenanceKind::VectorCompact => AutopilotMaintKind::Drain,
    }
}
