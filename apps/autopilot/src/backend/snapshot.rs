//! Cluster metadata snapshot & maintenance marker synchronization for `AutopilotControllerBackend`.

use autopilot::{
    MaintenanceConflictGuard, MaintenanceKind as AutopilotMaintKind, MaintenanceMarker,
};
use contracts::{
    agent::{MaintenanceKind, NodeState},
    controller::ClusterSnapshot,
};
use transport::ControllerClient;

const CTRL_MAINT_PREFIX: &str = "ctrl-maint:";

pub(super) fn snapshot_metadata(
    controller: Option<&ControllerClient>,
) -> Result<serde_json::Value, String> {
    let Some(ctrl) = controller else {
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

pub(super) fn live_decision_snapshot(
    controller: Option<&ControllerClient>,
) -> (String, serde_json::Value) {
    let Some(ctrl) = controller else {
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

pub(super) fn sync_maintenance_markers(
    controller: Option<&ControllerClient>,
    guard: &mut MaintenanceConflictGuard,
    cluster: &str,
    now_ms: u64,
) {
    let Some(ctrl) = controller else {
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

pub(super) fn collect_in_flight_maintenance(snap: &ClusterSnapshot) -> Vec<serde_json::Value> {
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
