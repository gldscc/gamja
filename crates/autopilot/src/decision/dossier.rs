//! Tier-2 Ultra-Detailed Scrubbed Evidence Dossier with deterministic BLAKE3 digest.

use super::features::ClusterFeatureVector;
use crate::{
    coalescer::{AlertEvent, MaintenanceConflictGuard},
    playbooks::{ClusterBackend, EvidenceBundle},
    policy::{Tier0Tool, Tier2Action},
    scrubber::{scrub_json_value, scrub_outbound},
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const MAX_TIMELINE_EVENTS: usize = 16;
const MAX_PREFLIGHT_ITEMS_IN_DOSSIER: usize = 16;
const MAX_DOSSIER_TEXT_BYTES: usize = 1024;

/// Cluster-wide control-plane summary embedded in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierClusterSummary {
    pub cluster_id: String,
    pub term: u64,
    pub revision: u64,
    pub quorum_size: u64,
    pub total_nodes: u32,
    pub healthy_nodes: u32,
    pub degraded_nodes: u32,
    pub agents_summary: String,
    pub groups_summary: String,
}

/// Target node/group telemetry metrics embedded in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierTargetMetrics {
    pub target_id: String,
    pub disk_pressure_pct: u32,
    pub mem_pressure_pct: u32,
    pub repl_lag: u64,
    pub scrub_pct: u32,
    pub p99_ms: u64,
    pub features: ClusterFeatureVector,
}

/// Scrubbed recent cluster timeline event in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierTimelineEvent {
    pub time_ms: u64,
    pub severity: String,
    pub event_type: String,
    pub subject: String,
    pub summary: String,
}

/// Maintenance window conflict assessment in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierMaintenanceStatus {
    #[serde(default)]
    pub in_flight: Vec<String>,
    pub conflict_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_detail: Option<String>,
}

/// Ultra-detailed, scrubbed, BLAKE3-hashed Tier-2 evidence dossier for Decision AI review
/// and operator inspection. Zero secrets, tokens, or raw data payloads are ever included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier2EvidenceDossier {
    pub cluster_summary: DossierClusterSummary,
    pub target_metrics: DossierTargetMetrics,
    #[serde(default)]
    pub recent_events: Vec<DossierTimelineEvent>,
    pub maintenance: DossierMaintenanceStatus,
    pub blast_radius: String,
    #[serde(default)]
    pub preflight_results: Vec<String>,
    pub rollback_plan: String,
    pub evidence_hash: String,
}

/// Inputs bundled to assemble a [`Tier2EvidenceDossier`].
pub struct DossierAssembleInput<'a> {
    pub alert: &'a AlertEvent,
    pub action: &'a Tier2Action,
    pub blast_radius: &'a str,
    pub rollback_plan: &'a str,
    pub features: &'a ClusterFeatureVector,
    pub evidence: Option<&'a EvidenceBundle>,
    pub maintenance: &'a MaintenanceConflictGuard,
    pub backend: &'a dyn ClusterBackend,
}

impl Tier2EvidenceDossier {
    /// Assemble a scrubbed Tier-2 evidence dossier from `ClusterBackend` metadata,
    /// preflight `EvidenceBundle`, `ClusterFeatureVector`, and `MaintenanceConflictGuard`,
    /// then seal it with a canonical BLAKE3 `evidence_hash`.
    pub async fn assemble(input: DossierAssembleInput<'_>) -> Self {
        let target_id = resolve_target_id(input.alert, input.action);
        let mut preflight_results = Vec::new();
        let mut seen_tools = HashSet::new();

        let mut health_json: Option<serde_json::Value> = None;
        let mut metrics_json: Option<serde_json::Value> = None;
        let mut scrub_json: Option<serde_json::Value> = None;
        let mut logs_json: Option<serde_json::Value> = None;

        if let Some(bundle) = input.evidence {
            for item in &bundle.items {
                seen_tools.insert(item.tool.clone());
                let clean = scrub_text_bounded(&item.summary, MAX_DOSSIER_TEXT_BYTES);
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&clean) {
                    let (scrubbed_val, _) = scrub_json_value(&parsed);
                    match item.tool.as_str() {
                        "get_cluster_health" if health_json.is_none() => {
                            health_json = Some(scrubbed_val);
                        }
                        "get_node_metrics" if metrics_json.is_none() => {
                            metrics_json = Some(scrubbed_val);
                        }
                        "get_scrub_status" if scrub_json.is_none() => {
                            scrub_json = Some(scrubbed_val);
                        }
                        "list_log_metadata" if logs_json.is_none() => {
                            logs_json = Some(scrubbed_val);
                        }
                        _ => {}
                    }
                }
                if preflight_results.len() < MAX_PREFLIGHT_ITEMS_IN_DOSSIER {
                    preflight_results.push(format!("{}: {clean}", item.tool));
                }
            }
        }

        let target_opt = (!target_id.trim().is_empty()).then(|| target_id.clone());
        let required_tools = [
            Tier0Tool::GetClusterHealth,
            Tier0Tool::GetNodeMetrics {
                node_id: target_opt.clone(),
            },
            Tier0Tool::GetScrubStatus {
                target: target_opt.clone(),
            },
            Tier0Tool::ListLogMetadata {
                node_id: None,
                limit: Some(12),
            },
        ];

        for tool in required_tools {
            let tool_name = tool.name();
            if seen_tools.contains(tool_name) {
                continue;
            }
            match input.backend.execute_tier0(&tool).await {
                Ok(val) => {
                    let (scrubbed_val, _) = scrub_json_value(&val);
                    let clean_str =
                        scrub_text_bounded(&scrubbed_val.to_string(), MAX_DOSSIER_TEXT_BYTES);
                    if preflight_results.len() < MAX_PREFLIGHT_ITEMS_IN_DOSSIER {
                        preflight_results.push(format!("{tool_name}: {clean_str}"));
                    }
                    match tool_name {
                        "get_cluster_health" => health_json = Some(scrubbed_val),
                        "get_node_metrics" => metrics_json = Some(scrubbed_val),
                        "get_scrub_status" => scrub_json = Some(scrubbed_val),
                        "list_log_metadata" => logs_json = Some(scrubbed_val),
                        _ => {}
                    }
                }
                Err(err) => {
                    let clean_err = scrub_text_bounded(&err, 256);
                    if preflight_results.len() < MAX_PREFLIGHT_ITEMS_IN_DOSSIER {
                        preflight_results.push(format!("{tool_name}: error: {clean_err}"));
                    }
                }
            }
        }

        let (scrubbed_details, _) = scrub_json_value(&input.alert.details);
        let cluster_summary = build_cluster_summary(
            input.alert,
            input.features,
            health_json.as_ref(),
            metrics_json.as_ref(),
            &scrubbed_details,
        );
        let target_metrics = build_target_metrics(
            &target_id,
            input.features,
            metrics_json.as_ref(),
            scrub_json.as_ref(),
            &scrubbed_details,
        );
        let recent_events = build_recent_events(input.alert, logs_json.as_ref());
        let maintenance =
            build_maintenance_status(input.alert, input.maintenance, health_json.as_ref());

        let mut dossier = Self {
            cluster_summary,
            target_metrics,
            recent_events,
            maintenance,
            blast_radius: scrub_text_bounded(input.blast_radius, MAX_DOSSIER_TEXT_BYTES),
            preflight_results,
            rollback_plan: scrub_text_bounded(input.rollback_plan, MAX_DOSSIER_TEXT_BYTES),
            evidence_hash: String::new(),
        };
        dossier.scrub_and_seal();
        dossier
    }

    /// Scrub all fields recursively via [`scrub_json_value`] and compute the canonical BLAKE3
    /// hex digest of the scrubbed dossier JSON (with `evidence_hash` excluded).
    pub fn scrub_and_seal(&mut self) {
        self.scrub_fields_in_place();
        self.evidence_hash.clear();
        if let Ok(raw_val) = serde_json::to_value(&*self) {
            let (scrubbed_val, _) = scrub_json_value(&raw_val);
            if let Ok(cleaned) = serde_json::from_value::<Self>(scrubbed_val) {
                *self = cleaned;
            }
        }
        self.evidence_hash = self.compute_evidence_hash();
    }

    /// Compute the canonical BLAKE3 hex digest over the dossier JSON with `evidence_hash` empty.
    pub fn compute_evidence_hash(&self) -> String {
        let mut canonical = self.clone();
        canonical.evidence_hash.clear();
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        hex::encode(blake3::hash(&bytes).as_bytes())
    }

    /// Verify that `self.evidence_hash` matches the canonical BLAKE3 digest of this dossier.
    pub fn verify_evidence_hash(&self) -> bool {
        !self.evidence_hash.is_empty() && self.evidence_hash == self.compute_evidence_hash()
    }

    /// Return a scrubbed `serde_json::Value` representation safe for outbound Decision AI prompts.
    pub fn to_scrubbed_json(&self) -> serde_json::Value {
        let val = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        scrub_json_value(&val).0
    }

    fn scrub_fields_in_place(&mut self) {
        self.cluster_summary.cluster_id =
            scrub_outbound(&self.cluster_summary.cluster_id).sanitized;
        self.cluster_summary.agents_summary =
            scrub_outbound(&self.cluster_summary.agents_summary).sanitized;
        self.cluster_summary.groups_summary =
            scrub_outbound(&self.cluster_summary.groups_summary).sanitized;

        self.target_metrics.target_id = scrub_outbound(&self.target_metrics.target_id).sanitized;
        self.target_metrics.features.subject =
            scrub_outbound(&self.target_metrics.features.subject).sanitized;
        self.target_metrics.features.kind =
            scrub_outbound(&self.target_metrics.features.kind).sanitized;
        self.target_metrics.features.group_id = self
            .target_metrics
            .features
            .group_id
            .as_deref()
            .map(|s| scrub_outbound(s).sanitized);
        self.target_metrics.features.standby_replica_id = self
            .target_metrics
            .features
            .standby_replica_id
            .as_deref()
            .map(|s| scrub_outbound(s).sanitized);
        self.target_metrics.features.principal_id = self
            .target_metrics
            .features
            .principal_id
            .as_deref()
            .map(|s| scrub_outbound(s).sanitized);
        self.target_metrics.features.bucket = self
            .target_metrics
            .features
            .bucket
            .as_deref()
            .map(|s| scrub_outbound(s).sanitized);

        for ev in &mut self.recent_events {
            ev.severity = scrub_outbound(&ev.severity).sanitized;
            ev.event_type = scrub_outbound(&ev.event_type).sanitized;
            ev.subject = scrub_outbound(&ev.subject).sanitized;
            ev.summary = scrub_outbound(&ev.summary).sanitized;
        }
        for item in &mut self.maintenance.in_flight {
            *item = scrub_outbound(item).sanitized;
        }
        self.maintenance.conflict_detail = self
            .maintenance
            .conflict_detail
            .as_deref()
            .map(|s| scrub_outbound(s).sanitized);
        self.blast_radius = scrub_outbound(&self.blast_radius).sanitized;
        for item in &mut self.preflight_results {
            *item = scrub_outbound(item).sanitized;
        }
        self.rollback_plan = scrub_outbound(&self.rollback_plan).sanitized;
    }
}

fn resolve_target_id(alert: &AlertEvent, action: &Tier2Action) -> String {
    let from_action = match action {
        Tier2Action::DecommissionNode { node_id, .. } => Some(node_id.as_str()),
        Tier2Action::ForceFailover { group_id, .. } => Some(group_id.as_str()),
        Tier2Action::DeleteBucketOrVolume { target, .. } => Some(target.as_str()),
        Tier2Action::ChangeErasurePolicy { target, .. } => Some(target.as_str()),
        Tier2Action::DrainRack { rack_id, .. } => Some(rack_id.as_str()),
        Tier2Action::RestoreWormSnapshot { target_scope, .. } => Some(target_scope.as_str()),
        Tier2Action::UpgradeCommit { .. } | Tier2Action::UnrecognizedAction { .. } => None,
    };
    from_action
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "unspecified")
        .map(str::to_owned)
        .unwrap_or_else(|| alert.subject.clone())
}

fn build_cluster_summary(
    alert: &AlertEvent,
    features: &ClusterFeatureVector,
    health: Option<&serde_json::Value>,
    metrics: Option<&serde_json::Value>,
    details: &serde_json::Value,
) -> DossierClusterSummary {
    let cluster_id = health
        .and_then(|v| v.get("cluster_id"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(alert.cluster.as_str())
        .to_owned();
    let term = health
        .and_then(|v| v.get("term"))
        .and_then(|v| v.as_u64())
        .or_else(|| details.get("term").and_then(|v| v.as_u64()))
        .unwrap_or(0);
    let revision = health
        .and_then(|v| v.get("revision"))
        .and_then(|v| v.as_u64())
        .or_else(|| details.get("revision").and_then(|v| v.as_u64()))
        .unwrap_or(0);
    let quorum_size = health
        .and_then(|v| v.get("quorum_size"))
        .and_then(|v| v.as_u64())
        .or_else(|| details.get("quorum_size").and_then(|v| v.as_u64()))
        .unwrap_or(0);

    let nodes_arr = metrics
        .and_then(|v| v.get("nodes"))
        .and_then(|v| v.as_array())
        .or_else(|| details.get("agents").and_then(|v| v.as_array()));
    let mut node_labels = Vec::new();
    let mut arr_degraded = 0u32;
    let mut arr_total = 0u32;
    if let Some(nodes) = nodes_arr {
        arr_total = nodes.len() as u32;
        for n in nodes.iter().take(12) {
            let id = n
                .get("node_id")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let state = n
                .get("state")
                .or_else(|| n.get("node_state"))
                .and_then(|v| v.as_str())
                .unwrap_or("active");
            if matches!(
                state.to_ascii_lowercase().as_str(),
                "degraded" | "suspect" | "offline" | "down" | "dead" | "fenced"
            ) {
                arr_degraded = arr_degraded.saturating_add(1);
            }
            node_labels.push(format!("{id}:{state}"));
        }
    }

    let degraded_nodes = features
        .degraded_nodes
        .saturating_add(features.offline_nodes)
        .max(arr_degraded);
    let health_total = health
        .and_then(|v| v.get("agents_count").or_else(|| v.get("total_nodes")))
        .and_then(|v| v.as_u64())
        .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
        .unwrap_or(0);
    let total_nodes = health_total.max(arr_total).max(degraded_nodes);
    let healthy_nodes = total_nodes.saturating_sub(degraded_nodes);

    let agents_summary = if node_labels.is_empty() {
        format!("total={total_nodes} healthy={healthy_nodes} degraded={degraded_nodes}")
    } else {
        format!(
            "total={total_nodes} healthy={healthy_nodes} degraded={degraded_nodes} [{}]",
            node_labels.join(", ")
        )
    };

    let total_groups = health
        .and_then(|v| v.get("replica_groups_count"))
        .and_then(|v| v.as_u64())
        .or_else(|| {
            details
                .get("replica_groups")
                .and_then(|v| v.as_array())
                .map(|a| a.len() as u64)
        })
        .unwrap_or(0);
    let sub_quorum = health
        .and_then(|v| v.get("sub_quorum_groups"))
        .and_then(|v| v.as_u64())
        .unwrap_or(u64::from(features.sub_quorum_groups))
        .max(u64::from(features.sub_quorum_groups));
    let groups_summary = format!("groups={total_groups} sub_quorum={sub_quorum}");

    DossierClusterSummary {
        cluster_id,
        term,
        revision,
        quorum_size,
        total_nodes,
        healthy_nodes,
        degraded_nodes,
        agents_summary,
        groups_summary,
    }
}

fn build_target_metrics(
    target_id: &str,
    features: &ClusterFeatureVector,
    metrics: Option<&serde_json::Value>,
    scrub: Option<&serde_json::Value>,
    details: &serde_json::Value,
) -> DossierTargetMetrics {
    let repl_lag_from_nodes = metrics
        .and_then(|v| v.get("nodes"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|n| {
                    n.get("lag_orders")
                        .or_else(|| n.get("repl_lag"))
                        .and_then(|x| x.as_u64())
                })
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    let repl_lag = details
        .get("repl_lag")
        .or_else(|| details.get("lag_orders"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
        .max(repl_lag_from_nodes);

    let scrub_from_status = scrub
        .and_then(|v| v.get("scrub"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.get("scrub_lag_pct")
                        .and_then(|x| x.as_u64())
                        .map(|n| u32::try_from(n).unwrap_or(u32::MAX).min(100))
                })
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);

    DossierTargetMetrics {
        target_id: target_id.to_owned(),
        disk_pressure_pct: features.max_disk_pressure_pct,
        mem_pressure_pct: features.max_mem_pressure_pct,
        repl_lag,
        scrub_pct: features.scrub_lag_pct.max(scrub_from_status),
        p99_ms: features.p99_latency_ms,
        features: features.clone(),
    }
}

fn build_recent_events(
    alert: &AlertEvent,
    logs_json: Option<&serde_json::Value>,
) -> Vec<DossierTimelineEvent> {
    let mut events = vec![DossierTimelineEvent {
        time_ms: alert.timestamp_ms,
        severity: alert.severity.as_str().to_owned(),
        event_type: alert.event_type.clone(),
        subject: alert.subject.clone(),
        summary: scrub_text_bounded(&alert.summary, MAX_DOSSIER_TEXT_BYTES),
    }];

    if let Some(arr) = logs_json
        .and_then(|v| v.get("events"))
        .and_then(|v| v.as_array())
    {
        for item in arr {
            if events.len() >= MAX_TIMELINE_EVENTS {
                break;
            }
            let event_type = item
                .get("type")
                .or_else(|| item.get("event_type"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_owned();
            let subject = item
                .get("subject")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            let time_ms = item.get("time_ms").and_then(|v| v.as_u64()).unwrap_or(0);
            let severity = item
                .get("severity")
                .and_then(|v| v.as_str())
                .unwrap_or("info")
                .to_owned();
            let summary = item
                .get("summary")
                .and_then(|v| v.as_str())
                .map(|s| scrub_text_bounded(s, MAX_DOSSIER_TEXT_BYTES))
                .unwrap_or_else(|| format!("{event_type} on {subject}"));
            events.push(DossierTimelineEvent {
                time_ms,
                severity,
                event_type,
                subject,
                summary,
            });
        }
    }
    events
}

fn build_maintenance_status(
    alert: &AlertEvent,
    guard: &MaintenanceConflictGuard,
    health: Option<&serde_json::Value>,
) -> DossierMaintenanceStatus {
    let mut in_flight: Vec<String> = guard
        .in_flight_markers()
        .iter()
        .map(|m| {
            let subj = m.subject.as_deref().unwrap_or("*");
            format!("{}:{:?}:{subj}", m.marker_id, m.kind)
        })
        .collect();

    if let Some(arr) = health
        .and_then(|v| v.get("in_flight_maintenance"))
        .and_then(|v| v.as_array())
    {
        for entry in arr {
            let s = entry.to_string();
            if !in_flight.contains(&s) {
                in_flight.push(s);
            }
        }
    }

    let conflict = guard.active_conflict(
        &alert.cluster,
        Some(&alert.zone),
        Some(&alert.subject),
        alert.timestamp_ms,
    );
    DossierMaintenanceStatus {
        in_flight,
        conflict_detected: conflict.is_some(),
        conflict_detail: conflict.map(|m| {
            format!(
                "{} ({:?}): {}",
                m.marker_id,
                m.kind,
                scrub_outbound(&m.reason).sanitized
            )
        }),
    }
}

fn scrub_text_bounded(raw: &str, max_bytes: usize) -> String {
    let clean = scrub_outbound(raw).sanitized;
    if clean.len() <= max_bytes {
        return clean;
    }
    let mut end = max_bytes;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &clean[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::playbooks::{BoxFuture, EvidenceItem, PlaybookKind};
    use contracts::events::EventSeverity;
    use serde_json::json;

    struct DummyBackend;

    impl ClusterBackend for DummyBackend {
        fn execute_tier0<'a>(
            &'a self,
            tool: &'a Tier0Tool,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async move {
                match tool {
                    Tier0Tool::GetClusterHealth => Ok(json!({
                        "cluster_id": "prod-kr",
                        "term": 7,
                        "revision": 42,
                        "quorum_size": 3,
                        "agents_count": 3,
                        "replica_groups_count": 2,
                        "sub_quorum_groups": 1,
                        "secret_leak": "Bearer topsecret-health-token"
                    })),
                    Tier0Tool::GetNodeMetrics { .. } => Ok(json!({
                        "nodes": [{
                            "node_id": "node-03",
                            "state": "degraded",
                            "lag_orders": 19,
                            "api_key": "sk-or-v1-leaked9999999999"
                        }]
                    })),
                    Tier0Tool::GetScrubStatus { .. } => Ok(json!({
                        "scrub": [{ "node_id": "node-03", "scrub_lag_pct": 12 }]
                    })),
                    Tier0Tool::ListLogMetadata { .. } => Ok(json!({
                        "events": [{
                            "time_ms": 1_700_000_000_100u64,
                            "severity": "critical",
                            "type": "io.gamja.quorum.degraded",
                            "subject": "rg-99",
                            "summary": "email=ops@example.com token=supersecret123"
                        }]
                    })),
                    Tier0Tool::ExplainPlacement { .. } => Ok(json!({})),
                }
            })
        }

        fn execute_tier1<'a>(
            &'a self,
            _action: &'a crate::policy::Tier1Action,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(json!({})) })
        }

        fn execute_tier2_approved<'a>(
            &'a self,
            _action: &'a Tier2Action,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(json!({})) })
        }
    }

    #[tokio::test]
    async fn dossier_scrubs_all_secrets_and_verifies_blake3_hash() {
        let alert = AlertEvent {
            event_id: "evt-1".to_owned(),
            cluster: "prod-kr".to_owned(),
            zone: "az-a".to_owned(),
            subject: "rg-99".to_owned(),
            event_type: "io.gamja.quorum.degraded".to_owned(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1_700_000_000_000,
            summary: "sub-quorum Authorization: Bearer alert-secret-token-xyz".to_owned(),
            details: json!({ "sub_quorum_groups": 1, "group_id": "rg-99" }),
        };
        let action = Tier2Action::ForceFailover {
            group_id: "rg-99".to_owned(),
            target_replica_id: "rep-2".to_owned(),
            reason: "sub-quorum".to_owned(),
        };
        let features = ClusterFeatureVector {
            sub_quorum_groups: 1,
            degraded_nodes: 1,
            p99_latency_ms: 210,
            max_disk_pressure_pct: 74,
            max_mem_pressure_pct: 52,
            subject: "rg-99".to_owned(),
            severity: EventSeverity::Critical,
            kind: "io.gamja.quorum.degraded".to_owned(),
            ..Default::default()
        };
        let evidence = EvidenceBundle {
            playbook: PlaybookKind::QuorumDegraded,
            collected_at_ms: 1_700_000_000_000,
            items: vec![EvidenceItem {
                tool: "explain_placement".to_owned(),
                summary: "dsn=https://admin:hunter2@db.internal/gamja".to_owned(),
            }],
            truncated: false,
            zero_data_payload_reads: true,
        };
        let guard = MaintenanceConflictGuard::new();
        let backend = DummyBackend;

        let dossier = Tier2EvidenceDossier::assemble(DossierAssembleInput {
            alert: &alert,
            action: &action,
            blast_radius: &action.blast_radius(),
            rollback_plan: &action.rollback_hint(),
            features: &features,
            evidence: Some(&evidence),
            maintenance: &guard,
            backend: &backend,
        })
        .await;

        assert!(dossier.verify_evidence_hash());
        assert_eq!(dossier.evidence_hash.len(), 64);
        assert_eq!(dossier.cluster_summary.term, 7);
        assert_eq!(dossier.cluster_summary.revision, 42);
        assert_eq!(dossier.cluster_summary.quorum_size, 3);
        assert_eq!(dossier.target_metrics.repl_lag, 19);
        assert_eq!(dossier.target_metrics.scrub_pct, 12);

        let serialized = serde_json::to_string(&dossier).unwrap();
        for secret in [
            "alert-secret-token-xyz",
            "topsecret-health-token",
            "sk-or-v1-leaked9999999999",
            "ops@example.com",
            "supersecret123",
            "admin:hunter2",
        ] {
            assert!(!serialized.contains(secret), "secret leaked: {secret}");
        }
    }
}
