//! Deterministic cluster feature extraction for Plane 1 Decision AI.

use crate::{coalescer::AlertEvent, playbooks::EvidenceBundle};
use contracts::events::EventSeverity;
use serde::{Deserialize, Serialize};

/// Deterministic feature vector extracted from alerts, Tier-0 evidence, and optional snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterFeatureVector {
    pub degraded_nodes: u32,
    pub offline_nodes: u32,
    pub max_disk_pressure_pct: u32,
    pub max_mem_pressure_pct: u32,
    pub p99_latency_ms: u64,
    pub credit_stalls: u64,
    pub sub_quorum_groups: u32,
    pub scrub_lag_pct: u32,
    pub subject: String,
    pub severity: EventSeverity,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standby_replica_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    #[serde(default)]
    pub observed_ratio_pct: u32,
    #[serde(default)]
    pub pre_infection_generation: u64,
    #[serde(default)]
    pub burst_ops: u32,
    #[serde(default)]
    pub burst_bytes: u64,
    #[serde(default)]
    pub overwrite_ops: u32,
    #[serde(default)]
    pub delete_ops: u32,
    #[serde(default)]
    pub extension_mutated_ops: u32,
    #[serde(default)]
    pub ransom_note_detected: bool,
    #[serde(default)]
    pub definite_ransomware_signal: bool,
}

impl ClusterFeatureVector {
    /// Extract a deterministic feature vector from an alert, optional preflight evidence,
    /// and optional cluster telemetry snapshot JSON.
    pub fn extract(
        alert: &AlertEvent,
        evidence: Option<&EvidenceBundle>,
        snapshot: Option<&serde_json::Value>,
    ) -> Self {
        let mut features = Self {
            subject: alert.subject.clone(),
            severity: alert.severity,
            kind: normalize_kind(&alert.event_type),
            ..Self::default()
        };

        features.merge_json(&alert.details);

        if let Some(bundle) = evidence {
            for item in &bundle.items {
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&item.summary) {
                    features.merge_json(&parsed);
                }
            }
        }

        if let Some(snap) = snapshot {
            features.merge_json(snap);
        }

        features.apply_summary_fallbacks(&alert.summary);
        features.max_disk_pressure_pct = features.max_disk_pressure_pct.min(100);
        features.max_mem_pressure_pct = features.max_mem_pressure_pct.min(100);
        features.scrub_lag_pct = features.scrub_lag_pct.min(100);
        features
    }

    /// Merge numeric telemetry and placement identifiers from an arbitrary JSON object.
    pub fn merge_json(&mut self, value: &serde_json::Value) {
        let Some(obj) = value.as_object() else {
            return;
        };

        if let Some(v) = read_u32(obj, &["degraded_nodes", "degraded_count"]) {
            self.degraded_nodes = self.degraded_nodes.max(v);
        }
        if let Some(v) = read_u32(obj, &["offline_nodes", "offline_count"]) {
            self.offline_nodes = self.offline_nodes.max(v);
        }
        if let Some(v) = read_u32(
            obj,
            &[
                "max_disk_pressure_pct",
                "disk_pressure_pct",
                "disk_usage_pct",
            ],
        ) {
            self.max_disk_pressure_pct = self.max_disk_pressure_pct.max(v.min(100));
        }
        if let Some(v) = read_u32(
            obj,
            &["max_mem_pressure_pct", "mem_pressure_pct", "mem_usage_pct"],
        ) {
            self.max_mem_pressure_pct = self.max_mem_pressure_pct.max(v.min(100));
        }
        if let Some(v) = read_u64(
            obj,
            &["p99_latency_ms", "nvme_p99_ms", "latency_p99_ms", "p99_ms"],
        ) {
            self.p99_latency_ms = self.p99_latency_ms.max(v);
        }
        if let Some(v) = read_u64(obj, &["credit_stalls", "io_credit_stalls", "stalls"]) {
            self.credit_stalls = self.credit_stalls.max(v);
        }
        if let Some(v) = read_u32(
            obj,
            &[
                "sub_quorum_groups",
                "degraded_groups",
                "sub_quorum_fail_closed_count",
            ],
        ) {
            self.sub_quorum_groups = self.sub_quorum_groups.max(v);
        }
        if let Some(v) = read_u32(obj, &["scrub_lag_pct", "scrub_behind_pct"]) {
            self.scrub_lag_pct = self.scrub_lag_pct.max(v.min(100));
        }

        if self.group_id.is_none() {
            self.group_id = read_str(obj, &["group_id", "replica_group_id"]);
        }
        if self.standby_replica_id.is_none() {
            self.standby_replica_id = read_str(obj, &["standby_replica_id", "target_replica_id"]);
        }
        if self.principal_id.is_none() {
            self.principal_id = read_str(obj, &["principal_id", "principal"]);
        }
        if self.bucket.is_none() {
            self.bucket = read_str(obj, &["bucket", "scope", "target_scope"]);
        }
        if let Some(v) = read_u32(obj, &["observed_ratio_pct"]) {
            self.observed_ratio_pct = self.observed_ratio_pct.max(v.min(100));
        }
        if let Some(v) = read_u64(obj, &["pre_infection_generation", "base_generation"]) {
            self.pre_infection_generation = self.pre_infection_generation.max(v);
        }
        if let Some(v) = read_u32(obj, &["burst_ops"]) {
            self.burst_ops = self.burst_ops.max(v);
        }
        if let Some(v) = read_u64(obj, &["burst_bytes"]) {
            self.burst_bytes = self.burst_bytes.max(v);
        }
        if let Some(v) = read_u32(obj, &["overwrite_ops"]) {
            self.overwrite_ops = self.overwrite_ops.max(v);
        }
        if let Some(v) = read_u32(obj, &["delete_ops"]) {
            self.delete_ops = self.delete_ops.max(v);
        }
        if let Some(v) = read_u32(obj, &["extension_mutated_ops"]) {
            self.extension_mutated_ops = self.extension_mutated_ops.max(v);
        }
        if let Some(flag) = obj.get("ransom_note_detected").and_then(|v| v.as_bool()) {
            self.ransom_note_detected |= flag;
        }
        if obj.contains_key("burst_ops")
            && let Ok(payload) = serde_json::from_value::<
                contracts::security_shield::RansomwareAlertPayload,
            >(value.clone())
        {
            self.definite_ransomware_signal |= payload.has_definite_ransomware_signal();
        }
        self.definite_ransomware_signal |= self.ransom_note_detected
            || (self.extension_mutated_ops > 0 && (self.overwrite_ops > 0 || self.delete_ops > 0));

        self.merge_disk_and_mem_ratios(obj);
        self.merge_nodes_array(obj.get("nodes").or_else(|| obj.get("agents")));
        self.merge_groups_array(
            obj.get("replica_groups")
                .or_else(|| obj.get("matching_groups")),
        );
        self.merge_scrub_array(obj.get("scrub"));
    }

    fn merge_disk_and_mem_ratios(&mut self, obj: &serde_json::Map<String, serde_json::Value>) {
        if let (Some(used), Some(cap)) = (
            read_u64(obj, &["committed_bytes", "disk_used_bytes"]),
            read_u64(obj, &["capacity_bytes", "disk_capacity_bytes"]),
        ) && cap > 0
        {
            let pct = ((used.saturating_mul(100)) / cap).min(100) as u32;
            self.max_disk_pressure_pct = self.max_disk_pressure_pct.max(pct);
        }
        if let (Some(used), Some(budget)) = (
            read_u64(obj, &["mem_used_bytes"]),
            read_u64(obj, &["mem_budget_bytes"]),
        ) && budget > 0
        {
            let pct = ((used.saturating_mul(100)) / budget).min(100) as u32;
            self.max_mem_pressure_pct = self.max_mem_pressure_pct.max(pct);
        }
    }

    fn merge_nodes_array(&mut self, maybe_arr: Option<&serde_json::Value>) {
        let Some(arr) = maybe_arr.and_then(|v| v.as_array()) else {
            return;
        };
        let mut degraded = 0u32;
        let mut offline = 0u32;
        for entry in arr {
            let Some(node) = entry.as_object() else {
                continue;
            };
            self.merge_disk_and_mem_ratios(node);
            if let Some(v) = read_u64(node, &["p99_latency_ms", "nvme_p99_ms"]) {
                self.p99_latency_ms = self.p99_latency_ms.max(v);
            }
            if let Some(v) = read_u64(node, &["credit_stalls", "stalls"]) {
                self.credit_stalls = self.credit_stalls.max(v);
            }
            if let Some(state) = node
                .get("state")
                .or_else(|| node.get("node_state"))
                .and_then(|v| v.as_str())
            {
                let norm = state.trim().to_ascii_lowercase();
                if matches!(norm.as_str(), "degraded" | "suspect") {
                    degraded = degraded.saturating_add(1);
                } else if matches!(norm.as_str(), "offline" | "down" | "dead") {
                    offline = offline.saturating_add(1);
                }
            }
        }
        self.degraded_nodes = self.degraded_nodes.max(degraded);
        self.offline_nodes = self.offline_nodes.max(offline);
    }

    fn merge_groups_array(&mut self, maybe_arr: Option<&serde_json::Value>) {
        let Some(arr) = maybe_arr.and_then(|v| v.as_array()) else {
            return;
        };
        let mut sub_quorum = 0u32;
        for entry in arr {
            let Some(group) = entry.as_object() else {
                continue;
            };
            if group
                .get("sub_quorum_fail_closed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                sub_quorum = sub_quorum.saturating_add(1);
            }
            if self.group_id.is_none() {
                self.group_id = read_str(group, &["group_id"]);
            }
        }
        self.sub_quorum_groups = self.sub_quorum_groups.max(sub_quorum);
    }

    fn merge_scrub_array(&mut self, maybe_arr: Option<&serde_json::Value>) {
        let Some(arr) = maybe_arr.and_then(|v| v.as_array()) else {
            return;
        };
        for entry in arr {
            let Some(item) = entry.as_object() else {
                continue;
            };
            if let Some(v) = read_u32(item, &["scrub_lag_pct", "scrub_behind_pct"]) {
                self.scrub_lag_pct = self.scrub_lag_pct.max(v.min(100));
            }
            let healthy = read_u64(item, &["stripes_healthy"]).unwrap_or(0);
            let degraded = read_u64(item, &["stripes_degraded"]).unwrap_or(0);
            let total = healthy.saturating_add(degraded);
            if total > 0 && degraded > 0 {
                let pct = ((degraded.saturating_mul(100)) / total).clamp(1, 100) as u32;
                self.scrub_lag_pct = self.scrub_lag_pct.max(pct);
            }
        }
    }

    fn apply_summary_fallbacks(&mut self, summary: &str) {
        if self.p99_latency_ms == 0
            && let Some(ms) = parse_latency_hint_ms(summary)
        {
            self.p99_latency_ms = ms;
        }
    }
}

fn normalize_kind(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn read_str(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = obj
            .get(*key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn read_u64(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<u64> {
    for key in keys {
        if let Some(v) = obj.get(*key) {
            if let Some(n) = v.as_u64() {
                return Some(n);
            }
            if let Some(f) = v.as_f64()
                && f.is_finite()
                && f >= 0.0
            {
                return Some(f.round().min(u64::MAX as f64) as u64);
            }
        }
    }
    None
}

fn read_u32(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<u32> {
    read_u64(obj, keys).map(|n| u32::try_from(n).unwrap_or(u32::MAX))
}

fn parse_latency_hint_ms(summary: &str) -> Option<u64> {
    let lower = summary.to_ascii_lowercase();
    if !lower.contains("p99") && !lower.contains("latency") {
        return None;
    }
    for token in lower.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if let Some(num_part) = trimmed.strip_suffix("ms")
            && let Ok(ms) = num_part.parse::<u64>()
        {
            return Some(ms);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::playbooks::{EvidenceItem, PlaybookKind};
    use serde_json::json;

    #[test]
    fn extracts_features_from_alert_evidence_and_snapshot() {
        let alert = AlertEvent {
            event_id: "evt-1".to_owned(),
            cluster: "prod".to_owned(),
            zone: "az-a".to_owned(),
            subject: "node-03".to_owned(),
            event_type: "io.gamja.disk.io_slow".to_owned(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1_700_000_000_000,
            summary: "nvme0 p99 > 280ms".to_owned(),
            details: json!({ "credit_stalls": 7, "scrub_lag_pct": 30 }),
        };
        let evidence = EvidenceBundle {
            playbook: PlaybookKind::DiskIoSlow,
            collected_at_ms: 1_700_000_000_000,
            items: vec![EvidenceItem {
                tool: "get_node_metrics".to_owned(),
                summary: json!({
                    "nodes": [{
                        "node_id": "node-03",
                        "state": "degraded",
                        "committed_bytes": 850,
                        "capacity_bytes": 1000,
                        "mem_used_bytes": 600,
                        "mem_budget_bytes": 1000,
                        "p99_latency_ms": 310
                    }]
                })
                .to_string(),
            }],
            truncated: false,
            zero_data_payload_reads: true,
        };
        let snapshot = json!({
            "offline_nodes": 1,
            "sub_quorum_groups": 2
        });

        let fv = ClusterFeatureVector::extract(&alert, Some(&evidence), Some(&snapshot));
        assert_eq!(fv.degraded_nodes, 1);
        assert_eq!(fv.offline_nodes, 1);
        assert_eq!(fv.max_disk_pressure_pct, 85);
        assert_eq!(fv.max_mem_pressure_pct, 60);
        assert_eq!(fv.p99_latency_ms, 310);
        assert_eq!(fv.credit_stalls, 7);
        assert_eq!(fv.sub_quorum_groups, 2);
        assert_eq!(fv.scrub_lag_pct, 30);
        assert_eq!(fv.subject, "node-03");
        assert_eq!(fv.severity, EventSeverity::Critical);
        assert_eq!(fv.kind, "io.gamja.disk.io_slow");
    }

    #[test]
    fn extracts_definite_ransomware_signal_and_defaults_legacy_payload() {
        let legacy_alert = AlertEvent {
            event_id: "evt-rw-legacy".to_owned(),
            cluster: "prod".to_owned(),
            zone: "az-a".to_owned(),
            subject: "user:backup".to_owned(),
            event_type: contracts::security_shield::RANSOMWARE_SUSPECTED_EVENT_TYPE.to_owned(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1_700_000_000_000,
            summary: "high entropy burst".to_owned(),
            details: json!({
                "principal_id": "user:backup",
                "bucket": "backups",
                "burst_ops": 32,
                "burst_bytes": 1048576,
                "observed_ratio_pct": 99,
                "window_secs": 30,
                "pre_infection_generation": 10,
                "sample_keys": ["archive.zst"],
                "detected_at_ms": 1700000000000u64
            }),
        };
        let legacy_fv = ClusterFeatureVector::extract(&legacy_alert, None, None);
        assert!(!legacy_fv.definite_ransomware_signal);
        assert_eq!(legacy_fv.overwrite_ops, 0);
        assert_eq!(legacy_fv.delete_ops, 0);
        assert_eq!(legacy_fv.extension_mutated_ops, 0);
        assert!(!legacy_fv.ransom_note_detected);

        let definite_alert = AlertEvent {
            event_id: "evt-rw-def".to_owned(),
            cluster: "prod".to_owned(),
            zone: "az-a".to_owned(),
            subject: "user:mallory".to_owned(),
            event_type: contracts::security_shield::RANSOMWARE_SUSPECTED_EVENT_TYPE.to_owned(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1_700_000_000_000,
            summary: "ransomware burst".to_owned(),
            details: json!({
                "principal_id": "user:mallory",
                "bucket": "finance",
                "burst_ops": 32,
                "burst_bytes": 1048576,
                "observed_ratio_pct": 99,
                "window_secs": 30,
                "pre_infection_generation": 42,
                "sample_keys": ["ledger.csv.locked"],
                "detected_at_ms": 1700000000000u64,
                "overwrite_ops": 12,
                "delete_ops": 0,
                "extension_mutated_ops": 12,
                "ransom_note_detected": false
            }),
        };
        let definite_fv = ClusterFeatureVector::extract(&definite_alert, None, None);
        assert!(definite_fv.definite_ransomware_signal);
        assert_eq!(definite_fv.overwrite_ops, 12);
        assert_eq!(definite_fv.extension_mutated_ops, 12);
    }
}
