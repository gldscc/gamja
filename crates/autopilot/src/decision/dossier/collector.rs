//! Parallel Tier-0 evidence collection and single-pass scrubbing for [`super::Tier2EvidenceDossier`].

use crate::{
    coalescer::AlertEvent,
    playbooks::{ClusterBackend, EvidenceBundle, EvidenceItem},
    policy::{Tier0Tool, Tier2Action},
    scrubber::{scrub_json_value, scrub_outbound},
};
use std::collections::HashSet;

pub(super) const MAX_PREFLIGHT_ITEMS_IN_DOSSIER: usize = 16;
pub(super) const MAX_DOSSIER_TEXT_BYTES: usize = 1024;

pub(super) struct CollectedEvidence {
    pub target_id: String,
    pub preflight_results: Vec<String>,
    pub health_json: Option<serde_json::Value>,
    pub metrics_json: Option<serde_json::Value>,
    pub scrub_json: Option<serde_json::Value>,
    pub logs_json: Option<serde_json::Value>,
}

#[derive(Default)]
struct EvidenceAccumulator {
    preflight_results: Vec<String>,
    seen_tools: HashSet<String>,
    health_json: Option<serde_json::Value>,
    metrics_json: Option<serde_json::Value>,
    scrub_json: Option<serde_json::Value>,
    logs_json: Option<serde_json::Value>,
}

impl EvidenceAccumulator {
    fn slot_mut(&mut self, tool_name: &str) -> Option<&mut Option<serde_json::Value>> {
        match tool_name {
            "get_cluster_health" => Some(&mut self.health_json),
            "get_node_metrics" => Some(&mut self.metrics_json),
            "get_scrub_status" => Some(&mut self.scrub_json),
            "list_log_metadata" => Some(&mut self.logs_json),
            _ => None,
        }
    }

    fn ingest_preflight_item(&mut self, item: &EvidenceItem) {
        self.seen_tools.insert(item.tool.clone());
        let clean = if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&item.summary) {
            let (scrubbed_val, _) = scrub_json_value(&parsed);
            let bounded = truncate_utf8(&scrubbed_val.to_string(), MAX_DOSSIER_TEXT_BYTES);
            if let Some(slot) = self.slot_mut(item.tool.as_str())
                && slot.is_none()
            {
                *slot = Some(scrubbed_val);
            }
            bounded
        } else {
            scrub_text_bounded(&item.summary, MAX_DOSSIER_TEXT_BYTES)
        };
        if self.preflight_results.len() < MAX_PREFLIGHT_ITEMS_IN_DOSSIER {
            self.preflight_results
                .push(format!("{}: {clean}", item.tool));
        }
    }

    fn record_tier0_outcome(
        &mut self,
        outcome: Option<(&'static str, Result<serde_json::Value, String>)>,
    ) {
        let Some((tool_name, result)) = outcome else {
            return;
        };
        match result {
            Ok(val) => {
                let (scrubbed_val, _) = scrub_json_value(&val);
                if self.preflight_results.len() < MAX_PREFLIGHT_ITEMS_IN_DOSSIER {
                    let bounded = truncate_utf8(&scrubbed_val.to_string(), MAX_DOSSIER_TEXT_BYTES);
                    self.preflight_results
                        .push(format!("{tool_name}: {bounded}"));
                }
                if let Some(slot) = self.slot_mut(tool_name) {
                    *slot = Some(scrubbed_val);
                }
            }
            Err(err) => {
                if self.preflight_results.len() < MAX_PREFLIGHT_ITEMS_IN_DOSSIER {
                    let clean_err = scrub_text_bounded(&err, 256);
                    self.preflight_results
                        .push(format!("{tool_name}: error: {clean_err}"));
                }
            }
        }
    }
}

pub(super) async fn collect_evidence(
    alert: &AlertEvent,
    action: &Tier2Action,
    evidence: Option<&EvidenceBundle>,
    backend: &dyn ClusterBackend,
) -> CollectedEvidence {
    let target_id = resolve_target_id(alert, action);
    let mut acc = EvidenceAccumulator::default();

    if let Some(bundle) = evidence {
        for item in &bundle.items {
            acc.ingest_preflight_item(item);
        }
    }

    let target_opt = (!target_id.trim().is_empty()).then(|| target_id.clone());
    let health_tool =
        (!acc.seen_tools.contains("get_cluster_health")).then_some(Tier0Tool::GetClusterHealth);
    let metrics_tool =
        (!acc.seen_tools.contains("get_node_metrics")).then(|| Tier0Tool::GetNodeMetrics {
            node_id: target_opt.clone(),
        });
    let scrub_tool = (!acc.seen_tools.contains("get_scrub_status"))
        .then_some(Tier0Tool::GetScrubStatus { target: target_opt });
    let logs_tool =
        (!acc.seen_tools.contains("list_log_metadata")).then_some(Tier0Tool::ListLogMetadata {
            node_id: None,
            limit: Some(12),
        });

    let (health_res, metrics_res, scrub_res, logs_res) = tokio::join!(
        execute_optional_tier0(backend, health_tool.as_ref()),
        execute_optional_tier0(backend, metrics_tool.as_ref()),
        execute_optional_tier0(backend, scrub_tool.as_ref()),
        execute_optional_tier0(backend, logs_tool.as_ref()),
    );

    acc.record_tier0_outcome(health_res);
    acc.record_tier0_outcome(metrics_res);
    acc.record_tier0_outcome(scrub_res);
    acc.record_tier0_outcome(logs_res);

    CollectedEvidence {
        target_id,
        preflight_results: acc.preflight_results,
        health_json: acc.health_json,
        metrics_json: acc.metrics_json,
        scrub_json: acc.scrub_json,
        logs_json: acc.logs_json,
    }
}

async fn execute_optional_tier0(
    backend: &dyn ClusterBackend,
    tool: Option<&Tier0Tool>,
) -> Option<(&'static str, Result<serde_json::Value, String>)> {
    let tool = tool?;
    Some((tool.name(), backend.execute_tier0(tool).await))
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

pub(super) fn scrub_text_bounded(raw: &str, max_bytes: usize) -> String {
    let clean = scrub_outbound(raw).sanitized;
    truncate_utf8(&clean, max_bytes)
}

pub(super) fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &text[..end])
}
