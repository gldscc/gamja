//! Deterministic Pre-Flight Evidence Playbooks (zero object/table payload reads).

use crate::{
    coalescer::AlertEvent,
    policy::{Tier0Tool, Tier1Action, Tier2Action},
    scrubber::scrub_outbound,
};
use serde::{Deserialize, Serialize};
use std::{future::Future, pin::Pin};

/// Maximum number of evidence items collected by a deterministic pre-flight playbook.
pub const MAX_PREFLIGHT_ITEMS: usize = 16;

/// Maximum UTF-8 byte length retained per evidence summary item.
pub const MAX_EVIDENCE_VALUE_BYTES: usize = 2048;

/// Convenience boxed future alias avoiding external `async-trait` dependency.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Narrow cluster backend port: exposes ONLY metadata/health/metrics/scrub/placement/log-metadata
/// and Tier-1/approved-Tier-2 operational mutations. Zero data-body read methods exist.
pub trait ClusterBackend: Send + Sync {
    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>>;
    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>>;
    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a Tier2Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>>;
}

/// Supported deterministic pre-flight diagnostic playbooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaybookKind {
    DiskIoSlow,
    QuorumDegraded,
    HighTailLatency,
    ScrubChecksumMismatch,
    CapacityPressure,
    AuthSpike,
}

impl PlaybookKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DiskIoSlow => "disk_io_slow",
            Self::QuorumDegraded => "quorum_degraded",
            Self::HighTailLatency => "high_tail_latency",
            Self::ScrubChecksumMismatch => "scrub_checksum_mismatch",
            Self::CapacityPressure => "capacity_pressure",
            Self::AuthSpike => "auth_spike",
        }
    }

    /// Infer playbook from an [`AlertEvent`]'s `event_type` or `summary`.
    pub fn from_alert(alert: &AlertEvent) -> Option<Self> {
        let et = alert.event_type.to_ascii_lowercase();
        let sum = alert.summary.to_ascii_lowercase();
        let combined = format!("{et} {sum}");
        if combined.contains("disk_io_slow")
            || combined.contains("io_slow")
            || combined.contains("nvme")
            || combined.contains("gray_failure")
        {
            Some(Self::DiskIoSlow)
        } else if combined.contains("quorum")
            || combined.contains("raft")
            || combined.contains("partition")
        {
            Some(Self::QuorumDegraded)
        } else if combined.contains("tail_latency") || combined.contains("latency") {
            Some(Self::HighTailLatency)
        } else if combined.contains("scrub")
            || combined.contains("checksum")
            || combined.contains("bit_rot")
        {
            Some(Self::ScrubChecksumMismatch)
        } else if combined.contains("capacity")
            || combined.contains("quota")
            || combined.contains("disk_full")
        {
            Some(Self::CapacityPressure)
        } else if combined.contains("auth")
            || combined.contains("unauthorized")
            || combined.contains("401")
        {
            Some(Self::AuthSpike)
        } else {
            None
        }
    }

    /// Bounded sequence of safe Tier-0 metadata queries executed BEFORE calling the LLM.
    pub fn preflight_queries(self, subject: &str) -> Vec<Tier0Tool> {
        let subj = if subject.trim().is_empty() {
            None
        } else {
            Some(subject.to_owned())
        };
        match self {
            Self::DiskIoSlow => vec![
                Tier0Tool::GetClusterHealth,
                Tier0Tool::GetNodeMetrics {
                    node_id: subj.clone(),
                },
                Tier0Tool::GetScrubStatus {
                    target: subj.clone(),
                },
                Tier0Tool::ListLogMetadata {
                    node_id: subj,
                    limit: Some(8),
                },
            ],
            Self::QuorumDegraded => vec![
                Tier0Tool::GetClusterHealth,
                Tier0Tool::ExplainPlacement {
                    key_or_group: subject.to_owned(),
                },
                Tier0Tool::GetNodeMetrics {
                    node_id: subj.clone(),
                },
                Tier0Tool::ListLogMetadata {
                    node_id: subj,
                    limit: Some(8),
                },
            ],
            Self::HighTailLatency => vec![
                Tier0Tool::GetClusterHealth,
                Tier0Tool::GetNodeMetrics {
                    node_id: subj.clone(),
                },
                Tier0Tool::ExplainPlacement {
                    key_or_group: subject.to_owned(),
                },
                Tier0Tool::ListLogMetadata {
                    node_id: subj,
                    limit: Some(8),
                },
            ],
            Self::ScrubChecksumMismatch => vec![
                Tier0Tool::GetScrubStatus {
                    target: subj.clone(),
                },
                Tier0Tool::ExplainPlacement {
                    key_or_group: subject.to_owned(),
                },
                Tier0Tool::GetNodeMetrics {
                    node_id: subj.clone(),
                },
                Tier0Tool::ListLogMetadata {
                    node_id: subj,
                    limit: Some(8),
                },
            ],
            Self::CapacityPressure => vec![
                Tier0Tool::GetClusterHealth,
                Tier0Tool::GetNodeMetrics {
                    node_id: subj.clone(),
                },
                Tier0Tool::ListLogMetadata {
                    node_id: subj,
                    limit: Some(8),
                },
            ],
            Self::AuthSpike => vec![
                Tier0Tool::GetClusterHealth,
                Tier0Tool::ListLogMetadata {
                    node_id: subj,
                    limit: Some(12),
                },
            ],
        }
    }
}

/// One bounded, scrubbed pre-flight diagnostic item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub tool: String,
    pub summary: String,
}

/// Bounded pre-flight evidence collected before any LLM call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    pub playbook: PlaybookKind,
    pub collected_at_ms: u64,
    pub items: Vec<EvidenceItem>,
    pub truncated: bool,
    pub zero_data_payload_reads: bool,
}

/// Run a deterministic pre-flight playbook collecting bounded metadata evidence ONLY.
pub async fn collect_preflight_evidence(
    playbook: PlaybookKind,
    subject: &str,
    backend: &dyn ClusterBackend,
    now_ms: u64,
) -> EvidenceBundle {
    let mut items = Vec::new();
    let mut truncated = false;

    for tool in playbook.preflight_queries(subject) {
        if items.len() >= MAX_PREFLIGHT_ITEMS {
            truncated = true;
            break;
        }
        let raw = match backend.execute_tier0(&tool).await {
            Ok(val) => val.to_string(),
            Err(err) => format!("error: {err}"),
        };
        let scrubbed = scrub_outbound(&raw).sanitized;
        let bounded = truncate_utf8(&scrubbed, MAX_EVIDENCE_VALUE_BYTES, &mut truncated);
        items.push(EvidenceItem {
            tool: tool.name().to_owned(),
            summary: bounded,
        });
    }

    EvidenceBundle {
        playbook,
        collected_at_ms: now_ms,
        items,
        truncated,
        zero_data_payload_reads: true,
    }
}

fn truncate_utf8(s: &str, max_bytes: usize, truncated: &mut bool) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    *truncated = true;
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &s[..end])
}
