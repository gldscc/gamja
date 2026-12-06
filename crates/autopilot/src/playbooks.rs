//! Deterministic Pre-Flight Evidence Playbooks (zero object/table payload reads).

use crate::{
    coalescer::AlertEvent,
    decision::{ClusterFeatureVector, VerificationCheck, verify_post_action_snapshot},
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

/// Explicit immutable execution identity and audit context passed per backend call (A69).
///
/// Eliminates mutable ambient actor state so concurrent operator or Decision AI executions
/// can never cross-contaminate actor identities across backend RPCs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionContext {
    pub actor: String,
    pub on_behalf_of: String,
    pub reason: String,
}

impl ExecutionContext {
    pub fn new(
        actor: impl Into<String>,
        on_behalf_of: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            actor: actor.into(),
            on_behalf_of: on_behalf_of.into(),
            reason: reason.into(),
        }
    }

    pub fn system_native() -> Self {
        Self::new(
            "decision-ai:native",
            "decision-ai:native",
            "autonomous tier-1 remediation",
        )
    }
}

/// Narrow cluster backend port: exposes ONLY metadata/health/metrics/scrub/placement/log-metadata
/// and Tier-1/approved-Tier-2 operational mutations. Zero data-body read methods exist.
pub trait ClusterBackend: Send + Sync {
    /// Returns `false` when no cluster controller endpoint is configured (pre-dispatch fail-closed).
    fn is_configured(&self) -> bool {
        true
    }

    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>>;
    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>>;
    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a Tier2Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>>;

    /// Seal an immutable WORM snapshot lock for ransomware defense (Tier-1).
    fn seal_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier1Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move { self.execute_tier1(action, exec_ctx).await })
    }

    /// Quarantine an offending principal across wait-free auth gates (Tier-1).
    fn quarantine_principal<'a>(
        &'a self,
        action: &'a Tier1Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move { self.execute_tier1(action, exec_ctx).await })
    }

    /// Restore cluster/bucket state from a verified WORM snapshot lock (human-approved Tier-2).
    fn restore_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier2Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move { self.execute_tier2_approved(action, exec_ctx).await })
    }

    /// Optional post-action verification check after a Tier-1 remediation executes.
    fn verify_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
        pre_features: &'a ClusterFeatureVector,
    ) -> BoxFuture<'a, Result<VerificationCheck, String>> {
        Box::pin(async move {
            let health = self.execute_tier0(&Tier0Tool::GetClusterHealth).await?;
            let node_id = action.target_node().map(str::to_owned);
            let metrics = self
                .execute_tier0(&Tier0Tool::GetNodeMetrics { node_id })
                .await?;
            Ok(verify_post_action_snapshot(pre_features, &health, &metrics))
        })
    }

    /// Optional compensatory rollback hook executed when post-action Tier-1 verification fails.
    fn execute_rollback<'a>(
        &'a self,
        action: &'a Tier1Action,
        rollback_action: Option<&'a Tier1Action>,
        reason: &'a str,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            match rollback_action {
                Some(rb) => self.execute_tier1(rb, exec_ctx).await,
                None => Ok(serde_json::json!({
                    "rolled_back": false,
                    "action": action.name(),
                    "reason": reason,
                    "note": "no compensatory Tier-1 action required"
                })),
            }
        })
    }
}

/// Template step in a deterministic pre-flight [`EvidencePlaybook`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaybookStep {
    ClusterHealth,
    NodeMetrics,
    ScrubStatus,
    ExplainPlacement,
    LogMetadata { limit: usize },
}

impl PlaybookStep {
    fn materialize(self, subject: &str, subj_opt: Option<&str>) -> Tier0Tool {
        match self {
            Self::ClusterHealth => Tier0Tool::GetClusterHealth,
            Self::NodeMetrics => Tier0Tool::GetNodeMetrics {
                node_id: subj_opt.map(str::to_owned),
            },
            Self::ScrubStatus => Tier0Tool::GetScrubStatus {
                target: subj_opt.map(str::to_owned),
            },
            Self::ExplainPlacement => Tier0Tool::ExplainPlacement {
                key_or_group: subject.to_owned(),
            },
            Self::LogMetadata { limit } => Tier0Tool::ListLogMetadata {
                node_id: subj_opt.map(str::to_owned),
                limit: Some(limit),
            },
        }
    }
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
    RansomwareSuspected,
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
            Self::RansomwareSuspected => "ransomware_suspected",
        }
    }

    /// Static step template for this playbook kind.
    pub const fn steps(self) -> &'static [PlaybookStep] {
        match self {
            Self::DiskIoSlow => &[
                PlaybookStep::ClusterHealth,
                PlaybookStep::NodeMetrics,
                PlaybookStep::ScrubStatus,
                PlaybookStep::LogMetadata { limit: 8 },
            ],
            Self::QuorumDegraded => &[
                PlaybookStep::ClusterHealth,
                PlaybookStep::ExplainPlacement,
                PlaybookStep::NodeMetrics,
                PlaybookStep::LogMetadata { limit: 8 },
            ],
            Self::HighTailLatency => &[
                PlaybookStep::ClusterHealth,
                PlaybookStep::NodeMetrics,
                PlaybookStep::ExplainPlacement,
                PlaybookStep::LogMetadata { limit: 8 },
            ],
            Self::ScrubChecksumMismatch => &[
                PlaybookStep::ScrubStatus,
                PlaybookStep::ExplainPlacement,
                PlaybookStep::NodeMetrics,
                PlaybookStep::LogMetadata { limit: 8 },
            ],
            Self::CapacityPressure => &[
                PlaybookStep::ClusterHealth,
                PlaybookStep::NodeMetrics,
                PlaybookStep::LogMetadata { limit: 8 },
            ],
            Self::AuthSpike => &[
                PlaybookStep::ClusterHealth,
                PlaybookStep::LogMetadata { limit: 12 },
            ],
            Self::RansomwareSuspected => &[
                PlaybookStep::ClusterHealth,
                PlaybookStep::LogMetadata { limit: 12 },
            ],
        }
    }

    /// Infer playbook from an [`AlertEvent`]'s `event_type` or `summary`.
    pub fn from_alert(alert: &AlertEvent) -> Option<Self> {
        let contains_any = |needles: &[&str]| {
            needles.iter().any(|n| {
                contains_ascii_icase(&alert.event_type, n)
                    || contains_ascii_icase(&alert.summary, n)
            })
        };
        if contains_any(&["ransomware_suspected", "ransomware"]) {
            Some(Self::RansomwareSuspected)
        } else if contains_any(&["disk_io_slow", "io_slow", "nvme", "gray_failure"]) {
            Some(Self::DiskIoSlow)
        } else if contains_any(&["quorum", "raft", "partition"]) {
            Some(Self::QuorumDegraded)
        } else if contains_any(&["tail_latency", "latency"]) {
            Some(Self::HighTailLatency)
        } else if contains_any(&["scrub", "checksum", "bit_rot"]) {
            Some(Self::ScrubChecksumMismatch)
        } else if contains_any(&["capacity", "quota", "disk_full"]) {
            Some(Self::CapacityPressure)
        } else if contains_any(&["auth", "unauthorized", "401"]) {
            Some(Self::AuthSpike)
        } else {
            None
        }
    }

    /// Bounded sequence of safe Tier-0 metadata queries executed BEFORE calling the LLM.
    pub fn preflight_queries(self, subject: &str) -> Vec<Tier0Tool> {
        let subj_opt = (!subject.trim().is_empty()).then_some(subject);
        self.steps()
            .iter()
            .map(|step| step.materialize(subject, subj_opt))
            .collect()
    }
}

/// Template-method coordinator executing a bounded Tier-0 [`PlaybookKind`] before LLM calls.
pub struct EvidencePlaybook {
    kind: PlaybookKind,
}

impl EvidencePlaybook {
    pub const fn new(kind: PlaybookKind) -> Self {
        Self { kind }
    }

    /// Template workflow: build Tier-0 queries -> execute bounded backend calls -> scrub & cap.
    pub async fn collect(
        &self,
        subject: &str,
        backend: &dyn ClusterBackend,
        now_ms: u64,
    ) -> EvidenceBundle {
        let mut items = Vec::new();
        let mut truncated = false;

        for tool in self.kind.preflight_queries(subject) {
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
            playbook: self.kind,
            collected_at_ms: now_ms,
            items,
            truncated,
            zero_data_payload_reads: true,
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
    EvidencePlaybook::new(playbook)
        .collect(subject, backend, now_ms)
        .await
}

fn contains_ascii_icase(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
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
