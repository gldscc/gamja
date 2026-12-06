//! Post-action Tier-1 verification, compensatory rollback, and formatting helpers.

mod execute;
mod rollback;

pub(super) use execute::{execute_tier1_and_tier2, issue_tier2_card};
pub use rollback::verify_post_action_snapshot;
pub(super) use rollback::{default_compensatory_rollback, verify_and_maybe_rollback};

use super::{dossier::Tier2EvidenceDossier, engine::PrescriptionStatus, types::RuleEvalContext};
use crate::{policy::HumanApprovalCard, scrubber::scrub_outbound};

/// Owned outcome produced by [`issue_tier2_card`].
pub(super) struct IssueTier2CardOutcome {
    pub status: PrescriptionStatus,
    pub blocked_card: Option<HumanApprovalCard>,
    pub approval_card_id: Option<String>,
    pub dossier: Option<Tier2EvidenceDossier>,
    pub audit_seq: Option<u64>,
    pub suppressed_by_maintenance: bool,
}

pub(super) fn build_evidence_summary(ctx: &RuleEvalContext<'_>) -> String {
    let scrubbed_summary = scrub_outbound(&ctx.alert.summary).sanitized;
    format!(
        "rule={} title={} subject={} severity={} p99_ms={} degraded_nodes={} offline_nodes={} sub_quorum={} summary={}",
        ctx.rule.rule_id,
        ctx.rule.title,
        ctx.features.subject,
        ctx.features.severity,
        ctx.features.p99_latency_ms,
        ctx.features.degraded_nodes,
        ctx.features.offline_nodes,
        ctx.features.sub_quorum_groups,
        scrubbed_summary
    )
}
