//! Post-action Tier-1 verification, compensatory rollback, and formatting helpers.

mod execute;
mod rollback;

pub(super) use execute::{dispatch_tier1_backend, execute_tier1_and_tier2, issue_tier2_card};
pub use rollback::verify_post_action_snapshot;
pub(super) use rollback::{default_compensatory_rollback, verify_and_maybe_rollback};

use super::{dossier::Tier2EvidenceDossier, engine::PrescriptionStatus, types::RuleEvalContext};
use crate::{
    policy::{HumanApprovalCard, Tier1Action, Tier2Action},
    scrubber::scrub_outbound,
};
use serde::Serialize;

/// Owned outcome produced by [`issue_tier2_card`].
pub(super) struct IssueTier2CardOutcome {
    pub status: PrescriptionStatus,
    pub blocked_card: Option<HumanApprovalCard>,
    pub approval_card_id: Option<String>,
    pub dossier: Option<Tier2EvidenceDossier>,
    pub audit_seq: Option<u64>,
}

fn extract_enum_payload_json(value: &impl Serialize) -> serde_json::Value {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::Object(map)) => map
            .into_values()
            .next()
            .unwrap_or_else(|| serde_json::json!({})),
        _ => serde_json::json!({}),
    }
}

pub(super) fn tier1_args_json(action: &Tier1Action) -> serde_json::Value {
    extract_enum_payload_json(action)
}

pub(super) fn tier2_args_json(action: &Tier2Action) -> serde_json::Value {
    match action {
        Tier2Action::UnrecognizedAction { raw_args, .. } => raw_args.clone(),
        other => extract_enum_payload_json(other),
    }
}

pub(super) fn format_tier1_action(action: &Tier1Action) -> String {
    match action {
        Tier1Action::AdjustScrubIops {
            node_id,
            iops_limit,
        } => format!("AdjustScrubIops(node={node_id}, iops_limit={iops_limit})"),
        Tier1Action::SetRebalanceThrottle { target, mbps } => {
            format!("SetRebalanceThrottle(target={target}, mbps={mbps})")
        }
        Tier1Action::PromoteHealthyStandby {
            group_id,
            standby_replica_id,
        } => format!("PromoteHealthyStandby(group={group_id}, standby={standby_replica_id})"),
        Tier1Action::AcknowledgeResolvedAlert {
            incident_id,
            reason,
        } => format!("AcknowledgeResolvedAlert(incident={incident_id}, reason={reason})"),
        Tier1Action::SealWormSnapshot {
            scope,
            snapshot_id,
            base_generation,
            ..
        } => format!(
            "SealWormSnapshot(scope={scope}, snapshot={snapshot_id}, gen={base_generation})"
        ),
        Tier1Action::QuarantinePrincipal {
            principal_id,
            incident_id,
            ..
        } => format!("QuarantinePrincipal(principal={principal_id}, incident={incident_id})"),
    }
}

pub(super) fn format_tier2_action(action: &Tier2Action) -> String {
    match action {
        Tier2Action::DecommissionNode { node_id, .. } => {
            format!("DecommissionNode(node={node_id})")
        }
        Tier2Action::ForceFailover {
            group_id,
            target_replica_id,
            ..
        } => format!("ForceFailover(group={group_id}, target={target_replica_id})"),
        Tier2Action::DeleteBucketOrVolume { target, .. } => {
            format!("DeleteBucketOrVolume(target={target})")
        }
        Tier2Action::ChangeErasurePolicy { target, policy, .. } => {
            format!("ChangeErasurePolicy(target={target}, policy={policy})")
        }
        Tier2Action::DrainRack { rack_id, .. } => format!("DrainRack(rack={rack_id})"),
        Tier2Action::UpgradeCommit { target_version, .. } => {
            format!("UpgradeCommit(version={target_version})")
        }
        Tier2Action::RestoreWormSnapshot {
            lock_id,
            target_scope,
            target_generation,
            ..
        } => format!(
            "RestoreWormSnapshot(lock={lock_id}, scope={target_scope}, gen={target_generation})"
        ),
        Tier2Action::UnrecognizedAction { raw_name, .. } => raw_name.clone(),
    }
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
