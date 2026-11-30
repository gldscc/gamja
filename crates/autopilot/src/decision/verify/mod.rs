//! Post-action Tier-1 verification, compensatory rollback, and formatting helpers.

mod execute;
mod rollback;

pub(super) use execute::{dispatch_tier1_backend, execute_tier1_and_tier2, issue_tier2_card};
pub use rollback::verify_post_action_snapshot;
pub(super) use rollback::{default_compensatory_rollback, verify_and_maybe_rollback};

use super::{
    dossier::Tier2EvidenceDossier,
    engine::{PrescriptionStatus, VerificationOutcome},
    features::ClusterFeatureVector,
    rules::DecisionRule,
};
use crate::{
    audit::AuditLog,
    coalescer::{AlertEvent, MaintenanceConflictGuard},
    playbooks::{ClusterBackend, EvidenceBundle},
    policy::{HumanApprovalCard, Tier1Action, Tier2Action},
    scrubber::scrub_outbound,
};

/// Execution inputs and mutable collaborators for [`issue_tier2_card`].
pub(super) struct IssueTier2CardRequest<'a> {
    pub t2: &'a Tier2Action,
    pub rule: &'a DecisionRule,
    pub alert: &'a AlertEvent,
    pub incident_id: &'a str,
    pub features: &'a ClusterFeatureVector,
    pub evidence: Option<&'a EvidenceBundle>,
    pub maintenance: &'a MaintenanceConflictGuard,
    pub backend: &'a dyn ClusterBackend,
    pub audit: &'a mut AuditLog,
    pub actor: &'a str,
    pub now_ms: u64,
    pub cards: &'a mut Vec<HumanApprovalCard>,
    pub next_card_seq: &'a mut u64,
}

/// Owned outcome produced by [`issue_tier2_card`].
pub(super) struct IssueTier2CardOutcome {
    pub status: PrescriptionStatus,
    pub blocked_card: Option<HumanApprovalCard>,
    pub approval_card_id: Option<String>,
    pub dossier: Option<Tier2EvidenceDossier>,
    pub audit_seq: Option<u64>,
}

/// Execution inputs and mutable collaborators for [`execute_tier1_and_tier2`].
pub(super) struct TierExecutionRequest<'a> {
    pub tier1_templates: &'a [super::rules::Tier1Template],
    pub tier2_template: &'a super::rules::Tier2Template,
    pub verify_after_exec: bool,
    pub rule: &'a DecisionRule,
    pub alert: &'a AlertEvent,
    pub incident_id: &'a str,
    pub features: &'a ClusterFeatureVector,
    pub evidence: Option<&'a EvidenceBundle>,
    pub maintenance: &'a MaintenanceConflictGuard,
    pub maintenance_active: bool,
    pub backend: &'a dyn ClusterBackend,
    pub audit: &'a mut AuditLog,
    pub actor: &'a str,
    pub now_ms: u64,
    pub cards: &'a mut Vec<HumanApprovalCard>,
    pub next_card_seq: &'a mut u64,
}

/// Owned result produced by [`execute_tier1_and_tier2`].
pub struct TierExecutionOutcome {
    pub recommended_action: String,
    pub rollback_hint: String,
    pub status: PrescriptionStatus,
    pub executed_tier1: Vec<String>,
    pub blocked_cards: Vec<HumanApprovalCard>,
    pub approval_card_id: Option<String>,
    pub dossier: Option<Tier2EvidenceDossier>,
    pub verification: Option<VerificationOutcome>,
    pub audit_seq: Option<u64>,
}

pub(super) fn tier1_args_json(action: &Tier1Action) -> serde_json::Value {
    match action {
        Tier1Action::AdjustScrubIops {
            node_id,
            iops_limit,
        } => serde_json::json!({ "node_id": node_id, "iops_limit": iops_limit }),
        Tier1Action::SetRebalanceThrottle { target, mbps } => {
            serde_json::json!({ "target": target, "mbps": mbps })
        }
        Tier1Action::PromoteHealthyStandby {
            group_id,
            standby_replica_id,
        } => {
            serde_json::json!({ "group_id": group_id, "standby_replica_id": standby_replica_id })
        }
        Tier1Action::AcknowledgeResolvedAlert {
            incident_id,
            reason,
        } => serde_json::json!({ "incident_id": incident_id, "reason": reason }),
        Tier1Action::SealWormSnapshot {
            scope,
            snapshot_id,
            base_generation,
            retain_secs,
            principal_id,
            reason,
        } => serde_json::json!({
            "scope": scope,
            "snapshot_id": snapshot_id,
            "base_generation": base_generation,
            "retain_secs": retain_secs,
            "principal_id": principal_id,
            "reason": reason
        }),
        Tier1Action::QuarantinePrincipal {
            principal_id,
            incident_id,
            worm_lock_id,
            reason,
        } => serde_json::json!({
            "principal_id": principal_id,
            "incident_id": incident_id,
            "worm_lock_id": worm_lock_id,
            "reason": reason
        }),
    }
}

pub(super) fn tier2_args_json(action: &Tier2Action) -> serde_json::Value {
    match action {
        Tier2Action::DecommissionNode { node_id, reason } => {
            serde_json::json!({ "node_id": node_id, "reason": reason })
        }
        Tier2Action::ForceFailover {
            group_id,
            target_replica_id,
            reason,
        } => serde_json::json!({
            "group_id": group_id,
            "target_replica_id": target_replica_id,
            "reason": reason
        }),
        Tier2Action::DeleteBucketOrVolume { target, reason } => {
            serde_json::json!({ "target": target, "reason": reason })
        }
        Tier2Action::ChangeErasurePolicy {
            target,
            policy,
            reason,
        } => serde_json::json!({ "target": target, "policy": policy, "reason": reason }),
        Tier2Action::DrainRack { rack_id, reason } => {
            serde_json::json!({ "rack_id": rack_id, "reason": reason })
        }
        Tier2Action::UpgradeCommit {
            target_version,
            reason,
        } => serde_json::json!({ "target_version": target_version, "reason": reason }),
        Tier2Action::RestoreWormSnapshot {
            lock_id,
            target_scope,
            target_generation,
            reason,
        } => serde_json::json!({
            "lock_id": lock_id,
            "target_scope": target_scope,
            "target_generation": target_generation,
            "reason": reason
        }),
        Tier2Action::UnrecognizedAction { raw_args, .. } => raw_args.clone(),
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

pub(super) fn build_evidence_summary(
    alert: &AlertEvent,
    rule: &DecisionRule,
    features: &ClusterFeatureVector,
) -> String {
    let scrubbed_summary = scrub_outbound(&alert.summary).sanitized;
    format!(
        "rule={} title={} subject={} severity={} p99_ms={} degraded_nodes={} offline_nodes={} sub_quorum={} summary={}",
        rule.rule_id,
        rule.title,
        features.subject,
        features.severity,
        features.p99_latency_ms,
        features.degraded_nodes,
        features.offline_nodes,
        features.sub_quorum_groups,
        scrubbed_summary
    )
}
