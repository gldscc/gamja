//! Post-action Tier-1 verification, compensatory rollback, and formatting helpers.

use super::{
    engine::{PrescriptionStatus, VerificationCheck, VerificationOutcome},
    features::ClusterFeatureVector,
    rules::DecisionRule,
};
use crate::{
    audit::AuditLog,
    coalescer::AlertEvent,
    playbooks::ClusterBackend,
    policy::{
        ActionTier, MAX_REBALANCE_MBPS, MAX_SCRUB_IOPS, MIN_REBALANCE_MBPS, MIN_SCRUB_IOPS,
        Tier1Action, Tier2Action,
    },
    scrubber::scrub_outbound,
};

pub(super) async fn verify_and_maybe_rollback(
    backend: &dyn ClusterBackend,
    action: &Tier1Action,
    rollback: Option<&Tier1Action>,
    pre_features: &ClusterFeatureVector,
    audit: &mut AuditLog,
    actor: &str,
    now_ms: u64,
) -> (PrescriptionStatus, VerificationOutcome, u64) {
    let check_res = backend.verify_tier1(action, pre_features).await;
    let failure_reason = match check_res {
        Ok(VerificationCheck {
            passed: true,
            reason,
        }) => {
            let seq = audit
                .append(
                    now_ms,
                    actor,
                    ActionTier::Tier0ReadOnly,
                    format!("verify:{}", action.name()),
                    "verified_passed",
                )
                .seq;
            return (
                PrescriptionStatus::Executed,
                VerificationOutcome::Passed { detail: reason },
                seq,
            );
        }
        Ok(VerificationCheck {
            passed: false,
            reason,
        }) => reason,
        Err(err) => format!("post-action verification error: {err}"),
    };

    match backend
        .execute_rollback(action, rollback, &failure_reason)
        .await
    {
        Ok(_) => {
            let seq = audit
                .append(
                    now_ms,
                    actor,
                    ActionTier::Tier1SafeAutonomous,
                    format!("rollback:{}", action.name()),
                    "rolled_back",
                )
                .seq;
            (
                PrescriptionStatus::RolledBack,
                VerificationOutcome::RolledBack {
                    reason: failure_reason,
                },
                seq,
            )
        }
        Err(rb_err) => {
            let seq = audit
                .append(
                    now_ms,
                    actor,
                    ActionTier::Tier1SafeAutonomous,
                    format!("rollback:{}", action.name()),
                    "rollback_failed",
                )
                .seq;
            (
                PrescriptionStatus::Failed,
                VerificationOutcome::RollbackFailed {
                    reason: failure_reason,
                    rollback_error: rb_err,
                },
                seq,
            )
        }
    }
}

/// Evaluate post-action Tier-0 health & metrics JSON snapshots against `pre_features` for regressions.
pub fn verify_post_action_snapshot(
    pre: &ClusterFeatureVector,
    health: &serde_json::Value,
    metrics: &serde_json::Value,
) -> VerificationCheck {
    for val in [health, metrics] {
        if val
            .get("regressed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("post-action telemetry reported regression")
                .to_owned();
            return VerificationCheck {
                passed: false,
                reason,
            };
        }
        if val.get("verification_passed").and_then(|v| v.as_bool()) == Some(false) {
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("post-action verification_passed=false")
                .to_owned();
            return VerificationCheck {
                passed: false,
                reason,
            };
        }
    }

    let mut post = ClusterFeatureVector::default();
    post.merge_json(health);
    post.merge_json(metrics);

    if post.offline_nodes > pre.offline_nodes {
        return VerificationCheck {
            passed: false,
            reason: format!(
                "offline_nodes regressed from {} to {}",
                pre.offline_nodes, post.offline_nodes
            ),
        };
    }
    if post.sub_quorum_groups > pre.sub_quorum_groups {
        return VerificationCheck {
            passed: false,
            reason: format!(
                "sub_quorum_groups regressed from {} to {}",
                pre.sub_quorum_groups, post.sub_quorum_groups
            ),
        };
    }
    if post.degraded_nodes > pre.degraded_nodes {
        return VerificationCheck {
            passed: false,
            reason: format!(
                "degraded_nodes regressed from {} to {}",
                pre.degraded_nodes, post.degraded_nodes
            ),
        };
    }
    if pre.p99_latency_ms > 0 && post.p99_latency_ms > (pre.p99_latency_ms.saturating_mul(3) / 2) {
        return VerificationCheck {
            passed: false,
            reason: format!(
                "p99_latency_ms regressed from {}ms to {}ms",
                pre.p99_latency_ms, post.p99_latency_ms
            ),
        };
    }

    VerificationCheck {
        passed: true,
        reason: "post-action telemetry verified without regression".to_owned(),
    }
}

pub(super) fn default_compensatory_rollback(action: &Tier1Action) -> Option<Tier1Action> {
    match action {
        Tier1Action::AdjustScrubIops { node_id, .. } => Some(Tier1Action::AdjustScrubIops {
            node_id: node_id.clone(),
            iops_limit: 1_000_u32.clamp(MIN_SCRUB_IOPS, MAX_SCRUB_IOPS),
        }),
        Tier1Action::SetRebalanceThrottle { target, .. } => {
            Some(Tier1Action::SetRebalanceThrottle {
                target: target.clone(),
                mbps: 200_u32.clamp(MIN_REBALANCE_MBPS, MAX_REBALANCE_MBPS),
            })
        }
        Tier1Action::PromoteHealthyStandby { .. }
        | Tier1Action::AcknowledgeResolvedAlert { .. } => None,
    }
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
