//! Post-action Tier-1 verification, compensatory rollback, and formatting helpers.

use super::{
    dossier::{DossierAssembleInput, Tier2EvidenceDossier},
    engine::{PrescriptionStatus, VerificationCheck, VerificationOutcome},
    features::ClusterFeatureVector,
    rules::DecisionRule,
};
use crate::{
    audit::AuditLog,
    coalescer::{AlertEvent, MaintenanceConflictGuard},
    playbooks::{ClusterBackend, EvidenceBundle},
    policy::{
        ActionTier, ApprovalCardStatus, HumanApprovalCard, MAX_REBALANCE_MBPS, MAX_SCRUB_IOPS,
        MIN_REBALANCE_MBPS, MIN_SCRUB_IOPS, PolicyDecision, PolicyGate, Tier1Action, Tier2Action,
    },
    scrubber::scrub_outbound,
};

pub(super) async fn dispatch_tier1_backend(
    backend: &dyn ClusterBackend,
    action: &Tier1Action,
) -> Result<serde_json::Value, String> {
    match action {
        Tier1Action::SealWormSnapshot { .. } => backend.seal_worm_snapshot(action).await,
        Tier1Action::QuarantinePrincipal { .. } => backend.quarantine_principal(action).await,
        _ => backend.execute_tier1(action).await,
    }
}

/// Inputs and mutable state for [`issue_tier2_card`].
pub(super) struct IssueTier2CardContext<'a> {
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
    pub blocked_cards: &'a mut Vec<HumanApprovalCard>,
    pub next_card_seq: &'a mut u64,
    pub approval_card_id: &'a mut Option<String>,
    pub dossier_out: &'a mut Option<Tier2EvidenceDossier>,
    pub audit_seq: &'a mut u64,
}

/// Inputs and mutable state for [`execute_tier1_and_tier2`].
pub(super) struct Tier1AndTier2Context<'a> {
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
    pub executed_tier1: &'a mut Vec<String>,
    pub cards: &'a mut Vec<HumanApprovalCard>,
    pub blocked_cards: &'a mut Vec<HumanApprovalCard>,
    pub next_card_seq: &'a mut u64,
    pub approval_card_id: &'a mut Option<String>,
    pub dossier_out: &'a mut Option<Tier2EvidenceDossier>,
    pub verification: &'a mut Option<VerificationOutcome>,
    pub audit_seq: &'a mut u64,
}

pub(super) async fn issue_tier2_card(ctx: IssueTier2CardContext<'_>) -> PrescriptionStatus {
    let t2_args = tier2_args_json(ctx.t2);
    match PolicyGate::evaluate(ctx.t2.name(), &t2_args, false) {
        PolicyDecision::RequiresHumanApproval {
            action: gated,
            blast_radius,
            rollback_hint: policy_rb,
        } => {
            let dossier = Tier2EvidenceDossier::assemble(DossierAssembleInput {
                alert: ctx.alert,
                action: &gated,
                blast_radius: &blast_radius,
                rollback_plan: &policy_rb,
                features: ctx.features,
                evidence: ctx.evidence,
                maintenance: ctx.maintenance,
                backend: ctx.backend,
            })
            .await;
            let card_id = format!("card-{:06}", *ctx.next_card_seq);
            *ctx.next_card_seq += 1;
            let action_name = gated.name().to_owned();
            let card = HumanApprovalCard {
                card_id: card_id.clone(),
                incident_id: Some(ctx.incident_id.to_owned()),
                action: gated,
                action_name: action_name.clone(),
                blast_radius,
                rollback_hint: policy_rb,
                evidence_summary: build_evidence_summary(ctx.alert, ctx.rule, ctx.features),
                status: ApprovalCardStatus::Pending,
                created_at_ms: ctx.now_ms,
                decided_at_ms: None,
                decided_by: None,
                decision_reason: None,
                dossier: Some(dossier.clone()),
                ai_review: None,
            };
            ctx.cards.push(card.clone());
            ctx.blocked_cards.push(card);
            *ctx.approval_card_id = Some(card_id);
            *ctx.dossier_out = Some(dossier);
            *ctx.audit_seq = ctx
                .audit
                .append(
                    ctx.now_ms,
                    ctx.actor,
                    ActionTier::Tier2HumanApprovalRequired,
                    action_name,
                    "blocked_requires_human_approval",
                )
                .seq;
            PrescriptionStatus::PendingApproval
        }
        PolicyDecision::ForbiddenDataRead { tool_name, .. } => {
            *ctx.audit_seq = ctx
                .audit
                .append(
                    ctx.now_ms,
                    ctx.actor,
                    ActionTier::Tier0ReadOnly,
                    tool_name,
                    "rejected_forbidden_tool",
                )
                .seq;
            PrescriptionStatus::DeniedByPolicy
        }
        _ => PrescriptionStatus::DeniedByPolicy,
    }
}

pub(super) async fn execute_tier1_and_tier2(
    ctx: Tier1AndTier2Context<'_>,
) -> (String, String, PrescriptionStatus) {
    let mut sealed_lock_id: Option<String> = None;
    let mut all_t1_ok = true;
    let mut rec_parts = Vec::new();

    for tpl in ctx.tier1_templates {
        let mut t1 = tpl.materialize(ctx.features, ctx.incident_id);
        if let Tier1Action::QuarantinePrincipal { worm_lock_id, .. } = &mut t1
            && let Some(lock_id) = &sealed_lock_id
        {
            *worm_lock_id = Some(lock_id.clone());
        }
        rec_parts.push(format_tier1_action(&t1));
        let args = tier1_args_json(&t1);
        match PolicyGate::evaluate(t1.name(), &args, ctx.maintenance_active) {
            PolicyDecision::ExecuteTier1(gated) => {
                match dispatch_tier1_backend(ctx.backend, &gated).await {
                    Ok(val) => {
                        if let Tier1Action::SealWormSnapshot { .. } = &gated {
                            sealed_lock_id = val
                                .get("lock_id")
                                .and_then(|v| v.as_str())
                                .map(str::to_owned)
                                .or_else(|| Some(format!("worm-{}", ctx.incident_id)));
                        }
                        ctx.executed_tier1.push(gated.name().to_owned());
                        *ctx.audit_seq = ctx
                            .audit
                            .append(
                                ctx.now_ms,
                                ctx.actor,
                                ActionTier::Tier1SafeAutonomous,
                                gated.name(),
                                "executed",
                            )
                            .seq;
                        if ctx.verify_after_exec {
                            let rb = default_compensatory_rollback(&gated);
                            let (st, ver, seq) = verify_and_maybe_rollback(
                                ctx.backend,
                                &gated,
                                rb.as_ref(),
                                ctx.features,
                                ctx.audit,
                                ctx.actor,
                                ctx.now_ms,
                            )
                            .await;
                            *ctx.verification = Some(ver);
                            *ctx.audit_seq = seq;
                            if st != PrescriptionStatus::Executed {
                                all_t1_ok = false;
                            }
                        }
                    }
                    Err(_) => {
                        all_t1_ok = false;
                        *ctx.audit_seq = ctx
                            .audit
                            .append(
                                ctx.now_ms,
                                ctx.actor,
                                ActionTier::Tier1SafeAutonomous,
                                gated.name(),
                                "backend_error",
                            )
                            .seq;
                    }
                }
            }
            PolicyDecision::DeniedBounds { action_name, .. } => {
                all_t1_ok = false;
                *ctx.audit_seq = ctx
                    .audit
                    .append(
                        ctx.now_ms,
                        ctx.actor,
                        ActionTier::Tier1SafeAutonomous,
                        action_name,
                        "denied_bounds",
                    )
                    .seq;
            }
            _ => {
                all_t1_ok = false;
            }
        }
    }

    let mut t2 = ctx.tier2_template.materialize(ctx.features);
    if let Tier2Action::RestoreWormSnapshot { lock_id, .. } = &mut t2 {
        *lock_id = sealed_lock_id.unwrap_or_else(|| format!("worm-{}", ctx.incident_id));
    }
    rec_parts.push(format_tier2_action(&t2));
    let rb_hint = if !ctx.rule.rollback_hint.is_empty() {
        ctx.rule.rollback_hint.clone()
    } else {
        t2.rollback_hint()
    };

    let card_status = issue_tier2_card(IssueTier2CardContext {
        t2: &t2,
        rule: ctx.rule,
        alert: ctx.alert,
        incident_id: ctx.incident_id,
        features: ctx.features,
        evidence: ctx.evidence,
        maintenance: ctx.maintenance,
        backend: ctx.backend,
        audit: ctx.audit,
        actor: ctx.actor,
        now_ms: ctx.now_ms,
        cards: ctx.cards,
        blocked_cards: ctx.blocked_cards,
        next_card_seq: ctx.next_card_seq,
        approval_card_id: ctx.approval_card_id,
        dossier_out: ctx.dossier_out,
        audit_seq: ctx.audit_seq,
    })
    .await;
    let final_status = match card_status {
        PrescriptionStatus::PendingApproval if !all_t1_ok => PrescriptionStatus::Failed,
        other => other,
    };

    (rec_parts.join(" + "), rb_hint, final_status)
}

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
        | Tier1Action::AcknowledgeResolvedAlert { .. }
        | Tier1Action::SealWormSnapshot { .. }
        | Tier1Action::QuarantinePrincipal { .. } => None,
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
