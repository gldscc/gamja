//! Tier-1 backend dispatch, Tier-2 approval card issuance, and combined execution.

use super::{
    IssueTier2CardOutcome, IssueTier2CardRequest, TierExecutionOutcome, TierExecutionRequest,
    build_evidence_summary, default_compensatory_rollback, format_tier1_action,
    format_tier2_action, tier1_args_json, tier2_args_json, verify_and_maybe_rollback,
};
use crate::{
    decision::{
        dossier::{DossierAssembleInput, Tier2EvidenceDossier},
        engine::PrescriptionStatus,
    },
    playbooks::ClusterBackend,
    policy::{
        ActionTier, ApprovalCardStatus, HumanApprovalCard, PolicyDecision, PolicyGate, Tier1Action,
        Tier2Action,
    },
};

pub(in crate::decision) async fn dispatch_tier1_backend(
    backend: &dyn ClusterBackend,
    action: &Tier1Action,
) -> Result<serde_json::Value, String> {
    match action {
        Tier1Action::SealWormSnapshot { .. } => backend.seal_worm_snapshot(action).await,
        Tier1Action::QuarantinePrincipal { .. } => backend.quarantine_principal(action).await,
        _ => backend.execute_tier1(action).await,
    }
}

pub(in crate::decision) async fn issue_tier2_card(
    req: IssueTier2CardRequest<'_>,
) -> IssueTier2CardOutcome {
    let t2_args = tier2_args_json(req.t2);
    match PolicyGate::evaluate(req.t2.name(), &t2_args, false) {
        PolicyDecision::RequiresHumanApproval {
            action: gated,
            blast_radius,
            rollback_hint: policy_rb,
        } => {
            let dossier = Tier2EvidenceDossier::assemble(DossierAssembleInput {
                alert: req.alert,
                action: &gated,
                blast_radius: &blast_radius,
                rollback_plan: &policy_rb,
                features: req.features,
                evidence: req.evidence,
                maintenance: req.maintenance,
                backend: req.backend,
            })
            .await;
            let card_id = format!("card-{:06}", *req.next_card_seq);
            *req.next_card_seq += 1;
            let action_name = gated.name().to_owned();
            let card = HumanApprovalCard {
                card_id: card_id.clone(),
                incident_id: Some(req.incident_id.to_owned()),
                action: gated,
                action_name: action_name.clone(),
                blast_radius,
                rollback_hint: policy_rb,
                evidence_summary: build_evidence_summary(req.alert, req.rule, req.features),
                status: ApprovalCardStatus::Pending,
                created_at_ms: req.now_ms,
                decided_at_ms: None,
                decided_by: None,
                decision_reason: None,
                dossier: Some(dossier.clone()),
                ai_review: None,
            };
            req.cards.push(card.clone());
            let audit_seq = req
                .audit
                .append(
                    req.now_ms,
                    req.actor,
                    ActionTier::Tier2HumanApprovalRequired,
                    action_name,
                    "blocked_requires_human_approval",
                )
                .seq;
            IssueTier2CardOutcome {
                status: PrescriptionStatus::PendingApproval,
                blocked_card: Some(card),
                approval_card_id: Some(card_id),
                dossier: Some(dossier),
                audit_seq: Some(audit_seq),
            }
        }
        PolicyDecision::ForbiddenDataRead { tool_name, .. } => {
            let audit_seq = req
                .audit
                .append(
                    req.now_ms,
                    req.actor,
                    ActionTier::Tier0ReadOnly,
                    tool_name,
                    "rejected_forbidden_tool",
                )
                .seq;
            IssueTier2CardOutcome {
                status: PrescriptionStatus::DeniedByPolicy,
                blocked_card: None,
                approval_card_id: None,
                dossier: None,
                audit_seq: Some(audit_seq),
            }
        }
        _ => IssueTier2CardOutcome {
            status: PrescriptionStatus::DeniedByPolicy,
            blocked_card: None,
            approval_card_id: None,
            dossier: None,
            audit_seq: None,
        },
    }
}

pub(in crate::decision) async fn execute_tier1_and_tier2(
    req: TierExecutionRequest<'_>,
) -> TierExecutionOutcome {
    let mut sealed_lock_id: Option<String> = None;
    let mut all_t1_ok = true;
    let mut rec_parts = Vec::new();
    let mut executed_tier1 = Vec::new();
    let mut verification = None;
    let mut audit_seq = None;

    for tpl in req.tier1_templates {
        let mut t1 = tpl.materialize(req.features, req.incident_id);
        if let Tier1Action::QuarantinePrincipal { worm_lock_id, .. } = &mut t1
            && let Some(lock_id) = &sealed_lock_id
        {
            *worm_lock_id = Some(lock_id.clone());
        }
        rec_parts.push(format_tier1_action(&t1));
        let args = tier1_args_json(&t1);
        match PolicyGate::evaluate(t1.name(), &args, req.maintenance_active) {
            PolicyDecision::ExecuteTier1(gated) => {
                match dispatch_tier1_backend(req.backend, &gated).await {
                    Ok(val) => {
                        if let Tier1Action::SealWormSnapshot { .. } = &gated {
                            sealed_lock_id = val
                                .get("lock_id")
                                .and_then(|v| v.as_str())
                                .map(str::to_owned)
                                .or_else(|| Some(format!("worm-{}", req.incident_id)));
                        }
                        executed_tier1.push(gated.name().to_owned());
                        audit_seq = Some(
                            req.audit
                                .append(
                                    req.now_ms,
                                    req.actor,
                                    ActionTier::Tier1SafeAutonomous,
                                    gated.name(),
                                    "executed",
                                )
                                .seq,
                        );
                        if req.verify_after_exec {
                            let rb = default_compensatory_rollback(&gated);
                            let (st, ver, seq) = verify_and_maybe_rollback(
                                req.backend,
                                &gated,
                                rb.as_ref(),
                                req.features,
                                req.audit,
                                req.actor,
                                req.now_ms,
                            )
                            .await;
                            verification = Some(ver);
                            audit_seq = Some(seq);
                            if st != PrescriptionStatus::Executed {
                                all_t1_ok = false;
                            }
                        }
                    }
                    Err(_) => {
                        all_t1_ok = false;
                        audit_seq = Some(
                            req.audit
                                .append(
                                    req.now_ms,
                                    req.actor,
                                    ActionTier::Tier1SafeAutonomous,
                                    gated.name(),
                                    "backend_error",
                                )
                                .seq,
                        );
                    }
                }
            }
            PolicyDecision::DeniedBounds { action_name, .. } => {
                all_t1_ok = false;
                audit_seq = Some(
                    req.audit
                        .append(
                            req.now_ms,
                            req.actor,
                            ActionTier::Tier1SafeAutonomous,
                            action_name,
                            "denied_bounds",
                        )
                        .seq,
                );
            }
            _ => {
                all_t1_ok = false;
            }
        }
    }

    let mut t2 = req.tier2_template.materialize(req.features);
    if let Tier2Action::RestoreWormSnapshot { lock_id, .. } = &mut t2 {
        *lock_id = sealed_lock_id.unwrap_or_else(|| format!("worm-{}", req.incident_id));
    }
    rec_parts.push(format_tier2_action(&t2));
    let rollback_hint = if !req.rule.rollback_hint.is_empty() {
        req.rule.rollback_hint.clone()
    } else {
        t2.rollback_hint()
    };

    let card_outcome = issue_tier2_card(IssueTier2CardRequest {
        t2: &t2,
        rule: req.rule,
        alert: req.alert,
        incident_id: req.incident_id,
        features: req.features,
        evidence: req.evidence,
        maintenance: req.maintenance,
        backend: req.backend,
        audit: req.audit,
        actor: req.actor,
        now_ms: req.now_ms,
        cards: req.cards,
        next_card_seq: req.next_card_seq,
    })
    .await;

    if let Some(seq) = card_outcome.audit_seq {
        audit_seq = Some(seq);
    }
    let status = match card_outcome.status {
        PrescriptionStatus::PendingApproval if !all_t1_ok => PrescriptionStatus::Failed,
        other => other,
    };

    TierExecutionOutcome {
        recommended_action: rec_parts.join(" + "),
        rollback_hint,
        status,
        executed_tier1,
        blocked_cards: card_outcome.blocked_card.into_iter().collect(),
        approval_card_id: card_outcome.approval_card_id,
        dossier: card_outcome.dossier,
        verification,
        audit_seq,
    }
}
