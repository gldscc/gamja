//! Tier-1, Tier-2, combined, and advisory rule evaluation pipeline.

use super::{
    rules::{RuleActionSpec, Tier2Template},
    types::{PrescriptionStatus, RuleEvalContext, RuleExecOutcome, VerificationOutcome},
    verify::{
        default_compensatory_rollback, dispatch_tier1_backend, execute_tier1_and_tier2,
        format_tier1_action, format_tier2_action, issue_tier2_card, tier1_args_json,
        verify_and_maybe_rollback,
    },
};
use crate::policy::{ActionTier, PolicyDecision, PolicyGate, Tier1Action};

pub(super) const NATIVE_DECISION_ACTOR: &str = "native-decision-engine";

pub(super) async fn evaluate_matched_rule(mut ctx: RuleEvalContext<'_>) -> RuleExecOutcome {
    let rule_action = &ctx.rule.action;
    match rule_action {
        RuleActionSpec::Tier1 {
            action,
            rollback_action,
            verify_after_exec,
        } => {
            evaluate_tier1_rule(
                &mut ctx,
                action,
                rollback_action.as_ref(),
                *verify_after_exec,
            )
            .await
        }
        RuleActionSpec::Tier2 { action } => evaluate_tier2_rule(&mut ctx, action).await,
        RuleActionSpec::Tier1AndTier2 {
            tier1_actions,
            tier2_action,
            verify_after_exec,
        } => {
            execute_tier1_and_tier2(&mut ctx, tier1_actions, tier2_action, *verify_after_exec).await
        }
        RuleActionSpec::Advisory { recommendation } => {
            evaluate_advisory_rule(&mut ctx, recommendation)
        }
    }
}

fn evaluate_advisory_rule(ctx: &mut RuleEvalContext<'_>, recommendation: &str) -> RuleExecOutcome {
    let seq = ctx.append_audit(
        ActionTier::Tier0ReadOnly,
        format!("advisory:{}", ctx.rule.rule_id),
        "advisory_recorded",
    );
    let rollback_hint =
        ctx.rollback_hint_or(|| "Read-only advisory; no cluster mutation executed".to_owned());
    RuleExecOutcome {
        recommended_action: recommendation.to_owned(),
        rollback_hint,
        status: PrescriptionStatus::Advisory,
        executed_tier1: Vec::new(),
        blocked_cards: Vec::new(),
        approval_card_id: None,
        dossier: None,
        verification: Some(VerificationOutcome::NotRequired),
        audit_seq: Some(seq),
        suppressed_by_maintenance: false,
    }
}

async fn evaluate_tier1_rule(
    ctx: &mut RuleEvalContext<'_>,
    action: &Tier1Action<Option<String>>,
    rollback_action: Option<&Tier1Action<Option<String>>>,
    verify_after_exec: bool,
) -> RuleExecOutcome {
    let t1 = action.materialize(ctx.features, ctx.incident_id);
    let rb = rollback_action
        .map(|tpl| tpl.materialize(ctx.features, ctx.incident_id))
        .or_else(|| default_compensatory_rollback(&t1));
    let recommended_action = format_tier1_action(&t1);
    let rollback_hint = ctx.rollback_hint_or(|| {
        rb.as_ref()
            .map(format_tier1_action)
            .unwrap_or_else(|| "No compensatory action".to_owned())
    });
    let json_args = tier1_args_json(&t1);
    let mut executed_tier1 = Vec::new();
    let mut verification = Some(VerificationOutcome::NotRequired);
    let mut suppressed_by_maintenance = false;
    let mut audit_seq = None;

    let status = match PolicyGate::evaluate(t1.name(), &json_args, ctx.maintenance_active) {
        PolicyDecision::ExecuteTier1(gated) => {
            match dispatch_tier1_backend(ctx.backend, &gated).await {
                Ok(_) => {
                    executed_tier1.push(gated.name().to_owned());
                    let seq =
                        ctx.append_audit(ActionTier::Tier1SafeAutonomous, gated.name(), "executed");
                    if verify_after_exec {
                        let (st, ver, ver_seq) =
                            verify_and_maybe_rollback(ctx, &gated, rb.as_ref()).await;
                        verification = Some(ver);
                        audit_seq = Some(ver_seq);
                        st
                    } else {
                        audit_seq = Some(seq);
                        PrescriptionStatus::Executed
                    }
                }
                Err(_) => {
                    audit_seq = Some(ctx.append_audit(
                        ActionTier::Tier1SafeAutonomous,
                        gated.name(),
                        "backend_error",
                    ));
                    PrescriptionStatus::Failed
                }
            }
        }
        PolicyDecision::SuppressedByMaintenance { action_name, .. } => {
            suppressed_by_maintenance = true;
            audit_seq = Some(ctx.append_audit(
                ActionTier::Tier1SafeAutonomous,
                action_name,
                "suppressed_maintenance",
            ));
            PrescriptionStatus::SuppressedByMaintenance
        }
        PolicyDecision::DeniedBounds { action_name, .. } => {
            audit_seq = Some(ctx.append_audit(
                ActionTier::Tier1SafeAutonomous,
                action_name,
                "denied_bounds",
            ));
            PrescriptionStatus::DeniedByPolicy
        }
        PolicyDecision::ForbiddenDataRead { tool_name, .. } => {
            audit_seq = Some(ctx.append_audit(
                ActionTier::Tier0ReadOnly,
                tool_name,
                "rejected_forbidden_tool",
            ));
            PrescriptionStatus::DeniedByPolicy
        }
        PolicyDecision::ExecuteTier0(_) | PolicyDecision::RequiresHumanApproval { .. } => {
            PrescriptionStatus::DeniedByPolicy
        }
    };

    RuleExecOutcome {
        recommended_action,
        rollback_hint,
        status,
        executed_tier1,
        blocked_cards: Vec::new(),
        approval_card_id: None,
        dossier: None,
        verification,
        audit_seq,
        suppressed_by_maintenance,
    }
}

async fn evaluate_tier2_rule(
    ctx: &mut RuleEvalContext<'_>,
    action: &Tier2Template,
) -> RuleExecOutcome {
    let t2 = action.materialize(ctx.features);
    let recommended_action = format_tier2_action(&t2);
    let rollback_hint = ctx.rollback_hint_or(|| t2.rollback_hint());
    if ctx.maintenance_active {
        let seq = ctx.append_audit(
            ActionTier::Tier2HumanApprovalRequired,
            t2.name(),
            "suppressed_maintenance",
        );
        return RuleExecOutcome {
            recommended_action,
            rollback_hint,
            status: PrescriptionStatus::SuppressedByMaintenance,
            executed_tier1: Vec::new(),
            blocked_cards: Vec::new(),
            approval_card_id: None,
            dossier: None,
            verification: Some(VerificationOutcome::NotRequired),
            audit_seq: Some(seq),
            suppressed_by_maintenance: true,
        };
    }

    let card_outcome = issue_tier2_card(ctx, &t2).await;
    RuleExecOutcome {
        recommended_action,
        rollback_hint,
        status: card_outcome.status,
        executed_tier1: Vec::new(),
        blocked_cards: card_outcome.blocked_card.into_iter().collect(),
        approval_card_id: card_outcome.approval_card_id,
        dossier: card_outcome.dossier,
        verification: Some(VerificationOutcome::NotRequired),
        audit_seq: card_outcome.audit_seq,
        suppressed_by_maintenance: false,
    }
}
