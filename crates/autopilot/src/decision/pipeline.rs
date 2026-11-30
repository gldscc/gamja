//! Tier-1, Tier-2, combined, and advisory rule evaluation pipeline.

use super::{
    features::ClusterFeatureVector,
    rules::{DecisionRule, RuleActionSpec, Tier1Template, Tier2Template},
    types::{PrescriptionStatus, RuleExecOutcome, VerificationOutcome},
    verify::{
        IssueTier2CardRequest, TierExecutionRequest, default_compensatory_rollback,
        dispatch_tier1_backend, execute_tier1_and_tier2, format_tier1_action, format_tier2_action,
        issue_tier2_card, tier1_args_json, verify_and_maybe_rollback,
    },
};
use crate::{
    audit::AuditLog,
    coalescer::{AlertEvent, MaintenanceConflictGuard},
    playbooks::{ClusterBackend, EvidenceBundle},
    policy::{ActionTier, HumanApprovalCard, PolicyDecision, PolicyGate},
};

pub(super) const NATIVE_DECISION_ACTOR: &str = "native-decision-engine";

pub(super) struct MatchedRuleEvalContext<'a> {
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

pub(super) async fn evaluate_matched_rule(ctx: MatchedRuleEvalContext<'_>) -> RuleExecOutcome {
    match &ctx.rule.action {
        RuleActionSpec::Tier1 {
            action,
            rollback_action,
            verify_after_exec,
        } => {
            evaluate_tier1_rule(Tier1RuleArgs {
                action,
                rollback_action: rollback_action.as_ref(),
                verify_after_exec: *verify_after_exec,
                rule_rollback_hint: &ctx.rule.rollback_hint,
                incident_id: ctx.incident_id,
                features: ctx.features,
                maintenance_active: ctx.maintenance_active,
                backend: ctx.backend,
                audit: ctx.audit,
                actor: ctx.actor,
                now_ms: ctx.now_ms,
            })
            .await
        }
        RuleActionSpec::Tier2 { action } => {
            evaluate_tier2_rule(Tier2RuleArgs {
                action,
                rule: ctx.rule,
                alert: ctx.alert,
                incident_id: ctx.incident_id,
                features: ctx.features,
                evidence: ctx.evidence,
                maintenance: ctx.maintenance,
                maintenance_active: ctx.maintenance_active,
                backend: ctx.backend,
                audit: ctx.audit,
                actor: ctx.actor,
                now_ms: ctx.now_ms,
                cards: ctx.cards,
                next_card_seq: ctx.next_card_seq,
            })
            .await
        }
        RuleActionSpec::Tier1AndTier2 {
            tier1_actions,
            tier2_action,
            verify_after_exec,
        } => {
            let tier_outcome = execute_tier1_and_tier2(TierExecutionRequest {
                tier1_templates: tier1_actions,
                tier2_template: tier2_action,
                verify_after_exec: *verify_after_exec,
                rule: ctx.rule,
                alert: ctx.alert,
                incident_id: ctx.incident_id,
                features: ctx.features,
                evidence: ctx.evidence,
                maintenance: ctx.maintenance,
                maintenance_active: ctx.maintenance_active,
                backend: ctx.backend,
                audit: ctx.audit,
                actor: ctx.actor,
                now_ms: ctx.now_ms,
                cards: ctx.cards,
                next_card_seq: ctx.next_card_seq,
            })
            .await;
            RuleExecOutcome {
                recommended_action: tier_outcome.recommended_action,
                rollback_hint: tier_outcome.rollback_hint,
                status: tier_outcome.status,
                executed_tier1: tier_outcome.executed_tier1,
                blocked_cards: tier_outcome.blocked_cards,
                approval_card_id: tier_outcome.approval_card_id,
                dossier: tier_outcome.dossier,
                verification: tier_outcome
                    .verification
                    .or(Some(VerificationOutcome::NotRequired)),
                audit_seq: tier_outcome.audit_seq,
                suppressed_by_maintenance: false,
            }
        }
        RuleActionSpec::Advisory { recommendation } => {
            evaluate_advisory_rule(ctx.rule, recommendation, ctx.audit, ctx.actor, ctx.now_ms)
        }
    }
}

fn evaluate_advisory_rule(
    rule: &DecisionRule,
    recommendation: &str,
    audit: &mut AuditLog,
    actor: &str,
    now_ms: u64,
) -> RuleExecOutcome {
    let seq = audit
        .append(
            now_ms,
            actor,
            ActionTier::Tier0ReadOnly,
            format!("advisory:{}", rule.rule_id),
            "advisory_recorded",
        )
        .seq;
    let rollback_hint = if !rule.rollback_hint.is_empty() {
        rule.rollback_hint.clone()
    } else {
        "Read-only advisory; no cluster mutation executed".to_owned()
    };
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

struct Tier1RuleArgs<'a> {
    action: &'a Tier1Template,
    rollback_action: Option<&'a Tier1Template>,
    verify_after_exec: bool,
    rule_rollback_hint: &'a str,
    incident_id: &'a str,
    features: &'a ClusterFeatureVector,
    maintenance_active: bool,
    backend: &'a dyn ClusterBackend,
    audit: &'a mut AuditLog,
    actor: &'a str,
    now_ms: u64,
}

struct Tier2RuleArgs<'a> {
    action: &'a Tier2Template,
    rule: &'a DecisionRule,
    alert: &'a AlertEvent,
    incident_id: &'a str,
    features: &'a ClusterFeatureVector,
    evidence: Option<&'a EvidenceBundle>,
    maintenance: &'a MaintenanceConflictGuard,
    maintenance_active: bool,
    backend: &'a dyn ClusterBackend,
    audit: &'a mut AuditLog,
    actor: &'a str,
    now_ms: u64,
    cards: &'a mut Vec<HumanApprovalCard>,
    next_card_seq: &'a mut u64,
}

async fn evaluate_tier1_rule(args: Tier1RuleArgs<'_>) -> RuleExecOutcome {
    let t1 = args.action.materialize(args.features, args.incident_id);
    let rb = args
        .rollback_action
        .map(|tpl| tpl.materialize(args.features, args.incident_id))
        .or_else(|| default_compensatory_rollback(&t1));
    let recommended_action = format_tier1_action(&t1);
    let rollback_hint = if !args.rule_rollback_hint.is_empty() {
        args.rule_rollback_hint.to_owned()
    } else {
        rb.as_ref()
            .map(format_tier1_action)
            .unwrap_or_else(|| "No compensatory action".to_owned())
    };
    let json_args = tier1_args_json(&t1);
    let mut executed_tier1 = Vec::new();
    let mut verification = Some(VerificationOutcome::NotRequired);
    let mut suppressed_by_maintenance = false;
    let mut audit_seq = None;

    let status = match PolicyGate::evaluate(t1.name(), &json_args, args.maintenance_active) {
        PolicyDecision::ExecuteTier1(gated) => {
            match dispatch_tier1_backend(args.backend, &gated).await {
                Ok(_) => {
                    executed_tier1.push(gated.name().to_owned());
                    let seq = args
                        .audit
                        .append(
                            args.now_ms,
                            args.actor,
                            ActionTier::Tier1SafeAutonomous,
                            gated.name(),
                            "executed",
                        )
                        .seq;
                    if args.verify_after_exec {
                        let (st, ver, ver_seq) = verify_and_maybe_rollback(
                            args.backend,
                            &gated,
                            rb.as_ref(),
                            args.features,
                            args.audit,
                            args.actor,
                            args.now_ms,
                        )
                        .await;
                        verification = Some(ver);
                        audit_seq = Some(ver_seq);
                        st
                    } else {
                        audit_seq = Some(seq);
                        PrescriptionStatus::Executed
                    }
                }
                Err(_) => {
                    audit_seq = Some(
                        args.audit
                            .append(
                                args.now_ms,
                                args.actor,
                                ActionTier::Tier1SafeAutonomous,
                                gated.name(),
                                "backend_error",
                            )
                            .seq,
                    );
                    PrescriptionStatus::Failed
                }
            }
        }
        PolicyDecision::SuppressedByMaintenance { action_name, .. } => {
            suppressed_by_maintenance = true;
            audit_seq = Some(
                args.audit
                    .append(
                        args.now_ms,
                        args.actor,
                        ActionTier::Tier1SafeAutonomous,
                        action_name,
                        "suppressed_maintenance",
                    )
                    .seq,
            );
            PrescriptionStatus::SuppressedByMaintenance
        }
        PolicyDecision::DeniedBounds { action_name, .. } => {
            audit_seq = Some(
                args.audit
                    .append(
                        args.now_ms,
                        args.actor,
                        ActionTier::Tier1SafeAutonomous,
                        action_name,
                        "denied_bounds",
                    )
                    .seq,
            );
            PrescriptionStatus::DeniedByPolicy
        }
        PolicyDecision::ForbiddenDataRead { tool_name, .. } => {
            audit_seq = Some(
                args.audit
                    .append(
                        args.now_ms,
                        args.actor,
                        ActionTier::Tier0ReadOnly,
                        tool_name,
                        "rejected_forbidden_tool",
                    )
                    .seq,
            );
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

async fn evaluate_tier2_rule(args: Tier2RuleArgs<'_>) -> RuleExecOutcome {
    let t2 = args.action.materialize(args.features);
    let recommended_action = format_tier2_action(&t2);
    let rollback_hint = if !args.rule.rollback_hint.is_empty() {
        args.rule.rollback_hint.clone()
    } else {
        t2.rollback_hint()
    };
    if args.maintenance_active {
        let seq = args
            .audit
            .append(
                args.now_ms,
                args.actor,
                ActionTier::Tier2HumanApprovalRequired,
                t2.name(),
                "suppressed_maintenance",
            )
            .seq;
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

    let card_outcome = issue_tier2_card(IssueTier2CardRequest {
        t2: &t2,
        rule: args.rule,
        alert: args.alert,
        incident_id: args.incident_id,
        features: args.features,
        evidence: args.evidence,
        maintenance: args.maintenance,
        backend: args.backend,
        audit: args.audit,
        actor: args.actor,
        now_ms: args.now_ms,
        cards: args.cards,
        next_card_seq: args.next_card_seq,
    })
    .await;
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
