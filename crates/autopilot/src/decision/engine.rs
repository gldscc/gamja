//! Plane 1: Event-Driven Pure-Rust Native Decision Engine (`0` background LLM calls).

use super::{
    dossier::Tier2EvidenceDossier,
    features::ClusterFeatureVector,
    review::Tier2AiReview,
    rules::{RuleActionSpec, RuleSet},
    verify::{
        IssueTier2CardRequest, TierExecutionRequest, default_compensatory_rollback,
        dispatch_tier1_backend, execute_tier1_and_tier2, format_tier1_action, format_tier2_action,
        issue_tier2_card, tier1_args_json, verify_and_maybe_rollback,
    },
};
use crate::{
    audit::AuditLog,
    coalescer::{
        AlertEvent, CoalesceDecision, IncidentCoalescer, MaintenanceConflictGuard, MaintenanceKind,
    },
    playbooks::{ClusterBackend, EvidenceBundle, PlaybookKind, collect_preflight_evidence},
    policy::{ActionTier, ApprovalCardStatus, HumanApprovalCard, PolicyDecision, PolicyGate},
    scrubber::scrub_outbound,
};
use serde::{Deserialize, Serialize};

const MAX_RETAINED_PRESCRIPTIONS: usize = 512;
const NATIVE_DECISION_ACTOR: &str = "native-decision-engine";

/// Lifecycle status of a [`DecisionPrescription`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrescriptionStatus {
    Executed,
    RolledBack,
    PendingApproval,
    Approved,
    Rejected,
    SuppressedByMaintenance,
    DeniedByPolicy,
    Advisory,
    Failed,
}

/// Result of a post-action Tier-1 verification check from [`ClusterBackend::verify_tier1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationCheck {
    pub passed: bool,
    pub reason: String,
}

/// Post-action verification and rollback status recorded on a [`DecisionPrescription`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum VerificationOutcome {
    NotRequired,
    Passed {
        detail: String,
    },
    RolledBack {
        reason: String,
    },
    RollbackFailed {
        reason: String,
        rollback_error: String,
    },
}

/// Deterministic remediation or diagnostic prescription produced by [`DecisionEngine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionPrescription {
    pub prescription_id: String,
    pub incident_id: String,
    pub rule_id: String,
    pub title: String,
    pub root_cause: String,
    pub confidence_pct: u8,
    pub tier: ActionTier,
    pub recommended_action: String,
    pub rollback_hint: String,
    pub status: PrescriptionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_card_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationOutcome>,
    pub audit_seq: u64,
    pub created_at_ms: u64,
    pub features: ClusterFeatureVector,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dossier: Option<Tier2EvidenceDossier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_review: Option<Tier2AiReview>,
}

/// Full result returned by [`DecisionEngine::evaluate_alert`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionEvalResult {
    pub prescription: DecisionPrescription,
    pub executed_tier1: Vec<String>,
    pub blocked_cards: Vec<HumanApprovalCard>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceBundle>,
    pub suppressed_by_maintenance: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_marker_id: Option<String>,
}

/// Outcome of processing an alert through coalescer + maintenance guard + decision engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoalescedDecisionOutcome {
    CoalescedDuplicate {
        incident_id: String,
        suppressed_duplicates: usize,
    },
    SuppressedByMaintenance {
        incident_id: String,
        marker_id: String,
        kind: MaintenanceKind,
        prescription: DecisionPrescription,
    },
    Evaluated {
        incident_id: String,
        eval: DecisionEvalResult,
    },
}

/// Inputs and mutable runtime state for [`DecisionEngine::process_with_coalescer`].
pub struct CoalescedDecisionContext<'a> {
    pub alert: &'a AlertEvent,
    pub coalescer: &'a mut IncidentCoalescer,
    pub maintenance: &'a MaintenanceConflictGuard,
    pub backend: &'a dyn ClusterBackend,
    pub audit: &'a mut AuditLog,
    pub cards: &'a mut Vec<HumanApprovalCard>,
    pub next_card_seq: &'a mut u64,
}

/// Inputs and mutable runtime state for [`DecisionEngine::evaluate_alert`].
pub struct EvaluateAlertContext<'a> {
    pub alert: &'a AlertEvent,
    pub incident_id: &'a str,
    pub snapshot: Option<&'a serde_json::Value>,
    pub maintenance: &'a MaintenanceConflictGuard,
    pub backend: &'a dyn ClusterBackend,
    pub audit: &'a mut AuditLog,
    pub cards: &'a mut Vec<HumanApprovalCard>,
    pub next_card_seq: &'a mut u64,
}

/// Pure-Rust deterministic rule engine with PolicyGate enforcement, Tier-1 verify/rollback,
/// Tier-2 HumanApprovalCard issuance, and BLAKE3 audit logging.
pub struct DecisionEngine {
    rules: RuleSet,
    prescriptions: Vec<DecisionPrescription>,
    next_prescription_seq: u64,
}

impl Default for DecisionEngine {
    fn default() -> Self {
        Self::with_builtin_rules()
    }
}

impl DecisionEngine {
    pub fn new(rules: RuleSet) -> Self {
        Self {
            rules,
            prescriptions: Vec::new(),
            next_prescription_seq: 1,
        }
    }

    pub fn with_builtin_rules() -> Self {
        Self::new(RuleSet::default_builtin())
    }

    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    pub fn reload_rules(&mut self, mut rules: RuleSet) -> Result<usize, String> {
        rules.validate_and_clamp()?;
        let count = rules.rules.len();
        self.rules = rules;
        Ok(count)
    }

    pub fn prescriptions(&self) -> &[DecisionPrescription] {
        &self.prescriptions
    }

    pub fn list_prescriptions(&self) -> Vec<DecisionPrescription> {
        self.prescriptions.clone()
    }

    /// Synchronize a [`DecisionPrescription`] status when its Tier-2 [`HumanApprovalCard`] is decided.
    pub fn sync_card_status(&mut self, card_id: &str, status: ApprovalCardStatus) {
        let new_status = match status {
            ApprovalCardStatus::Pending => PrescriptionStatus::PendingApproval,
            ApprovalCardStatus::Approved => PrescriptionStatus::Approved,
            ApprovalCardStatus::Rejected => PrescriptionStatus::Rejected,
        };
        for rx in &mut self.prescriptions {
            if rx.approval_card_id.as_deref() == Some(card_id) {
                rx.status = new_status;
            }
        }
    }

    /// Attach a scrubbed [`Tier2AiReview`] to the [`DecisionPrescription`] linked to `card_id`.
    pub fn attach_card_review(&mut self, card_id: &str, review: Tier2AiReview) {
        for rx in &mut self.prescriptions {
            if rx.approval_card_id.as_deref() == Some(card_id) {
                rx.ai_review = Some(review.clone());
            }
        }
    }

    /// Run `IncidentCoalescer` -> `MaintenanceConflictGuard` -> `DecisionEngine::evaluate_alert`.
    pub async fn process_with_coalescer(
        &mut self,
        ctx: CoalescedDecisionContext<'_>,
    ) -> CoalescedDecisionOutcome {
        let now_ms = ctx.alert.timestamp_ms;
        let incident = match ctx.coalescer.ingest(ctx.alert) {
            CoalesceDecision::SuppressedDuplicate {
                incident_id,
                suppressed_duplicates,
                ..
            } => {
                ctx.audit.append(
                    now_ms,
                    "autopilot:coalescer",
                    ActionTier::Tier0ReadOnly,
                    format!("coalesce:{incident_id}"),
                    "coalesced_duplicate",
                );
                return CoalescedDecisionOutcome::CoalescedDuplicate {
                    incident_id,
                    suppressed_duplicates,
                };
            }
            CoalesceDecision::NewRoot(inc) => inc,
        };

        if let Some(marker) = ctx.maintenance.active_conflict(
            &ctx.alert.cluster,
            Some(&ctx.alert.zone),
            Some(&ctx.alert.subject),
            now_ms,
        ) {
            let marker_id = marker.marker_id.clone();
            let kind = marker.kind;
            let features = ClusterFeatureVector::extract(ctx.alert, None, None);
            let rx_id = self.allocate_prescription_id();
            let audit_seq = ctx
                .audit
                .append(
                    now_ms,
                    "autopilot:maintenance_guard",
                    ActionTier::Tier0ReadOnly,
                    format!("suppress_ticket:{}:{}", incident.incident_id, marker_id),
                    "suppressed_maintenance",
                )
                .seq;
            let prescription = DecisionPrescription {
                prescription_id: rx_id,
                incident_id: incident.incident_id.clone(),
                rule_id: "maintenance-conflict-guard".to_owned(),
                title: "Suppressed during active maintenance window".to_owned(),
                root_cause: format!("Active {:?} maintenance marker '{}'", kind, marker_id),
                confidence_pct: 100,
                tier: ActionTier::Tier0ReadOnly,
                recommended_action: "Defer remediation until maintenance window clears".to_owned(),
                rollback_hint: "No mutation executed".to_owned(),
                status: PrescriptionStatus::SuppressedByMaintenance,
                approval_card_id: None,
                verification: Some(VerificationOutcome::NotRequired),
                audit_seq,
                created_at_ms: now_ms,
                features,
                dossier: None,
                ai_review: None,
            };
            self.push_prescription(prescription.clone());
            return CoalescedDecisionOutcome::SuppressedByMaintenance {
                incident_id: incident.incident_id,
                marker_id,
                kind,
                prescription,
            };
        }

        let eval = self
            .evaluate_alert(EvaluateAlertContext {
                alert: ctx.alert,
                incident_id: &incident.incident_id,
                snapshot: None,
                maintenance: ctx.maintenance,
                backend: ctx.backend,
                audit: ctx.audit,
                cards: ctx.cards,
                next_card_seq: ctx.next_card_seq,
            })
            .await;
        CoalescedDecisionOutcome::Evaluated {
            incident_id: incident.incident_id,
            eval,
        }
    }

    /// Deterministically extract features, match rules, enforce PolicyGate, execute Tier-1
    /// (with post-action verification & auto-rollback) or issue Tier-2 HumanApprovalCards.
    pub async fn evaluate_alert(&mut self, ctx: EvaluateAlertContext<'_>) -> DecisionEvalResult {
        let EvaluateAlertContext {
            alert,
            incident_id,
            snapshot,
            maintenance,
            backend,
            audit,
            cards,
            next_card_seq,
        } = ctx;
        let now_ms = alert.timestamp_ms;
        let actor = AuditLog::autopilot_actor(NATIVE_DECISION_ACTOR);
        let active_marker = maintenance.active_conflict(
            &alert.cluster,
            Some(&alert.zone),
            Some(&alert.subject),
            now_ms,
        );
        let maintenance_active = active_marker.is_some();
        let maintenance_marker_id = active_marker.map(|m| m.marker_id.clone());

        let evidence = match PlaybookKind::from_alert(alert) {
            Some(pb) => Some(collect_preflight_evidence(pb, &alert.subject, backend, now_ms).await),
            None => None,
        };
        let features = ClusterFeatureVector::extract(alert, evidence.as_ref(), snapshot);
        let matched = self.rules.match_rule(&features).cloned();
        let prescription_id = self.allocate_prescription_id();

        let Some(rule) = matched else {
            return self.record_default_advisory(DefaultAdvisoryArgs {
                prescription_id,
                incident_id,
                alert,
                now_ms,
                actor: &actor,
                audit,
                features,
                evidence,
                maintenance_marker_id,
            });
        };

        let initial_seq = audit
            .append(
                now_ms,
                &actor,
                rule.action.action_tier(),
                format!("prescription:{prescription_id}:{}", rule.rule_id),
                "prescribed",
            )
            .seq;

        let outcome = match &rule.action {
            RuleActionSpec::Tier1 {
                action,
                rollback_action,
                verify_after_exec,
            } => {
                evaluate_tier1_rule(Tier1RuleArgs {
                    action,
                    rollback_action: rollback_action.as_ref(),
                    verify_after_exec: *verify_after_exec,
                    rule_rollback_hint: &rule.rollback_hint,
                    incident_id,
                    features: &features,
                    maintenance_active,
                    backend,
                    audit,
                    actor: &actor,
                    now_ms,
                })
                .await
            }
            RuleActionSpec::Tier2 { action } => {
                evaluate_tier2_rule(Tier2RuleArgs {
                    action,
                    rule: &rule,
                    alert,
                    incident_id,
                    features: &features,
                    evidence: evidence.as_ref(),
                    maintenance,
                    maintenance_active,
                    backend,
                    audit,
                    actor: &actor,
                    now_ms,
                    cards,
                    next_card_seq,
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
                    rule: &rule,
                    alert,
                    incident_id,
                    features: &features,
                    evidence: evidence.as_ref(),
                    maintenance,
                    maintenance_active,
                    backend,
                    audit,
                    actor: &actor,
                    now_ms,
                    cards,
                    next_card_seq,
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
                let seq = audit
                    .append(
                        now_ms,
                        &actor,
                        ActionTier::Tier0ReadOnly,
                        format!("advisory:{}", rule.rule_id),
                        "advisory_recorded",
                    )
                    .seq;
                let rb_hint = if !rule.rollback_hint.is_empty() {
                    rule.rollback_hint.clone()
                } else {
                    "Read-only advisory; no cluster mutation executed".to_owned()
                };
                RuleExecOutcome {
                    recommended_action: recommendation.clone(),
                    rollback_hint: rb_hint,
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
        };

        let prescription = DecisionPrescription {
            prescription_id,
            incident_id: incident_id.to_owned(),
            rule_id: rule.rule_id,
            title: rule.title,
            root_cause: rule.root_cause,
            confidence_pct: rule.confidence_pct,
            tier: rule.action.action_tier(),
            recommended_action: outcome.recommended_action,
            rollback_hint: outcome.rollback_hint,
            status: outcome.status,
            approval_card_id: outcome.approval_card_id,
            verification: outcome.verification,
            audit_seq: outcome.audit_seq.unwrap_or(initial_seq),
            created_at_ms: now_ms,
            features,
            dossier: outcome.dossier,
            ai_review: None,
        };
        self.push_prescription(prescription.clone());

        DecisionEvalResult {
            prescription,
            executed_tier1: outcome.executed_tier1,
            blocked_cards: outcome.blocked_cards,
            evidence,
            suppressed_by_maintenance: outcome.suppressed_by_maintenance,
            maintenance_marker_id,
        }
    }

    fn record_default_advisory(&mut self, args: DefaultAdvisoryArgs<'_>) -> DecisionEvalResult {
        let audit_seq = args
            .audit
            .append(
                args.now_ms,
                args.actor,
                ActionTier::Tier0ReadOnly,
                format!("prescription:{}:default-advisory", args.prescription_id),
                "advisory_recorded",
            )
            .seq;
        let prescription = DecisionPrescription {
            prescription_id: args.prescription_id,
            incident_id: args.incident_id.to_owned(),
            rule_id: "builtin-default-advisory".to_owned(),
            title: "No automated remediation rule matched".to_owned(),
            root_cause: scrub_outbound(&args.alert.summary).sanitized,
            confidence_pct: 50,
            tier: ActionTier::Tier0ReadOnly,
            recommended_action: "Monitor telemetry and inspect Tier-0 diagnostics via Pilot"
                .to_owned(),
            rollback_hint: "Read-only advisory; no cluster mutation executed".to_owned(),
            status: PrescriptionStatus::Advisory,
            approval_card_id: None,
            verification: Some(VerificationOutcome::NotRequired),
            audit_seq,
            created_at_ms: args.now_ms,
            features: args.features,
            dossier: None,
            ai_review: None,
        };
        self.push_prescription(prescription.clone());
        DecisionEvalResult {
            prescription,
            executed_tier1: Vec::new(),
            blocked_cards: Vec::new(),
            evidence: args.evidence,
            suppressed_by_maintenance: false,
            maintenance_marker_id: args.maintenance_marker_id,
        }
    }

    fn allocate_prescription_id(&mut self) -> String {
        let id = format!("rx-{:06}", self.next_prescription_seq);
        self.next_prescription_seq += 1;
        id
    }

    fn push_prescription(&mut self, prescription: DecisionPrescription) {
        if self.prescriptions.len() >= MAX_RETAINED_PRESCRIPTIONS {
            let drain_count = self.prescriptions.len() - MAX_RETAINED_PRESCRIPTIONS + 1;
            self.prescriptions.drain(0..drain_count);
        }
        self.prescriptions.push(prescription);
    }
}

struct DefaultAdvisoryArgs<'a> {
    prescription_id: String,
    incident_id: &'a str,
    alert: &'a AlertEvent,
    now_ms: u64,
    actor: &'a str,
    audit: &'a mut AuditLog,
    features: ClusterFeatureVector,
    evidence: Option<EvidenceBundle>,
    maintenance_marker_id: Option<String>,
}

struct RuleExecOutcome {
    recommended_action: String,
    rollback_hint: String,
    status: PrescriptionStatus,
    executed_tier1: Vec<String>,
    blocked_cards: Vec<HumanApprovalCard>,
    approval_card_id: Option<String>,
    dossier: Option<Tier2EvidenceDossier>,
    verification: Option<VerificationOutcome>,
    audit_seq: Option<u64>,
    suppressed_by_maintenance: bool,
}

struct Tier1RuleArgs<'a> {
    action: &'a super::rules::Tier1Template,
    rollback_action: Option<&'a super::rules::Tier1Template>,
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
    action: &'a super::rules::Tier2Template,
    rule: &'a super::rules::DecisionRule,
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
