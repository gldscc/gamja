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
            let audit_seq = audit
                .append(
                    now_ms,
                    &actor,
                    ActionTier::Tier0ReadOnly,
                    format!("prescription:{prescription_id}:default-advisory"),
                    "advisory_recorded",
                )
                .seq;
            let prescription = DecisionPrescription {
                prescription_id,
                incident_id: incident_id.to_owned(),
                rule_id: "builtin-default-advisory".to_owned(),
                title: "No automated remediation rule matched".to_owned(),
                root_cause: scrub_outbound(&alert.summary).sanitized,
                confidence_pct: 50,
                tier: ActionTier::Tier0ReadOnly,
                recommended_action: "Monitor telemetry and inspect Tier-0 diagnostics via Pilot"
                    .to_owned(),
                rollback_hint: "Read-only advisory; no cluster mutation executed".to_owned(),
                status: PrescriptionStatus::Advisory,
                approval_card_id: None,
                verification: Some(VerificationOutcome::NotRequired),
                audit_seq,
                created_at_ms: now_ms,
                features,
                dossier: None,
                ai_review: None,
            };
            self.push_prescription(prescription.clone());
            return DecisionEvalResult {
                prescription,
                executed_tier1: Vec::new(),
                blocked_cards: Vec::new(),
                evidence,
                suppressed_by_maintenance: false,
                maintenance_marker_id,
            };
        };

        let mut audit_seq = audit
            .append(
                now_ms,
                &actor,
                rule.action.action_tier(),
                format!("prescription:{prescription_id}:{}", rule.rule_id),
                "prescribed",
            )
            .seq;

        let mut executed_tier1 = Vec::new();
        let mut blocked_cards = Vec::new();
        let mut approval_card_id = None;
        let mut dossier: Option<Tier2EvidenceDossier> = None;
        let mut verification = Some(VerificationOutcome::NotRequired);
        let mut suppressed_by_maintenance = false;

        let (recommended_action, rollback_hint, status) = match &rule.action {
            RuleActionSpec::Tier1 {
                action,
                rollback_action,
                verify_after_exec,
            } => {
                let t1 = action.materialize(&features, incident_id);
                let rb = rollback_action
                    .as_ref()
                    .map(|tpl| tpl.materialize(&features, incident_id))
                    .or_else(|| default_compensatory_rollback(&t1));
                let rec = format_tier1_action(&t1);
                let rb_hint = if !rule.rollback_hint.is_empty() {
                    rule.rollback_hint.clone()
                } else {
                    rb.as_ref()
                        .map(format_tier1_action)
                        .unwrap_or_else(|| "No compensatory action".to_owned())
                };
                let args = tier1_args_json(&t1);
                let status = match PolicyGate::evaluate(t1.name(), &args, maintenance_active) {
                    PolicyDecision::ExecuteTier1(gated) => {
                        match dispatch_tier1_backend(backend, &gated).await {
                            Ok(_) => {
                                executed_tier1.push(gated.name().to_owned());
                                audit_seq = audit
                                    .append(
                                        now_ms,
                                        &actor,
                                        ActionTier::Tier1SafeAutonomous,
                                        gated.name(),
                                        "executed",
                                    )
                                    .seq;
                                if *verify_after_exec {
                                    let (st, ver, seq) = verify_and_maybe_rollback(
                                        backend,
                                        &gated,
                                        rb.as_ref(),
                                        &features,
                                        audit,
                                        &actor,
                                        now_ms,
                                    )
                                    .await;
                                    verification = Some(ver);
                                    audit_seq = seq;
                                    st
                                } else {
                                    PrescriptionStatus::Executed
                                }
                            }
                            Err(_) => {
                                audit_seq = audit
                                    .append(
                                        now_ms,
                                        &actor,
                                        ActionTier::Tier1SafeAutonomous,
                                        gated.name(),
                                        "backend_error",
                                    )
                                    .seq;
                                PrescriptionStatus::Failed
                            }
                        }
                    }
                    PolicyDecision::SuppressedByMaintenance { action_name, .. } => {
                        suppressed_by_maintenance = true;
                        audit_seq = audit
                            .append(
                                now_ms,
                                &actor,
                                ActionTier::Tier1SafeAutonomous,
                                action_name,
                                "suppressed_maintenance",
                            )
                            .seq;
                        PrescriptionStatus::SuppressedByMaintenance
                    }
                    PolicyDecision::DeniedBounds { action_name, .. } => {
                        audit_seq = audit
                            .append(
                                now_ms,
                                &actor,
                                ActionTier::Tier1SafeAutonomous,
                                action_name,
                                "denied_bounds",
                            )
                            .seq;
                        PrescriptionStatus::DeniedByPolicy
                    }
                    PolicyDecision::ForbiddenDataRead { tool_name, .. } => {
                        audit_seq = audit
                            .append(
                                now_ms,
                                &actor,
                                ActionTier::Tier0ReadOnly,
                                tool_name,
                                "rejected_forbidden_tool",
                            )
                            .seq;
                        PrescriptionStatus::DeniedByPolicy
                    }
                    PolicyDecision::ExecuteTier0(_)
                    | PolicyDecision::RequiresHumanApproval { .. } => {
                        PrescriptionStatus::DeniedByPolicy
                    }
                };
                (rec, rb_hint, status)
            }
            RuleActionSpec::Tier2 { action } => {
                let t2 = action.materialize(&features);
                let rec = format_tier2_action(&t2);
                let rb_hint = if !rule.rollback_hint.is_empty() {
                    rule.rollback_hint.clone()
                } else {
                    t2.rollback_hint()
                };
                if maintenance_active {
                    suppressed_by_maintenance = true;
                    audit_seq = audit
                        .append(
                            now_ms,
                            &actor,
                            ActionTier::Tier2HumanApprovalRequired,
                            t2.name(),
                            "suppressed_maintenance",
                        )
                        .seq;
                    (rec, rb_hint, PrescriptionStatus::SuppressedByMaintenance)
                } else {
                    let card_outcome = issue_tier2_card(IssueTier2CardRequest {
                        t2: &t2,
                        rule: &rule,
                        alert,
                        incident_id,
                        features: &features,
                        evidence: evidence.as_ref(),
                        maintenance,
                        backend,
                        audit,
                        actor: &actor,
                        now_ms,
                        cards,
                        next_card_seq,
                    })
                    .await;
                    if let Some(card) = card_outcome.blocked_card {
                        blocked_cards.push(card);
                    }
                    approval_card_id = card_outcome.approval_card_id;
                    dossier = card_outcome.dossier;
                    if let Some(seq) = card_outcome.audit_seq {
                        audit_seq = seq;
                    }
                    (rec, rb_hint, card_outcome.status)
                }
            }
            RuleActionSpec::Tier1AndTier2 {
                tier1_actions,
                tier2_action,
                verify_after_exec,
            } => {
                let outcome = execute_tier1_and_tier2(TierExecutionRequest {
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
                executed_tier1.extend(outcome.executed_tier1);
                blocked_cards.extend(outcome.blocked_cards);
                approval_card_id = outcome.approval_card_id;
                dossier = outcome.dossier;
                if let Some(ver) = outcome.verification {
                    verification = Some(ver);
                }
                if let Some(seq) = outcome.audit_seq {
                    audit_seq = seq;
                }
                (
                    outcome.recommended_action,
                    outcome.rollback_hint,
                    outcome.status,
                )
            }
            RuleActionSpec::Advisory { recommendation } => {
                audit_seq = audit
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
                (
                    recommendation.clone(),
                    rb_hint,
                    PrescriptionStatus::Advisory,
                )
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
            recommended_action,
            rollback_hint,
            status,
            approval_card_id,
            verification,
            audit_seq,
            created_at_ms: now_ms,
            features,
            dossier,
            ai_review: None,
        };
        self.push_prescription(prescription.clone());

        DecisionEvalResult {
            prescription,
            executed_tier1,
            blocked_cards,
            evidence,
            suppressed_by_maintenance,
            maintenance_marker_id,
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
