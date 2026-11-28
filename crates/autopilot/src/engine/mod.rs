//! AutopilotEngine orchestrating Plane 1 (Pure-Rust Decision AI) & Plane 2 (On-Demand LLM Pilot).

mod runner;

use crate::{
    audit::AuditLog,
    coalescer::{AlertEvent, IncidentCoalescer, MaintenanceConflictGuard, MaintenanceKind},
    config::AutopilotConfig,
    decision::{
        CoalescedDecisionOutcome, DecisionEngine, DecisionEvalResult, DecisionPrescription,
        PrescriptionStatus, RuleSet, VerificationOutcome,
    },
    playbooks::{ClusterBackend, EvidenceBundle},
    policy::{ActionTier, ApprovalCardStatus, HumanApprovalCard, ToolRegistry},
    provider::{LlmClient, ModelTier, ProviderError},
    scrubber::{ScrubReport, scrub_json_value, scrub_outbound},
};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fmt::Write as _,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

/// Errors returned by [`AutopilotEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutopilotError {
    InvalidConfig(String),
    LlmDisabled,
    Provider(String),
    CardNotFound(String),
    CardAlreadyDecided(String),
    Backend(String),
}

impl fmt::Display for AutopilotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(m) => write!(f, "invalid autopilot config: {m}"),
            Self::LlmDisabled => f.write_str("autopilot LLM execution is disabled"),
            Self::Provider(m) => write!(f, "autopilot provider error: {m}"),
            Self::CardNotFound(id) => write!(f, "approval card '{id}' not found"),
            Self::CardAlreadyDecided(id) => write!(f, "approval card '{id}' already decided"),
            Self::Backend(m) => write!(f, "autopilot backend error: {m}"),
        }
    }
}

impl std::error::Error for AutopilotError {}

/// Outcome returned by [`AutopilotEngine::handle_ticket`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TicketOutcome {
    CoalescedDuplicate {
        incident_id: String,
        suppressed_duplicates: usize,
    },
    SuppressedByMaintenance {
        incident_id: String,
        marker_id: String,
        kind: MaintenanceKind,
    },
    DisabledPreflightOnly {
        incident_id: String,
        evidence: Option<EvidenceBundle>,
        scrub_report: ScrubReport,
    },
    Completed {
        incident_id: String,
        model_used: String,
        escalated_to_deep: bool,
        steps_taken: usize,
        step_cap_reached: bool,
        summary: String,
        executed_tier1: Vec<String>,
        blocked_cards: Vec<HumanApprovalCard>,
        rejected_forbidden_tools: Vec<String>,
        evidence: Option<EvidenceBundle>,
        scrub_report: ScrubReport,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prescription: Option<Box<DecisionPrescription>>,
    },
}

/// Outcome returned by [`AutopilotEngine::ask_operator`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorAnswer {
    pub model_used: String,
    pub escalated_to_deep: bool,
    pub steps_taken: usize,
    pub step_cap_reached: bool,
    pub answer: String,
    pub rejected_forbidden_tools: Vec<String>,
    pub blocked_cards: Vec<HumanApprovalCard>,
    pub scrub_report: ScrubReport,
}

/// Result of approving a pending [`HumanApprovalCard`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedCardExecution {
    pub card: HumanApprovalCard,
    pub execution_result: serde_json::Value,
}

/// Core 2-plane AI Ops Harness runtime.
///
/// - Plane 1 (`handle_ticket`, `ingest_ticket`, `decide_now`): pure-Rust deterministic Decision AI
///   (`0` LLM calls, works offline with `api_key: None`).
/// - Plane 2 (`ask_operator`): on-demand generative LLM Admin Pilot grounded with active
///   `DecisionPrescription`s & BLAKE3 audit context, with native prescription-feed fallback.
pub struct AutopilotEngine {
    pub(super) client: LlmClient,
    coalescer: IncidentCoalescer,
    maintenance: MaintenanceConflictGuard,
    decision: DecisionEngine,
    pub(super) audit: AuditLog,
    pub(super) cards: Vec<HumanApprovalCard>,
    pub(super) next_card_seq: u64,
    pub(super) backend: Arc<dyn ClusterBackend>,
}

impl AutopilotEngine {
    pub fn new(
        config: AutopilotConfig,
        backend: Arc<dyn ClusterBackend>,
    ) -> Result<Self, AutopilotError> {
        let coalesce_secs = config.coalesce_window_secs;
        let client = LlmClient::new(config).map_err(|e| match e {
            ProviderError::Config(m) => AutopilotError::InvalidConfig(m),
            other => AutopilotError::Provider(other.to_string()),
        })?;
        Ok(Self {
            client,
            coalescer: IncidentCoalescer::new(coalesce_secs),
            maintenance: MaintenanceConflictGuard::new(),
            decision: DecisionEngine::with_builtin_rules(),
            audit: AuditLog::new(),
            cards: Vec::new(),
            next_card_seq: 1,
            backend,
        })
    }

    pub fn config(&self) -> &AutopilotConfig {
        self.client.config()
    }

    pub fn is_llm_enabled(&self) -> bool {
        self.client.is_enabled()
    }

    pub fn audit_log(&self) -> &AuditLog {
        &self.audit
    }

    pub fn coalescer(&self) -> &IncidentCoalescer {
        &self.coalescer
    }

    pub fn maintenance_guard(&self) -> &MaintenanceConflictGuard {
        &self.maintenance
    }

    pub fn maintenance_guard_mut(&mut self) -> &mut MaintenanceConflictGuard {
        &mut self.maintenance
    }

    pub fn decision_engine(&self) -> &DecisionEngine {
        &self.decision
    }

    pub fn decision_rules(&self) -> &RuleSet {
        self.decision.rules()
    }

    pub fn prescriptions(&self) -> &[DecisionPrescription] {
        self.decision.prescriptions()
    }

    pub fn list_prescriptions(&self) -> Vec<DecisionPrescription> {
        self.decision.list_prescriptions()
    }

    pub fn reload_rules(&mut self, rules: RuleSet) -> Result<usize, AutopilotError> {
        self.decision
            .reload_rules(rules)
            .map_err(AutopilotError::InvalidConfig)
    }

    pub fn reload_decision_rules(&mut self, path: Option<&Path>) -> Result<usize, AutopilotError> {
        let rules = match path {
            Some(p) => RuleSet::load_from_path(p).map_err(AutopilotError::InvalidConfig)?,
            None => RuleSet::default_builtin(),
        };
        self.reload_rules(rules)
    }

    pub fn reload_decision_rules_json(&mut self, json: &str) -> Result<usize, AutopilotError> {
        let rules = RuleSet::from_json_str(json).map_err(AutopilotError::InvalidConfig)?;
        self.reload_rules(rules)
    }

    pub fn approval_cards(&self) -> &[HumanApprovalCard] {
        &self.cards
    }

    pub fn pending_cards(&self) -> Vec<&HumanApprovalCard> {
        self.cards
            .iter()
            .filter(|c| c.status == ApprovalCardStatus::Pending)
            .collect()
    }

    /// Process an incoming operational alert deterministically through Plane 1 Decision AI
    /// (Coalescer -> Maintenance Guard -> Pre-Flight Playbook -> Feature Extraction -> Rule Engine
    /// -> PolicyGate -> Tier-1 Exec/Verify/Rollback or Tier-2 Approval Card -> BLAKE3 Audit).
    /// Makes ZERO LLM calls even when an LLM provider is configured.
    pub async fn handle_ticket(
        &mut self,
        alert: AlertEvent,
    ) -> Result<TicketOutcome, AutopilotError> {
        let mut scrub_report = scrub_outbound(&alert.summary).report;
        let (_, details_report) = scrub_json_value(&alert.details);
        scrub_report.merge(&details_report);

        let outcome = self
            .decision
            .process_with_coalescer(
                &alert,
                &mut self.coalescer,
                &self.maintenance,
                self.backend.as_ref(),
                &mut self.audit,
                &mut self.cards,
                &mut self.next_card_seq,
            )
            .await;

        match outcome {
            CoalescedDecisionOutcome::CoalescedDuplicate {
                incident_id,
                suppressed_duplicates,
            } => Ok(TicketOutcome::CoalescedDuplicate {
                incident_id,
                suppressed_duplicates,
            }),
            CoalescedDecisionOutcome::SuppressedByMaintenance {
                incident_id,
                marker_id,
                kind,
                ..
            } => Ok(TicketOutcome::SuppressedByMaintenance {
                incident_id,
                marker_id,
                kind,
            }),
            CoalescedDecisionOutcome::Evaluated { incident_id, eval } => {
                let summary = format_prescription_summary(&eval.prescription);
                Ok(TicketOutcome::Completed {
                    incident_id,
                    model_used: "native-decision-engine".to_owned(),
                    escalated_to_deep: false,
                    steps_taken: 0,
                    step_cap_reached: false,
                    summary,
                    executed_tier1: eval.executed_tier1,
                    blocked_cards: eval.blocked_cards,
                    rejected_forbidden_tools: Vec::new(),
                    evidence: eval.evidence,
                    scrub_report,
                    prescription: Some(Box::new(eval.prescription)),
                })
            }
        }
    }

    /// Alias for [`AutopilotEngine::handle_ticket`] matching ticket ingestion terminology.
    pub async fn ingest_ticket(
        &mut self,
        alert: AlertEvent,
    ) -> Result<TicketOutcome, AutopilotError> {
        self.handle_ticket(alert).await
    }

    /// Immediately evaluate an alert via Plane 1 [`DecisionEngine`] (bypasses 60s coalescer dedup
    /// for on-demand `POST /v1/autopilot/decide`, while still enforcing `MaintenanceConflictGuard`
    /// and `PolicyGate`). Makes ZERO LLM calls.
    pub async fn decide_now(
        &mut self,
        alert: AlertEvent,
    ) -> Result<DecisionEvalResult, AutopilotError> {
        let incident_id = if alert.event_id.trim().is_empty() {
            format!("decide-{}", alert.timestamp_ms)
        } else {
            format!("decide-{}", alert.event_id)
        };
        let eval = self
            .decision
            .evaluate_alert(
                &alert,
                &incident_id,
                None,
                &self.maintenance,
                self.backend.as_ref(),
                &mut self.audit,
                &mut self.cards,
                &mut self.next_card_seq,
            )
            .await;
        Ok(eval)
    }

    /// Plane 2: On-demand Admin Pilot Q&A grounded with active [`DecisionPrescription`]s,
    /// pending [`HumanApprovalCard`]s, and BLAKE3 audit context.
    ///
    /// When LLM execution is disabled (`GAMJA_AI_API_KEY` unset), cleanly falls back to a
    /// deterministic native prescription-feed summary (`model_used: "native-decision-fallback"`).
    pub async fn ask_operator(
        &mut self,
        question: &str,
        context: &str,
        now_ms: u64,
    ) -> Result<OperatorAnswer, AutopilotError> {
        let q_out = scrub_outbound(question);
        let c_out = scrub_outbound(context);
        let mut scrub_report = q_out.report;
        scrub_report.merge(&c_out.report);

        let native_brief =
            build_grounded_native_context(self.decision.prescriptions(), &self.cards, &self.audit);
        let brief_out = scrub_outbound(&native_brief);
        scrub_report.merge(&brief_out.report);

        if !self.is_llm_enabled() {
            self.audit.append(
                now_ms,
                "autopilot:native-decision-fallback",
                ActionTier::Tier0ReadOnly,
                "ask_operator",
                "native_decision_fallback",
            );
            let pending = self.pending_cards();
            let answer = build_native_fallback_answer(
                &q_out.sanitized,
                self.decision.prescriptions(),
                &pending,
                &self.audit,
            );
            return Ok(OperatorAnswer {
                model_used: "native-decision-fallback".to_owned(),
                escalated_to_deep: false,
                steps_taken: 0,
                step_cap_reached: false,
                answer,
                rejected_forbidden_tools: Vec::new(),
                blocked_cards: Vec::new(),
                scrub_report,
            });
        }

        let user_prompt = format!(
            "Operator question: {}\nScrubbed cluster context: {}\n{}",
            q_out.sanitized, c_out.sanitized, brief_out.sanitized
        );
        let system_prompt = concat!(
            "You are Gamja Autopilot On-Demand Admin Pilot (Plane 2). ",
            "Explain native DecisionPrescriptions, root causes, and BLAKE3 audit status concisely using ONLY Tier-0 metadata tools. ",
            "Whenever a pending HumanApprovalCard exists, tell the operator the exact 'confirm <card_id>' command to approve it. ",
            "Never request data-body reads."
        );
        let tools = ToolRegistry::tier0_only_definitions();
        let loop_res = self
            .run_llm_loop(
                None,
                system_prompt,
                &user_prompt,
                &tools,
                ModelTier::Fast,
                true,
                false,
                now_ms,
            )
            .await?;
        scrub_report.merge(&loop_res.scrub_report);

        Ok(OperatorAnswer {
            model_used: loop_res.model_used,
            escalated_to_deep: loop_res.escalated_to_deep,
            steps_taken: loop_res.steps_taken,
            step_cap_reached: loop_res.step_cap_reached,
            answer: loop_res.final_text,
            rejected_forbidden_tools: loop_res.rejected_forbidden_tools,
            blocked_cards: loop_res.blocked_cards,
            scrub_report,
        })
    }

    /// Approve a pending Tier-2 [`HumanApprovalCard`], execute it on the backend, and record human audit.
    pub async fn approve_card(
        &mut self,
        card_id: &str,
        human_user: &str,
        now_ms: u64,
    ) -> Result<ApprovedCardExecution, AutopilotError> {
        let idx = self
            .cards
            .iter()
            .position(|c| c.card_id == card_id)
            .ok_or_else(|| AutopilotError::CardNotFound(card_id.to_owned()))?;
        if self.cards[idx].status != ApprovalCardStatus::Pending {
            return Err(AutopilotError::CardAlreadyDecided(card_id.to_owned()));
        }
        let action = self.cards[idx].action.clone();
        let result = match &action {
            crate::policy::Tier2Action::RestoreWormSnapshot { .. } => {
                self.backend.restore_worm_snapshot(&action).await
            }
            _ => self.backend.execute_tier2_approved(&action).await,
        }
        .map_err(AutopilotError::Backend)?;

        let card = &mut self.cards[idx];
        card.status = ApprovalCardStatus::Approved;
        card.decided_at_ms = Some(now_ms);
        card.decided_by = Some(human_user.to_owned());
        card.decision_reason = Some("approved by human operator".to_owned());
        self.decision
            .sync_card_status(card_id, ApprovalCardStatus::Approved);

        self.audit.append(
            now_ms,
            AuditLog::human_actor(human_user),
            ActionTier::Tier2HumanApprovalRequired,
            card.action_name.as_str(),
            "approved_by_human",
        );

        Ok(ApprovedCardExecution {
            card: card.clone(),
            execution_result: result,
        })
    }

    /// Reject a pending Tier-2 [`HumanApprovalCard`] and record human rejection in BLAKE3 audit log.
    pub fn reject_card(
        &mut self,
        card_id: &str,
        human_user: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<HumanApprovalCard, AutopilotError> {
        let idx = self
            .cards
            .iter()
            .position(|c| c.card_id == card_id)
            .ok_or_else(|| AutopilotError::CardNotFound(card_id.to_owned()))?;
        if self.cards[idx].status != ApprovalCardStatus::Pending {
            return Err(AutopilotError::CardAlreadyDecided(card_id.to_owned()));
        }
        let card = &mut self.cards[idx];
        card.status = ApprovalCardStatus::Rejected;
        card.decided_at_ms = Some(now_ms);
        card.decided_by = Some(human_user.to_owned());
        card.decision_reason = Some(reason.to_owned());
        self.decision
            .sync_card_status(card_id, ApprovalCardStatus::Rejected);

        self.audit.append(
            now_ms,
            AuditLog::human_actor(human_user),
            ActionTier::Tier2HumanApprovalRequired,
            card.action_name.as_str(),
            "rejected_by_human",
        );

        Ok(card.clone())
    }
}

fn format_prescription_summary(rx: &DecisionPrescription) -> String {
    let mut out = format!(
        "[{}] {} ({}): {} -> {} [status={:?}]",
        rx.prescription_id, rx.title, rx.rule_id, rx.root_cause, rx.recommended_action, rx.status
    );
    if let Some(VerificationOutcome::RolledBack { reason }) = &rx.verification {
        let _ = write!(out, " (rolled back: {reason})");
    }
    if let Some(card_id) = &rx.approval_card_id {
        let _ = write!(out, " | approve via: confirm {card_id}");
    }
    out
}

fn build_grounded_native_context(
    prescriptions: &[DecisionPrescription],
    cards: &[HumanApprovalCard],
    audit: &AuditLog,
) -> String {
    let mut out = String::new();
    let recent: Vec<&DecisionPrescription> = prescriptions.iter().rev().take(8).collect();
    let _ = writeln!(out, "Active DecisionPrescriptions ({}):", recent.len());
    for rx in recent {
        let _ = writeln!(
            out,
            "- id={} incident={} rule={} tier={} status={:?} action=\"{}\" root_cause=\"{}\" card={}",
            rx.prescription_id,
            rx.incident_id,
            rx.rule_id,
            rx.tier,
            rx.status,
            rx.recommended_action,
            rx.root_cause,
            rx.approval_card_id.as_deref().unwrap_or("none")
        );
    }

    let pending: Vec<&HumanApprovalCard> = cards
        .iter()
        .filter(|c| c.status == ApprovalCardStatus::Pending)
        .collect();
    let _ = writeln!(out, "Pending HumanApprovalCards ({}):", pending.len());
    for card in pending {
        let _ = writeln!(
            out,
            "- card_id={} action={} blast_radius=\"{}\" rollback=\"{}\" command=\"confirm {}\"",
            card.card_id, card.action_name, card.blast_radius, card.rollback_hint, card.card_id
        );
    }

    let chain_valid = audit.verify_chain().is_ok();
    let _ = writeln!(
        out,
        "BLAKE3 Audit Context: entries={} head_hash={} chain_valid={}",
        audit.len(),
        audit.head_hash(),
        chain_valid
    );
    out
}

fn build_native_fallback_answer(
    question: &str,
    prescriptions: &[DecisionPrescription],
    pending_cards: &[&HumanApprovalCard],
    audit: &AuditLog,
) -> String {
    let mut out = String::from(
        "Native Decision Engine active (LLM Admin Pilot unconfigured; 0 background LLM calls).\n",
    );
    let _ = writeln!(out, "Question: {question}");

    if prescriptions.is_empty() {
        out.push_str("Active prescriptions: none recorded yet.\n");
    } else {
        let recent: Vec<&DecisionPrescription> = prescriptions.iter().rev().take(5).collect();
        let _ = writeln!(
            out,
            "Recent DecisionPrescriptions ({} total, showing {}):",
            prescriptions.len(),
            recent.len()
        );
        for rx in recent {
            let status_label = match rx.status {
                PrescriptionStatus::Executed => "executed",
                PrescriptionStatus::RolledBack => "rolled_back",
                PrescriptionStatus::PendingApproval => "pending_approval",
                PrescriptionStatus::Approved => "approved",
                PrescriptionStatus::Rejected => "rejected",
                PrescriptionStatus::SuppressedByMaintenance => "suppressed_by_maintenance",
                PrescriptionStatus::DeniedByPolicy => "denied_by_policy",
                PrescriptionStatus::Advisory => "advisory",
                PrescriptionStatus::Failed => "failed",
            };
            let _ = writeln!(
                out,
                "- {} [{}] {} ({}) -> {}",
                rx.prescription_id, status_label, rx.title, rx.rule_id, rx.recommended_action
            );
        }
    }

    if !pending_cards.is_empty() {
        let _ = writeln!(out, "Pending Tier-2 approvals ({}):", pending_cards.len());
        for card in pending_cards {
            let _ = writeln!(
                out,
                "- {} ({}) -> run `confirm {}` or `reject {}`",
                card.card_id, card.action_name, card.card_id, card.card_id
            );
        }
    }

    let _ = write!(
        out,
        "Audit chain: {} entries (valid={}). Set GAMJA_AI_API_KEY to enable generative Pilot Q&A.",
        audit.len(),
        audit.verify_chain().is_ok()
    );
    out
}

/// Current UNIX timestamp in milliseconds.
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
