//! AutopilotEngine orchestrating Plane 1 (Pure-Rust Decision AI) & Plane 2 (On-Demand LLM Pilot).

mod cards;
mod runner;
mod tier2_review;

use crate::{
    audit::AuditLog,
    coalescer::{AlertEvent, IncidentCoalescer, MaintenanceConflictGuard, MaintenanceKind},
    config::{AutopilotConfig, Tier2ApprovalMode},
    decision::{
        CircuitBreakerStatus, CoalescedDecisionOutcome, DecisionEngine, DecisionEvalResult,
        DecisionPrescription, HourlyCircuitBreaker, RuleSet, VerificationOutcome,
    },
    playbooks::{ClusterBackend, EvidenceBundle},
    policy::{ActionTier, ApprovalCardStatus, HumanApprovalCard, ToolRegistry},
    provider::{LlmClient, ModelTier, ProviderError},
    scrubber::{ScrubReport, scrub_json_value, scrub_outbound},
};
use runner::{build_grounded_native_context, build_native_fallback_answer};
use serde::{Deserialize, Serialize};
use std::{fmt, fmt::Write as _, path::Path, sync::Arc};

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

/// Single authority lifting LLM provider failures into engine errors.
///
/// Only configuration failures keep their own kind; every other provider fault
/// (including `Disabled`) is an opaque `Provider` error carrying its `Display`.
impl From<ProviderError> for AutopilotError {
    fn from(err: ProviderError) -> Self {
        match err {
            ProviderError::Config(m) => Self::InvalidConfig(m),
            other => Self::Provider(other.to_string()),
        }
    }
}

/// Single authority mapping engine errors onto the shared [`model::Error`] kinds.
///
/// `InvalidConfig` keeps its detail (the `Display` text) instead of collapsing
/// to a static string; provider and backend failures stay opaque backend faults.
impl From<AutopilotError> for model::Error {
    fn from(err: AutopilotError) -> Self {
        match err {
            AutopilotError::InvalidConfig(_) => Self::InvalidArgument(err.to_string().into()),
            AutopilotError::LlmDisabled => {
                Self::InvalidArgument("autopilot LLM execution is disabled".into())
            }
            AutopilotError::CardNotFound(_) => Self::NotFound,
            AutopilotError::CardAlreadyDecided(_) => {
                Self::Conflict("approval card already decided".into())
            }
            AutopilotError::Provider(msg) | AutopilotError::Backend(msg) => {
                Self::backend_message(msg)
            }
        }
    }
}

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

/// Maximum number of [`HumanApprovalCard`] entries retained in memory by [`AutopilotEngine`].
pub const MAX_RETAINED_CARDS: usize = 2_048;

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
    pub(super) decision: DecisionEngine,
    pub(super) audit: AuditLog,
    pub(super) cards: Vec<HumanApprovalCard>,
    pub(super) next_card_seq: u64,
    pub(super) backend: Arc<dyn ClusterBackend>,
    pub(super) tier2_approval_mode: Tier2ApprovalMode,
    pub(super) circuit_breaker: HourlyCircuitBreaker,
}

impl AutopilotEngine {
    pub fn new(
        config: AutopilotConfig,
        backend: Arc<dyn ClusterBackend>,
    ) -> Result<Self, AutopilotError> {
        let coalesce_secs = config.coalesce_window_secs;
        let tier2_approval_mode = config.tier2_approval_mode;
        let hourly_cap = config.tier2_max_auto_approvals_per_hour;
        let client = LlmClient::new(config)?;
        Ok(Self {
            client,
            coalescer: IncidentCoalescer::new(coalesce_secs),
            maintenance: MaintenanceConflictGuard::new(),
            decision: DecisionEngine::with_builtin_rules(),
            audit: AuditLog::new(),
            cards: Vec::new(),
            next_card_seq: 1,
            backend,
            tier2_approval_mode,
            circuit_breaker: HourlyCircuitBreaker::new(hourly_cap),
        })
    }

    pub fn config(&self) -> &AutopilotConfig {
        self.client.config()
    }

    pub fn is_llm_enabled(&self) -> bool {
        self.client.is_enabled()
    }

    pub fn tier2_approval_mode(&self) -> Tier2ApprovalMode {
        self.tier2_approval_mode
    }

    pub fn set_tier2_approval_mode(&mut self, mode: Tier2ApprovalMode) {
        self.tier2_approval_mode = mode;
    }

    pub fn circuit_breaker_status(&self) -> CircuitBreakerStatus {
        self.circuit_breaker.status(now_ms())
    }

    pub fn circuit_breaker_status_at(&self, now_ms: u64) -> CircuitBreakerStatus {
        self.circuit_breaker.status(now_ms)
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

    pub(super) fn prune_cards(&mut self) {
        self.prune_cards_with_limit(MAX_RETAINED_CARDS);
    }

    /// Evict the oldest non-`Pending` approval cards while `self.cards.len() > max_retained`.
    pub fn prune_cards_with_limit(&mut self, max_retained: usize) {
        if self.cards.len() <= max_retained {
            return;
        }
        let mut to_evict = self.cards.len() - max_retained;
        self.cards.retain(|card| {
            if to_evict > 0 && card.status != ApprovalCardStatus::Pending {
                to_evict -= 1;
                false
            } else {
                true
            }
        });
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
            .process_with_coalescer(crate::decision::CoalescedDecisionContext {
                alert: &alert,
                coalescer: &mut self.coalescer,
                maintenance: &self.maintenance,
                backend: self.backend.as_ref(),
                audit: &mut self.audit,
                cards: &mut self.cards,
                next_card_seq: &mut self.next_card_seq,
            })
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
            CoalescedDecisionOutcome::Evaluated {
                incident_id,
                mut eval,
            } => {
                let review_now_ms = eval.prescription.created_at_ms;
                self.process_tier2_reviews(&mut eval, review_now_ms).await;
                self.prune_cards();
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
    /// and `PolicyGate`). Makes ZERO LLM calls for Tier-0/Tier-1 rules; runs Decision AI review
    /// on newly emitted Tier-2 cards according to [`Tier2ApprovalMode`].
    pub async fn decide_now(
        &mut self,
        alert: AlertEvent,
    ) -> Result<DecisionEvalResult, AutopilotError> {
        let incident_id = if alert.event_id.trim().is_empty() {
            format!("decide-{}", alert.timestamp_ms)
        } else {
            format!("decide-{}", alert.event_id)
        };
        let review_now_ms = alert.timestamp_ms;
        let mut eval = self
            .decision
            .evaluate_alert(crate::decision::EvaluateAlertContext {
                alert: &alert,
                incident_id: &incident_id,
                snapshot: None,
                maintenance: &self.maintenance,
                backend: self.backend.as_ref(),
                audit: &mut self.audit,
                cards: &mut self.cards,
                next_card_seq: &mut self.next_card_seq,
            })
            .await;
        self.process_tier2_reviews(&mut eval, review_now_ms).await;
        self.prune_cards();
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
            .run_llm_loop(runner::LlmLoopRequest {
                incident_id: None,
                system_prompt,
                user_prompt: &user_prompt,
                tools: &tools,
                initial_tier: ModelTier::Fast,
                readonly_only: true,
                maintenance_active: false,
                now_ms,
            })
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

/// Current UNIX timestamp in milliseconds.
pub use model::time::now_ms;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        playbooks::BoxFuture,
        policy::{Tier0Tool, Tier1Action, Tier2Action},
    };

    struct NoopBackend;
    impl ClusterBackend for NoopBackend {
        fn execute_tier0<'a>(
            &'a self,
            _: &'a Tier0Tool,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }
        fn execute_tier1<'a>(
            &'a self,
            _: &'a Tier1Action,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }
        fn execute_tier2_approved<'a>(
            &'a self,
            _: &'a Tier2Action,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }
    }

    fn card(id: &str, status: ApprovalCardStatus, ts: u64) -> HumanApprovalCard {
        HumanApprovalCard {
            card_id: id.into(),
            incident_id: Some(format!("inc-{id}")),
            action: Tier2Action::ForceFailover {
                group_id: "g1".into(),
                target_replica_id: "r2".into(),
                reason: "t".into(),
            },
            action_name: "ForceFailover".into(),
            blast_radius: "g".into(),
            rollback_hint: "fb".into(),
            evidence_summary: "t".into(),
            status,
            created_at_ms: ts,
            decided_at_ms: (status != ApprovalCardStatus::Pending).then_some(ts + 1),
            decided_by: None,
            decision_reason: None,
            dossier: None,
            ai_review: None,
        }
    }

    #[test]
    fn prune_cards_evicts_oldest_decided_while_preserving_pending() {
        let mut eng =
            AutopilotEngine::new(AutopilotConfig::default(), Arc::new(NoopBackend)).unwrap();
        use ApprovalCardStatus as S;
        eng.cards = vec![
            card("c-0-pending", S::Pending, 1),
            card("c-1-approved", S::Approved, 2),
            card("c-2-rejected", S::Rejected, 3),
            card("c-3-pending", S::Pending, 4),
            card("c-4-approved", S::Approved, 5),
        ];
        eng.prune_cards_with_limit(3);
        let ids: Vec<_> = eng
            .approval_cards()
            .iter()
            .map(|c| c.card_id.as_str())
            .collect();
        assert_eq!(ids, ["c-0-pending", "c-3-pending", "c-4-approved"]);

        eng.cards = (0..MAX_RETAINED_CARDS)
            .map(|i| {
                card(
                    &format!("card-{i:04}"),
                    if i == 10 || i == 500 {
                        S::Pending
                    } else if i % 2 == 0 {
                        S::Approved
                    } else {
                        S::Rejected
                    },
                    i as u64,
                )
            })
            .collect();
        eng.cards.push(card("card-extra", S::Pending, 9_999));
        eng.reject_card("card-extra", "alice", "superseded", 10_000)
            .unwrap();
        assert_eq!(eng.approval_cards().len(), MAX_RETAINED_CARDS);
        assert!(
            eng.approval_cards()
                .iter()
                .all(|c| c.card_id != "card-0000")
        );
        assert_eq!(
            eng.pending_cards()
                .iter()
                .map(|c| c.card_id.as_str())
                .collect::<Vec<_>>(),
            ["card-0010", "card-0500"]
        );
    }
}

#[cfg(test)]
mod error_mapping_tests {
    use super::AutopilotError;
    use model::{Error, ErrorKind};

    #[test]
    fn autopilot_errors_map_to_model_kinds_and_keep_messages() {
        let cases = [
            (
                AutopilotError::InvalidConfig("bad tier".into()),
                ErrorKind::InvalidArgument,
                Some("invalid autopilot config: bad tier"),
            ),
            (
                AutopilotError::LlmDisabled,
                ErrorKind::InvalidArgument,
                Some("autopilot LLM execution is disabled"),
            ),
            (
                AutopilotError::CardNotFound("c1".into()),
                ErrorKind::NotFound,
                None,
            ),
            (
                AutopilotError::CardAlreadyDecided("c1".into()),
                ErrorKind::Conflict,
                Some("approval card already decided"),
            ),
        ];
        for (src, kind, msg) in cases {
            let err = Error::from(src);
            assert_eq!(err.kind(), kind);
            assert_eq!(err.message(), msg);
        }
        for src in [
            AutopilotError::Provider("upstream 500".into()),
            AutopilotError::Backend("upstream 500".into()),
        ] {
            let err = Error::from(src);
            assert_eq!(err.kind(), ErrorKind::Backend);
            assert!(err.to_string().contains("upstream 500"));
        }
    }

    #[test]
    fn provider_errors_lift_into_engine_errors() {
        use crate::provider::ProviderError;
        assert_eq!(
            AutopilotError::from(ProviderError::Config("no model".into())),
            AutopilotError::InvalidConfig("no model".into())
        );
        assert_eq!(
            AutopilotError::from(ProviderError::Disabled),
            AutopilotError::Provider("autopilot LLM execution is disabled".into())
        );
        assert_eq!(
            AutopilotError::from(ProviderError::Http("503".into())),
            AutopilotError::Provider("autopilot HTTP error: 503".into())
        );
    }
}
