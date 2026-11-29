use super::{AutopilotEngine, AutopilotError};
use crate::{
    audit::AuditLog,
    config::MAX_AGENT_STEPS,
    decision::{DecisionPrescription, PrescriptionStatus},
    policy::{
        ActionTier, ApprovalCardStatus, HumanApprovalCard, PolicyDecision, PolicyGate,
        ToolDefinition,
    },
    provider::{ChatMessage, ModelTier, ToolCall},
    scrubber::{ScrubReport, scrub_json_value, scrub_outbound},
};
use std::{fmt::Write as _, sync::Arc};

pub(super) struct LoopOutcome {
    pub model_used: String,
    pub escalated_to_deep: bool,
    pub steps_taken: usize,
    pub step_cap_reached: bool,
    pub final_text: String,
    pub blocked_cards: Vec<HumanApprovalCard>,
    pub rejected_forbidden_tools: Vec<String>,
    pub scrub_report: ScrubReport,
}

pub(super) struct LlmLoopRequest<'a> {
    pub incident_id: Option<&'a str>,
    pub system_prompt: &'a str,
    pub user_prompt: &'a str,
    pub tools: &'a [ToolDefinition],
    pub initial_tier: ModelTier,
    pub readonly_only: bool,
    pub maintenance_active: bool,
    pub now_ms: u64,
}

impl AutopilotEngine {
    pub(super) async fn run_llm_loop(
        &mut self,
        req: LlmLoopRequest<'_>,
    ) -> Result<LoopOutcome, AutopilotError> {
        let LlmLoopRequest {
            incident_id,
            system_prompt,
            user_prompt,
            tools,
            initial_tier,
            readonly_only,
            maintenance_active,
            now_ms,
        } = req;
        let max_steps = self
            .client
            .config()
            .effective_max_steps()
            .min(MAX_AGENT_STEPS);
        let mut tier = initial_tier;
        let mut escalated_to_deep = tier == ModelTier::Deep;
        let mut messages = vec![
            ChatMessage::system(system_prompt),
            ChatMessage::user(user_prompt),
        ];
        let mut ctx = LoopRunContext {
            incident_id: incident_id.map(Arc::from),
            evidence_summary: None,
            user_prompt,
            readonly_only,
            maintenance_active,
            now_ms,
            blocked_cards: Vec::new(),
            rejected_forbidden_tools: Vec::new(),
            total_scrub: ScrubReport::default(),
        };
        let mut steps_taken = 0;
        let mut final_text = String::new();
        let mut step_cap_reached = false;

        while steps_taken < max_steps {
            steps_taken += 1;
            let actor = AuditLog::autopilot_actor(tier.model_name(self.client.config()));

            let (resp, req_scrub) = self
                .client
                .chat_completion(tier, &messages, tools)
                .await
                .map_err(|e| AutopilotError::Provider(e.to_string()))?;
            ctx.total_scrub.merge(&req_scrub);

            let Some(choice) = resp.choices.into_iter().next() else {
                return Err(AutopilotError::Provider(
                    "LLM response contained zero choices".to_owned(),
                ));
            };

            let assistant_msg = choice.message;
            let has_calls = assistant_msg
                .tool_calls
                .as_ref()
                .is_some_and(|c| !c.is_empty());

            if !has_calls {
                let content_ref = assistant_msg.content.as_deref().unwrap_or("");
                if tier == ModelTier::Fast
                    && requests_deep_escalation(content_ref)
                    && steps_taken < max_steps
                {
                    tier = ModelTier::Deep;
                    escalated_to_deep = true;
                    self.audit.append(
                        now_ms,
                        actor,
                        ActionTier::Tier0ReadOnly,
                        "escalate_deep_rca",
                        "escalated_to_deep",
                    );
                    messages.push(assistant_msg);
                    messages.push(ChatMessage::user(
                        "Escalated to deep RCA model. Provide final root-cause analysis and safe recommendation.",
                    ));
                    continue;
                }
                final_text = scrub_outbound(content_ref).sanitized;
                break;
            }

            let calls = assistant_msg.tool_calls.clone().unwrap_or_default();
            messages.push(assistant_msg);

            for tc in calls {
                if tc.function.name == "escalate_deep_rca" {
                    tier = ModelTier::Deep;
                    escalated_to_deep = true;
                    self.audit.append(
                        now_ms,
                        actor.as_str(),
                        ActionTier::Tier0ReadOnly,
                        "escalate_deep_rca",
                        "escalated_to_deep",
                    );
                    messages.push(ChatMessage::tool_result(
                        tc.id,
                        tc.function.name,
                        r#"{"status":"escalated_to_deep"}"#,
                    ));
                    continue;
                }
                let result_msg = self.dispatch_tool_call(tc, &actor, &mut ctx).await;
                messages.push(result_msg);
            }

            if steps_taken == max_steps {
                step_cap_reached = true;
                self.audit.append(
                    now_ms,
                    AuditLog::autopilot_actor(tier.model_name(self.client.config())),
                    ActionTier::Tier0ReadOnly,
                    "agent_loop",
                    "step_cap_reached",
                );
                if final_text.is_empty() {
                    final_text = "Autopilot stopped at maximum step cap (8 steps).".to_owned();
                }
            }
        }

        let model_used = tier.model_name(self.client.config()).to_owned();
        Ok(LoopOutcome {
            model_used,
            escalated_to_deep,
            steps_taken,
            step_cap_reached,
            final_text,
            blocked_cards: ctx.blocked_cards,
            rejected_forbidden_tools: ctx.rejected_forbidden_tools,
            scrub_report: ctx.total_scrub,
        })
    }

    async fn dispatch_tool_call(
        &mut self,
        tc: ToolCall,
        actor: &str,
        ctx: &mut LoopRunContext<'_>,
    ) -> ChatMessage {
        let raw_name = tc.function.name;
        let parsed_args: serde_json::Value = serde_json::from_str(&tc.function.arguments)
            .unwrap_or_else(|_| serde_json::json!({ "raw": tc.function.arguments }));
        let decision = PolicyGate::evaluate(&raw_name, &parsed_args, ctx.maintenance_active);

        let payload = match decision {
            PolicyDecision::ForbiddenDataRead { tool_name, reason } => {
                ctx.rejected_forbidden_tools.push(tool_name.clone());
                self.audit.append(
                    ctx.now_ms,
                    actor,
                    ActionTier::Tier0ReadOnly,
                    tool_name,
                    "rejected_forbidden_tool",
                );
                serde_json::json!({ "error": "forbidden_data_read", "reason": reason }).to_string()
            }
            PolicyDecision::ExecuteTier0(t0) => {
                let res = self.backend.execute_tier0(&t0).await;
                let (status, payload) = match res {
                    Ok(val) => {
                        let (scrubbed, r) = scrub_json_value(&val);
                        ctx.total_scrub.merge(&r);
                        ("executed", scrubbed.to_string())
                    }
                    Err(e) => (
                        "backend_error",
                        serde_json::json!({ "error": e }).to_string(),
                    ),
                };
                self.audit.append(
                    ctx.now_ms,
                    actor,
                    ActionTier::Tier0ReadOnly,
                    t0.name(),
                    status,
                );
                payload
            }
            PolicyDecision::ExecuteTier1(t1) if ctx.readonly_only => {
                self.audit.append(
                    ctx.now_ms,
                    actor,
                    ActionTier::Tier1SafeAutonomous,
                    t1.name(),
                    "rejected_readonly_mode",
                );
                r#"{"error":"read_only_mode"}"#.to_owned()
            }
            PolicyDecision::ExecuteTier1(t1) => {
                let action_name = t1.name();
                let res = match &t1 {
                    crate::policy::Tier1Action::SealWormSnapshot { .. } => {
                        self.backend.seal_worm_snapshot(&t1).await
                    }
                    crate::policy::Tier1Action::QuarantinePrincipal { .. } => {
                        self.backend.quarantine_principal(&t1).await
                    }
                    _ => self.backend.execute_tier1(&t1).await,
                };
                let (status, payload) = match res {
                    Ok(val) => {
                        let (scrubbed, r) = scrub_json_value(&val);
                        ctx.total_scrub.merge(&r);
                        ("executed", scrubbed.to_string())
                    }
                    Err(e) => (
                        "backend_error",
                        serde_json::json!({ "error": e }).to_string(),
                    ),
                };
                self.audit.append(
                    ctx.now_ms,
                    actor,
                    ActionTier::Tier1SafeAutonomous,
                    action_name,
                    status,
                );
                payload
            }
            PolicyDecision::SuppressedByMaintenance {
                action_name,
                reason,
            } => {
                self.audit.append(
                    ctx.now_ms,
                    actor,
                    ActionTier::Tier1SafeAutonomous,
                    action_name,
                    "suppressed_maintenance",
                );
                serde_json::json!({ "status": "suppressed_maintenance", "reason": reason })
                    .to_string()
            }
            PolicyDecision::DeniedBounds {
                action_name,
                reason,
            } => {
                self.audit.append(
                    ctx.now_ms,
                    actor,
                    ActionTier::Tier1SafeAutonomous,
                    action_name,
                    "denied_bounds",
                );
                serde_json::json!({ "error": "denied_bounds", "reason": reason }).to_string()
            }
            PolicyDecision::RequiresHumanApproval {
                action,
                blast_radius,
                rollback_hint,
            } => {
                let card_id = format!("card-{:06}", self.next_card_seq);
                self.next_card_seq += 1;
                let action_name = action.name().to_owned();
                let summary = ctx
                    .evidence_summary
                    .get_or_insert_with(|| Arc::from(scrub_outbound(ctx.user_prompt).sanitized));
                let card = HumanApprovalCard {
                    card_id: card_id.clone(),
                    incident_id: ctx.incident_id.as_deref().map(str::to_owned),
                    action,
                    action_name: action_name.clone(),
                    blast_radius,
                    rollback_hint,
                    evidence_summary: summary.as_ref().to_owned(),
                    status: ApprovalCardStatus::Pending,
                    created_at_ms: ctx.now_ms,
                    decided_at_ms: None,
                    decided_by: None,
                    decision_reason: None,
                    dossier: None,
                    ai_review: None,
                };
                self.cards.push(card.clone());
                self.prune_cards();
                ctx.blocked_cards.push(card);
                self.audit.append(
                    ctx.now_ms,
                    actor,
                    ActionTier::Tier2HumanApprovalRequired,
                    action_name,
                    "blocked_requires_human_approval",
                );
                serde_json::json!({
                    "status": "blocked_requires_human_approval",
                    "card_id": card_id,
                    "message": "Tier-2 or unrecognized action blocked; queued for human approval."
                })
                .to_string()
            }
        };

        ChatMessage::tool_result(tc.id, raw_name, payload)
    }
}

struct LoopRunContext<'a> {
    incident_id: Option<Arc<str>>,
    evidence_summary: Option<Arc<str>>,
    user_prompt: &'a str,
    readonly_only: bool,
    maintenance_active: bool,
    now_ms: u64,
    blocked_cards: Vec<HumanApprovalCard>,
    rejected_forbidden_tools: Vec<String>,
    total_scrub: ScrubReport,
}

fn requests_deep_escalation(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    lower.contains("escalate_deep_rca")
        || lower.contains("\"needs_deep_rca\":true")
        || lower.contains("\"needs_deep_rca\": true")
}

pub(super) fn build_grounded_native_context(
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

pub(super) fn build_native_fallback_answer(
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
