//! LLM agent loop runner and policy-gated tool-call dispatch for [`AutopilotEngine`].

mod context;
mod strategies;
#[cfg(test)]
mod tests;

pub(super) use context::{build_grounded_native_context, build_native_fallback_answer};

use super::{AutopilotEngine, AutopilotError};
use crate::{
    audit::AuditLog,
    config::MAX_AGENT_STEPS,
    policy::{ActionTier, HumanApprovalCard, PolicyGate, ToolDefinition},
    provider::{ChatMessage, ModelTier, ToolCall},
    scrubber::{ScrubReport, scrub_outbound},
};
use std::sync::Arc;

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

pub(super) struct LoopRunContext<'a> {
    pub(super) incident_id: Option<Arc<str>>,
    pub(super) evidence_summary: Option<Arc<str>>,
    pub(super) user_prompt: &'a str,
    pub(super) readonly_only: bool,
    pub(super) maintenance_active: bool,
    pub(super) now_ms: u64,
    pub(super) blocked_cards: Vec<HumanApprovalCard>,
    pub(super) rejected_forbidden_tools: Vec<String>,
    pub(super) total_scrub: ScrubReport,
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
                    self.record_deep_escalation(now_ms, &actor);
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
                    self.record_deep_escalation(now_ms, &actor);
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

    fn record_deep_escalation(&mut self, now_ms: u64, actor: &str) {
        self.audit.append(
            now_ms,
            actor,
            ActionTier::Tier0ReadOnly,
            "escalate_deep_rca",
            "escalated_to_deep",
        );
    }

    pub(super) async fn dispatch_tool_call(
        &mut self,
        tc: ToolCall,
        actor: &str,
        ctx: &mut LoopRunContext<'_>,
    ) -> ChatMessage {
        let raw_name = tc.function.name;
        let parsed_args: serde_json::Value = serde_json::from_str(&tc.function.arguments)
            .unwrap_or_else(|_| serde_json::json!({ "raw": tc.function.arguments }));
        let decision = PolicyGate::evaluate(&raw_name, &parsed_args, ctx.maintenance_active);
        let payload = strategies::dispatch_policy_decision(self, decision, actor, ctx).await;
        ChatMessage::tool_result(tc.id, raw_name, payload)
    }
}

fn requests_deep_escalation(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    lower.contains("escalate_deep_rca")
        || lower.contains("\"needs_deep_rca\":true")
        || lower.contains("\"needs_deep_rca\": true")
}
