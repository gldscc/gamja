//! Open/Closed per-decision execution strategies and unified audit recording for the LLM runner.

use super::LoopRunContext;
use crate::{
    engine::AutopilotEngine,
    playbooks::BoxFuture,
    policy::{
        ActionTier, ApprovalCardStatus, HumanApprovalCard, PolicyDecision, Tier0Tool, Tier1Action,
        Tier2Action,
    },
    scrubber::{ScrubReport, scrub_json_value, scrub_outbound},
};
use std::sync::Arc;

/// Structured result produced by every [`DecisionStrategy`] for unified BLAKE3 audit logging.
pub(super) struct DecisionOutcome {
    pub(super) tier: ActionTier,
    pub(super) action_name: String,
    pub(super) audit_status: &'static str,
    pub(super) payload: String,
}

impl DecisionOutcome {
    pub(super) fn new(
        tier: ActionTier,
        action_name: impl Into<String>,
        audit_status: &'static str,
        payload: impl Into<String>,
    ) -> Self {
        Self {
            tier,
            action_name: action_name.into(),
            audit_status,
            payload: payload.into(),
        }
    }
}

/// Strategy contract for executing a single [`PolicyDecision`] variant.
pub(super) trait DecisionStrategy {
    fn execute<'a, 'ctx>(
        self,
        engine: &'a mut AutopilotEngine,
        ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a;
}

/// Execute any [`DecisionStrategy`], record its BLAKE3 audit entry, and return the tool payload.
pub(super) async fn execute_strategy<S: DecisionStrategy>(
    strategy: S,
    engine: &mut AutopilotEngine,
    actor: &str,
    ctx: &mut LoopRunContext<'_>,
) -> String {
    let outcome = strategy.execute(engine, ctx).await;
    engine.audit.append(
        ctx.now_ms,
        actor,
        outcome.tier,
        outcome.action_name,
        outcome.audit_status,
    );
    outcome.payload
}

/// Dispatch a [`PolicyDecision`] to its dedicated [`DecisionStrategy`] handler.
pub(super) async fn dispatch_policy_decision(
    engine: &mut AutopilotEngine,
    decision: PolicyDecision,
    actor: &str,
    ctx: &mut LoopRunContext<'_>,
) -> String {
    match decision {
        PolicyDecision::ForbiddenDataRead { tool_name, reason } => {
            execute_strategy(
                ForbiddenDataReadStrategy { tool_name, reason },
                engine,
                actor,
                ctx,
            )
            .await
        }
        PolicyDecision::ExecuteTier0(tool) => {
            execute_strategy(ExecuteTier0Strategy { tool }, engine, actor, ctx).await
        }
        PolicyDecision::ExecuteTier1(action) => {
            execute_strategy(ExecuteTier1Strategy { action }, engine, actor, ctx).await
        }
        PolicyDecision::SuppressedByMaintenance {
            action_name,
            reason,
        } => {
            execute_strategy(
                SuppressedByMaintenanceStrategy {
                    action_name,
                    reason,
                },
                engine,
                actor,
                ctx,
            )
            .await
        }
        PolicyDecision::DeniedBounds {
            action_name,
            reason,
        } => {
            execute_strategy(
                DeniedBoundsStrategy {
                    action_name,
                    reason,
                },
                engine,
                actor,
                ctx,
            )
            .await
        }
        PolicyDecision::RequiresHumanApproval {
            action,
            blast_radius,
            rollback_hint,
        } => {
            execute_strategy(
                RequiresHumanApprovalStrategy {
                    action,
                    blast_radius,
                    rollback_hint,
                },
                engine,
                actor,
                ctx,
            )
            .await
        }
    }
}

struct ForbiddenDataReadStrategy {
    tool_name: String,
    reason: String,
}

impl DecisionStrategy for ForbiddenDataReadStrategy {
    fn execute<'a, 'ctx>(
        self,
        _engine: &'a mut AutopilotEngine,
        ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            ctx.rejected_forbidden_tools.push(self.tool_name.clone());
            let payload = serde_json::json!({
                "error": "forbidden_data_read",
                "reason": self.reason,
            })
            .to_string();
            DecisionOutcome::new(
                ActionTier::Tier0ReadOnly,
                self.tool_name,
                "rejected_forbidden_tool",
                payload,
            )
        })
    }
}

struct ExecuteTier0Strategy {
    tool: Tier0Tool,
}

impl DecisionStrategy for ExecuteTier0Strategy {
    fn execute<'a, 'ctx>(
        self,
        engine: &'a mut AutopilotEngine,
        ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            let res = engine.backend.execute_tier0(&self.tool).await;
            let (status, payload) = finalize_backend_result(res, &mut ctx.total_scrub);
            DecisionOutcome::new(ActionTier::Tier0ReadOnly, self.tool.name(), status, payload)
        })
    }
}

struct ExecuteTier1Strategy {
    action: Tier1Action,
}

impl DecisionStrategy for ExecuteTier1Strategy {
    fn execute<'a, 'ctx>(
        self,
        engine: &'a mut AutopilotEngine,
        ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            let action_name = self.action.name();
            if ctx.readonly_only {
                return DecisionOutcome::new(
                    ActionTier::Tier1SafeAutonomous,
                    action_name,
                    "rejected_readonly_mode",
                    r#"{"error":"read_only_mode"}"#,
                );
            }

            let res = invoke_tier1_backend(engine, &self.action).await;
            let (status, payload) = finalize_backend_result(res, &mut ctx.total_scrub);
            DecisionOutcome::new(
                ActionTier::Tier1SafeAutonomous,
                action_name,
                status,
                payload,
            )
        })
    }
}

struct SuppressedByMaintenanceStrategy {
    action_name: String,
    reason: String,
}

impl DecisionStrategy for SuppressedByMaintenanceStrategy {
    fn execute<'a, 'ctx>(
        self,
        _engine: &'a mut AutopilotEngine,
        _ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            let payload = serde_json::json!({
                "status": "suppressed_maintenance",
                "reason": self.reason,
            })
            .to_string();
            DecisionOutcome::new(
                ActionTier::Tier1SafeAutonomous,
                self.action_name,
                "suppressed_maintenance",
                payload,
            )
        })
    }
}

struct DeniedBoundsStrategy {
    action_name: String,
    reason: String,
}

impl DecisionStrategy for DeniedBoundsStrategy {
    fn execute<'a, 'ctx>(
        self,
        _engine: &'a mut AutopilotEngine,
        _ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            let payload = serde_json::json!({
                "error": "denied_bounds",
                "reason": self.reason,
            })
            .to_string();
            DecisionOutcome::new(
                ActionTier::Tier1SafeAutonomous,
                self.action_name,
                "denied_bounds",
                payload,
            )
        })
    }
}

struct RequiresHumanApprovalStrategy {
    action: Tier2Action,
    blast_radius: String,
    rollback_hint: String,
}

impl DecisionStrategy for RequiresHumanApprovalStrategy {
    fn execute<'a, 'ctx>(
        self,
        engine: &'a mut AutopilotEngine,
        ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            let (card_id, action_name) = queue_human_approval_card(engine, ctx, self);
            let payload = serde_json::json!({
                "status": "blocked_requires_human_approval",
                "card_id": card_id,
                "message": "Tier-2 or unrecognized action blocked; queued for human approval.",
            })
            .to_string();
            DecisionOutcome::new(
                ActionTier::Tier2HumanApprovalRequired,
                action_name,
                "blocked_requires_human_approval",
                payload,
            )
        })
    }
}

async fn invoke_tier1_backend(
    engine: &AutopilotEngine,
    action: &Tier1Action,
) -> Result<serde_json::Value, String> {
    match action {
        Tier1Action::SealWormSnapshot { .. } => engine.backend.seal_worm_snapshot(action).await,
        Tier1Action::QuarantinePrincipal { .. } => {
            engine.backend.quarantine_principal(action).await
        }
        _ => engine.backend.execute_tier1(action).await,
    }
}

fn finalize_backend_result(
    res: Result<serde_json::Value, String>,
    total_scrub: &mut ScrubReport,
) -> (&'static str, String) {
    match res {
        Ok(val) => {
            let (scrubbed, report) = scrub_json_value(&val);
            total_scrub.merge(&report);
            ("executed", scrubbed.to_string())
        }
        Err(err) => (
            "backend_error",
            serde_json::json!({ "error": err }).to_string(),
        ),
    }
}

fn queue_human_approval_card(
    engine: &mut AutopilotEngine,
    ctx: &mut LoopRunContext<'_>,
    req: RequiresHumanApprovalStrategy,
) -> (String, String) {
    let card_id = format!("card-{:06}", engine.next_card_seq);
    engine.next_card_seq += 1;
    let action_name = req.action.name().to_owned();
    let summary = ctx
        .evidence_summary
        .get_or_insert_with(|| Arc::from(scrub_outbound(ctx.user_prompt).sanitized));
    let card = HumanApprovalCard {
        card_id: card_id.clone(),
        incident_id: ctx.incident_id.as_deref().map(str::to_owned),
        action: req.action,
        action_name: action_name.clone(),
        blast_radius: req.blast_radius,
        rollback_hint: req.rollback_hint,
        evidence_summary: summary.as_ref().to_owned(),
        status: ApprovalCardStatus::Pending,
        created_at_ms: ctx.now_ms,
        decided_at_ms: None,
        decided_by: None,
        decision_reason: None,
        dossier: None,
        ai_review: None,
    };
    engine.cards.push(card.clone());
    engine.prune_cards();
    ctx.blocked_cards.push(card);
    (card_id, action_name)
}
