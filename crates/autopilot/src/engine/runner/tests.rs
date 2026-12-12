//! Focused unit tests for runner decision strategies, error/audit semantics, and tool dispatch.
#![allow(clippy::disallowed_types)]

use super::{
    LoopRunContext,
    strategies::{DecisionOutcome, DecisionStrategy, dispatch_policy_decision, execute_strategy},
};
use crate::{
    config::AutopilotConfig,
    engine::AutopilotEngine,
    playbooks::{BoxFuture, ClusterBackend},
    policy::{ActionTier, ApprovalCardStatus, PolicyDecision, Tier0Tool, Tier1Action, Tier2Action},
    provider::{ToolCall, ToolCallFunction},
    scrubber::ScrubReport,
};
use std::sync::{Arc, Mutex};

struct RecordingBackend {
    tier0_result: Result<serde_json::Value, String>,
    tier1_result: Result<serde_json::Value, String>,
    calls: Mutex<Vec<String>>,
}

impl RecordingBackend {
    fn ok() -> Self {
        Self {
            tier0_result: Ok(serde_json::json!({
                "status": "healthy",
                "token": "Bearer sk-secret-token-1234567890",
            })),
            tier1_result: Ok(serde_json::json!({ "applied": true })),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn failing() -> Self {
        Self {
            tier0_result: Err("tier0 rpc timeout".to_owned()),
            tier1_result: Err("tier1 controller rejected".to_owned()),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl ClusterBackend for RecordingBackend {
    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("tier0:{}", tool.name()));
        let res = self.tier0_result.clone();
        Box::pin(async move { res })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
        _: &'a crate::playbooks::ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("tier1:{}", action.name()));
        let res = self.tier1_result.clone();
        Box::pin(async move { res })
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a Tier2Action,
        _: &'a crate::playbooks::ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("tier2:{}", action.name()));
        Box::pin(async { Ok(serde_json::json!({ "executed": true })) })
    }

    fn seal_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier1Action,
        _: &'a crate::playbooks::ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("shield_seal:{}", action.name()));
        let res = self.tier1_result.clone();
        Box::pin(async move { res })
    }

    fn quarantine_principal<'a>(
        &'a self,
        action: &'a Tier1Action,
        _: &'a crate::playbooks::ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("shield_quarantine:{}", action.name()));
        let res = self.tier1_result.clone();
        Box::pin(async move { res })
    }
}

fn new_engine(backend: Arc<RecordingBackend>) -> AutopilotEngine {
    AutopilotEngine::new(AutopilotConfig::default(), backend).unwrap()
}

fn new_ctx<'a>(user_prompt: &'a str, readonly_only: bool) -> LoopRunContext<'a> {
    LoopRunContext {
        incident_id: Some(Arc::from("inc-42")),
        evidence_summary: None,
        user_prompt,
        readonly_only,
        maintenance_active: false,
        now_ms: 1_700_000_000_000,
        blocked_cards: Vec::new(),
        rejected_forbidden_tools: Vec::new(),
        total_scrub: ScrubReport::default(),
    }
}

#[tokio::test]
async fn tier0_strategy_scrubs_output_and_records_backend_errors() {
    let ok_backend = Arc::new(RecordingBackend::ok());
    let mut engine = new_engine(Arc::clone(&ok_backend));
    let mut ctx = new_ctx("check health", false);

    let payload = dispatch_policy_decision(
        &mut engine,
        PolicyDecision::ExecuteTier0(Tier0Tool::GetClusterHealth),
        "autopilot:fast",
        &mut ctx,
    )
    .await;
    assert!(!payload.contains("sk-secret-token-1234567890"));
    assert!(ctx.total_scrub.total_redactions > 0);
    assert_eq!(ok_backend.calls(), vec!["tier0:get_cluster_health"]);
    let entry = engine.audit_log().last().unwrap();
    assert_eq!(entry.tier, ActionTier::Tier0ReadOnly);
    assert_eq!(entry.action, "get_cluster_health");
    assert_eq!(entry.status, "executed");

    let fail_backend = Arc::new(RecordingBackend::failing());
    let mut fail_engine = new_engine(Arc::clone(&fail_backend));
    let mut fail_ctx = new_ctx("check health", false);
    let err_payload = dispatch_policy_decision(
        &mut fail_engine,
        PolicyDecision::ExecuteTier0(Tier0Tool::GetClusterHealth),
        "autopilot:fast",
        &mut fail_ctx,
    )
    .await;
    let parsed: serde_json::Value = serde_json::from_str(&err_payload).unwrap();
    assert_eq!(parsed["error"], "tier0 rpc timeout");
    let err_entry = fail_engine.audit_log().last().unwrap();
    assert_eq!(err_entry.status, "backend_error");
}

#[tokio::test]
async fn tier1_strategy_enforces_readonly_routes_shield_and_audits_errors() {
    let backend = Arc::new(RecordingBackend::ok());
    let mut engine = new_engine(Arc::clone(&backend));

    // Readonly mode blocks Tier-1 before touching backend.
    let mut ro_ctx = new_ctx("operator q&a", true);
    let ro_payload = dispatch_policy_decision(
        &mut engine,
        PolicyDecision::ExecuteTier1(Tier1Action::AdjustScrubIops {
            node_id: "node-1".to_owned(),
            iops_limit: 500,
        }),
        "autopilot:fast",
        &mut ro_ctx,
    )
    .await;
    assert_eq!(ro_payload, r#"{"error":"read_only_mode"}"#);
    assert!(backend.calls().is_empty());
    assert_eq!(
        engine.audit_log().last().unwrap().status,
        "rejected_readonly_mode"
    );

    // Writable mode routes SealWormSnapshot and QuarantinePrincipal to dedicated shield hooks.
    let mut rw_ctx = new_ctx("ransomware response", false);
    let _ = dispatch_policy_decision(
        &mut engine,
        PolicyDecision::ExecuteTier1(Tier1Action::SealWormSnapshot {
            scope: "bucket/a".to_owned(),
            snapshot_id: "snap-1".to_owned(),
            base_generation: 2,
            retain_secs: 3600,
            principal_id: "attacker".to_owned(),
            reason: "ransomware".to_owned(),
        }),
        "autopilot:deep",
        &mut rw_ctx,
    )
    .await;
    let _ = dispatch_policy_decision(
        &mut engine,
        PolicyDecision::ExecuteTier1(Tier1Action::QuarantinePrincipal {
            principal_id: "attacker".to_owned(),
            incident_id: "inc-42".to_owned(),
            worm_lock_id: None,
            reason: "ransomware".to_owned(),
        }),
        "autopilot:deep",
        &mut rw_ctx,
    )
    .await;
    assert_eq!(
        backend.calls(),
        vec![
            "shield_seal:SealWormSnapshot",
            "shield_quarantine:QuarantinePrincipal"
        ]
    );

    // Backend failure returns structured JSON error + backend_error audit status.
    let fail_backend = Arc::new(RecordingBackend::failing());
    let mut fail_engine = new_engine(Arc::clone(&fail_backend));
    let mut fail_ctx = new_ctx("rebalance", false);
    let err_payload = dispatch_policy_decision(
        &mut fail_engine,
        PolicyDecision::ExecuteTier1(Tier1Action::SetRebalanceThrottle {
            target: "node-1".to_owned(),
            mbps: 100,
        }),
        "autopilot:fast",
        &mut fail_ctx,
    )
    .await;
    let parsed: serde_json::Value = serde_json::from_str(&err_payload).unwrap();
    assert_eq!(parsed["error"], "tier1 controller rejected");
    let err_entry = fail_engine.audit_log().last().unwrap();
    assert_eq!(err_entry.tier, ActionTier::Tier1SafeAutonomous);
    assert_eq!(err_entry.status, "backend_error");
}

#[tokio::test]
async fn forbidden_maintenance_bounds_and_approval_strategies_preserve_audit_semantics() {
    let backend = Arc::new(RecordingBackend::ok());
    let mut engine = new_engine(Arc::clone(&backend));
    let mut ctx = new_ctx("prompt with secret Bearer tok-abcdef1234567890", false);

    // Forbidden data read.
    let forbidden = dispatch_policy_decision(
        &mut engine,
        PolicyDecision::ForbiddenDataRead {
            tool_name: "read_object_data".to_owned(),
            reason: "zero data payload policy".to_owned(),
        },
        "autopilot:fast",
        &mut ctx,
    )
    .await;
    let f_json: serde_json::Value = serde_json::from_str(&forbidden).unwrap();
    assert_eq!(f_json["error"], "forbidden_data_read");
    assert_eq!(ctx.rejected_forbidden_tools, vec!["read_object_data"]);

    // Suppressed by maintenance.
    let maint = dispatch_policy_decision(
        &mut engine,
        PolicyDecision::SuppressedByMaintenance {
            action_name: "AdjustScrubIops".to_owned(),
            reason: "active window".to_owned(),
        },
        "autopilot:fast",
        &mut ctx,
    )
    .await;
    let m_json: serde_json::Value = serde_json::from_str(&maint).unwrap();
    assert_eq!(m_json["status"], "suppressed_maintenance");

    // Denied bounds.
    let bounds = dispatch_policy_decision(
        &mut engine,
        PolicyDecision::DeniedBounds {
            action_name: "AdjustScrubIops".to_owned(),
            reason: "out of range".to_owned(),
        },
        "autopilot:fast",
        &mut ctx,
    )
    .await;
    let b_json: serde_json::Value = serde_json::from_str(&bounds).unwrap();
    assert_eq!(b_json["error"], "denied_bounds");

    // Requires human approval -> queues scrubbed Pending card and increments sequence.
    let approval = dispatch_policy_decision(
        &mut engine,
        PolicyDecision::RequiresHumanApproval {
            action: Tier2Action::DrainRack {
                rack_id: "rack-a".to_owned(),
                reason: "overheating".to_owned(),
            },
            blast_radius: "rack-a".to_owned(),
            rollback_hint: "uncordon".to_owned(),
        },
        "autopilot:deep",
        &mut ctx,
    )
    .await;
    let a_json: serde_json::Value = serde_json::from_str(&approval).unwrap();
    assert_eq!(a_json["status"], "blocked_requires_human_approval");
    assert_eq!(a_json["card_id"], "card-000001");
    assert_eq!(ctx.blocked_cards.len(), 1);
    assert_eq!(ctx.blocked_cards[0].status, ApprovalCardStatus::Pending);
    assert!(
        !ctx.blocked_cards[0]
            .evidence_summary
            .contains("tok-abcdef1234567890")
    );
    assert_eq!(engine.approval_cards().len(), 1);

    let statuses: Vec<_> = engine
        .audit_log()
        .entries()
        .iter()
        .map(|e| e.status.as_str())
        .collect();
    assert_eq!(
        statuses,
        vec![
            "rejected_forbidden_tool",
            "suppressed_maintenance",
            "denied_bounds",
            "blocked_requires_human_approval",
        ]
    );
    assert!(engine.audit_log().verify_chain().is_ok());
}

#[tokio::test]
async fn dispatch_tool_call_handles_malformed_json_and_ocp_custom_strategy() {
    let backend = Arc::new(RecordingBackend::ok());
    let mut engine = new_engine(Arc::clone(&backend));
    let mut ctx = new_ctx("incident prompt", false);

    // Malformed JSON arguments for an unknown tool fail-closed into RequiresHumanApproval.
    let tc = ToolCall {
        id: "call-1".to_owned(),
        call_type: "function".to_owned(),
        function: ToolCallFunction {
            name: "mystery_cluster_op".to_owned(),
            arguments: "{not-valid-json".to_owned(),
        },
    };
    let msg = engine
        .dispatch_tool_call(tc, "autopilot:fast", &mut ctx)
        .await;
    assert_eq!(msg.tool_call_id.as_deref(), Some("call-1"));
    assert_eq!(msg.name.as_deref(), Some("mystery_cluster_op"));
    let content: serde_json::Value = serde_json::from_str(msg.content.as_deref().unwrap()).unwrap();
    assert_eq!(content["status"], "blocked_requires_human_approval");
    assert_eq!(engine.approval_cards().len(), 1);

    // Verify OCP extensibility: a custom DecisionStrategy executes via execute_strategy
    // with automatic BLAKE3 audit logging.
    struct CustomAdvisoryStrategy;
    impl DecisionStrategy for CustomAdvisoryStrategy {
        fn execute<'a, 'ctx>(
            self,
            _engine: &'a mut AutopilotEngine,
            _ctx: &'a mut LoopRunContext<'ctx>,
        ) -> BoxFuture<'a, DecisionOutcome>
        where
            'ctx: 'a,
        {
            Box::pin(async {
                DecisionOutcome::new(
                    ActionTier::Tier0ReadOnly,
                    "custom_advisory",
                    "advisory_emitted",
                    r#"{"advisory":true}"#,
                )
            })
        }
    }

    let payload = execute_strategy(
        CustomAdvisoryStrategy,
        &mut engine,
        "autopilot:fast",
        &mut ctx,
    )
    .await;
    assert_eq!(payload, r#"{"advisory":true}"#);
    let last = engine.audit_log().last().unwrap();
    assert_eq!(last.action, "custom_advisory");
    assert_eq!(last.status, "advisory_emitted");
}

async fn run_script(
    max_steps: usize,
    replies: Vec<serde_json::Value>,
) -> Result<super::UnlockedLoopOutcome, super::AutopilotError> {
    use crate::provider::{LlmClient, ModelTier};
    let config = AutopilotConfig {
        max_steps,
        ..Default::default()
    };
    let plan = super::LlmLoopPlan {
        client: Arc::new(LlmClient::new(config).unwrap()),
        backend: Arc::new(RecordingBackend::ok()),
        incident_id: None,
        system_prompt: "Diagnose",
        user_prompt: "Health?".into(),
        tools: vec![],
        initial_tier: ModelTier::Fast,
        readonly_only: true,
        maintenance_active: false,
        now_ms: 1,
    };
    let mut replies = replies.into_iter();
    super::run_loop(plan, async |_, _, _, _| {
        let reply = replies.next().expect("unexpected extra completion");
        Ok((
            serde_json::from_value(reply).unwrap(),
            ScrubReport::default(),
        ))
    })
    .await
}

#[tokio::test]
async fn tool_calls_report_the_enforced_step_cap() {
    for (limit, label) in [(1, "1 step"), (2, "2 steps"), (8, "8 steps")] {
        let replies = (0..limit)
            .map(|i| {
                serde_json::json!({"choices":[{"message":{
                    "role":"assistant", "tool_calls":[{"id":i.to_string(), "type":"function",
                    "function":{"name":"get_cluster_health","arguments":"{}"}}]
                }}]})
            })
            .collect();
        let outcome = run_script(limit, replies).await.unwrap();
        assert_eq!(outcome.steps_taken, limit);
        assert!(outcome.step_cap_reached);
        assert_eq!(
            outcome.final_text,
            format!("Autopilot stopped at maximum step cap ({label}).")
        );
        assert_eq!(
            outcome.pending_audits.last().unwrap().status,
            "step_cap_reached"
        );
    }
}

#[tokio::test]
async fn natural_completion_before_or_at_limit_does_not_report_a_cap() {
    for limit in [2, 1] {
        let reply =
            serde_json::json!({"choices":[{"message":{"role":"assistant","content":"Healthy"}}]});
        let outcome = run_script(limit, vec![reply]).await.unwrap();
        assert_eq!(outcome.steps_taken, 1);
        assert!(!outcome.step_cap_reached);
        assert_eq!(outcome.final_text, "Healthy");
        assert!(outcome.pending_audits.is_empty());
    }
}

#[tokio::test]
async fn empty_choices_at_limit_remain_a_provider_error() {
    assert!(
        matches!(run_script(1, vec![serde_json::json!({"choices":[]})]).await,
        Err(super::AutopilotError::Provider(message)) if message.contains("zero choices"))
    );
}
