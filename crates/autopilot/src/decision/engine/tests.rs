use super::*;
use crate::{
    coalescer::{AlertEvent, MaintenanceConflictGuard},
    decision::{DecisionRule, RuleActionSpec, RuleCondition, Tier2Template},
    playbooks::{BoxFuture, ClusterBackend, ExecutionContext},
    policy::{Tier0Tool, Tier1Action, Tier2Action},
};
use serde_json::Value;

struct Backend;

impl ClusterBackend for Backend {
    fn execute_tier0<'a>(&'a self, _: &'a Tier0Tool) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async { Ok(Value::Null) })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            match action {
                Tier1Action::AdjustScrubIops { .. } => Ok(Value::Null),
                Tier1Action::SetRebalanceThrottle { .. } => Err("busy".into()),
                _ => panic!("unexpected action"),
            }
        })
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        _: &'a Tier2Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        panic!("approval is required")
    }
}

async fn evaluate(engine: &mut DecisionEngine, kind: &str) -> DecisionEvalResult {
    let alert = AlertEvent {
        event_id: "event".into(),
        cluster: "cluster".into(),
        zone: "zone".into(),
        subject: "node-1".into(),
        event_type: kind.into(),
        severity: Default::default(),
        timestamp_ms: 1234,
        summary: String::new(),
        details: Value::Null,
    };
    engine
        .evaluate_alert(EvaluateAlertContext {
            alert: &alert,
            incident_id: "incident",
            snapshot: None,
            maintenance: &MaintenanceConflictGuard::new(),
            backend: &Backend,
            audit: &mut AuditLog::default(),
            cards: &mut Vec::new(),
            next_card_seq: &mut 1,
        })
        .await
        .unwrap()
}

fn rules() -> RuleSet {
    let kind = |value: &str| RuleCondition::KindContains {
        value: value.into(),
    };
    RuleSet {
        version: 1,
        rules: vec![DecisionRule {
            rule_id: "pressure".into(),
            title: "Reduce load".into(),
            root_cause: "High utilization".into(),
            priority: 1,
            confidence_pct: 92,
            condition: RuleCondition::Any {
                conditions: vec![
                    kind("other"),
                    RuleCondition::Any {
                        conditions: vec![kind("busy")],
                    },
                ],
            },
            action: RuleActionSpec::Tier1AndTier2 {
                tier1_actions: vec![
                    Tier1Action::AdjustScrubIops {
                        node_id: None,
                        iops_limit: 1000,
                    },
                    Tier1Action::SetRebalanceThrottle {
                        target: None,
                        mbps: 50,
                    },
                ],
                tier2_action: Tier2Template::DrainRack {
                    rack_id: Some("rack-1".into()),
                    reason: "pressure".into(),
                },
                verify_after_exec: false,
            },
            rollback_hint: "Restore limits".into(),
        }],
    }
}

#[tokio::test]
async fn nested_match_retains_metadata_and_partial_failure_after_reload() {
    let mut engine = DecisionEngine::new(rules());
    let result = evaluate(&mut engine, "busy").await;
    assert_eq!(engine.rules(), &rules());
    engine.reload_rules(RuleSet::default_builtin()).unwrap();

    let rx = result.prescription;
    assert_eq!(rx.rule_id, "pressure");
    assert_eq!(rx.title, "Reduce load");
    assert_eq!(rx.root_cause, "High utilization");
    assert_eq!(rx.confidence_pct, 92);
    assert_eq!(rx.rollback_hint, "Restore limits");
    assert_eq!(rx.tier, ActionTier::Tier2HumanApprovalRequired);
    assert_eq!(rx.status, PrescriptionStatus::Failed);
    assert_eq!(result.executed_tier1, ["AdjustScrubIops"]);
    assert_eq!(result.blocked_cards.len(), 1);
    assert_eq!(
        rx.approval_card_id.as_ref(),
        Some(&result.blocked_cards[0].card_id)
    );
    assert_eq!(engine.prescriptions(), &[rx]);
}

#[tokio::test]
async fn unmatched_alert_after_reload_records_only_default_advisory() {
    let mut engine = DecisionEngine::default();
    engine.reload_rules(rules()).unwrap();
    let result = evaluate(&mut engine, "idle").await;
    assert_eq!(result.prescription.rule_id, "builtin-default-advisory");
    assert_eq!(result.prescription.status, PrescriptionStatus::Advisory);
    assert!(result.executed_tier1.is_empty());
    assert!(result.blocked_cards.is_empty());
    assert_eq!(engine.prescriptions(), &[result.prescription]);
}
