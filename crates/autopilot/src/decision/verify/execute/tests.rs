use super::*;
use crate::{
    audit::AuditLog,
    coalescer::{AlertEvent, MaintenanceConflictGuard},
    decision::{
        ClusterFeatureVector, RuleActionSpec, RuleSet, VerificationCheck,
        pipeline::evaluate_matched_rule,
    },
    playbooks::{BoxFuture, ClusterBackend},
    policy::Tier0Tool,
};
use contracts::events::EventSeverity;
use serde_json::Value;

#[derive(Clone, Copy)]
enum Check {
    Pass,
    RollBack,
    FailRollback,
    BackendError,
}

struct Backend {
    scrub: Check,
    rebalance: Check,
}

impl Backend {
    fn check(&self, action: &Tier1Action) -> Check {
        match action {
            Tier1Action::AdjustScrubIops { .. } => self.scrub,
            Tier1Action::SetRebalanceThrottle { .. } => self.rebalance,
            _ => panic!("unexpected action"),
        }
    }
}

impl ClusterBackend for Backend {
    fn execute_tier0<'a>(&'a self, _: &'a Tier0Tool) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async { Ok(Value::Null) })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
        exec: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        assert_eq!(exec.actor, "operator");
        Box::pin(async move {
            if matches!(self.check(action), Check::BackendError) {
                return Err("offline".into());
            }
            Ok(Value::Null)
        })
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        _: &'a Tier2Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        panic!("approval must remain pending")
    }

    fn verify_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
        _: &'a ClusterFeatureVector,
    ) -> BoxFuture<'a, Result<VerificationCheck, String>> {
        Box::pin(async move {
            Ok(VerificationCheck {
                passed: matches!(self.check(action), Check::Pass),
                reason: action.name().into(),
            })
        })
    }

    fn execute_rollback<'a>(
        &'a self,
        action: &'a Tier1Action,
        _: Option<&'a Tier1Action>,
        _: &'a str,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            match self.check(action) {
                Check::FailRollback => Err("offline".into()),
                Check::RollBack => Ok(Value::Null),
                Check::Pass | Check::BackendError => panic!("unexpected rollback"),
            }
        })
    }
}

async fn run_rule(
    action: RuleActionSpec,
    scrub: Check,
    rebalance: Check,
) -> (RuleExecOutcome, AuditLog) {
    let mut rule = RuleSet::default().rules.remove(0);
    rule.action = action;
    let mut audit = AuditLog::new();
    let ctx = RuleEvalContext {
        rule: &rule,
        alert: &AlertEvent {
            event_id: "alert".into(),
            cluster: "prod".into(),
            zone: "a".into(),
            subject: "node-1".into(),
            event_type: "degraded".into(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1,
            summary: "lag".into(),
            details: Value::Null,
        },
        incident_id: "incident",
        features: &ClusterFeatureVector::default(),
        evidence: None,
        maintenance: &MaintenanceConflictGuard::new(),
        maintenance_marker: None,
        backend: &Backend { scrub, rebalance },
        audit: &mut audit,
        actor: "operator",
        now_ms: 1,
        cards: &mut Vec::new(),
        next_card_seq: &mut 1,
    };
    let result = evaluate_matched_rule(ctx).await;
    assert_eq!(result.audit_seq, audit.head_seq());
    audit.verify_chain().unwrap();
    (result, audit)
}

fn scrub_action() -> Tier1Action<Option<String>> {
    Tier1Action::AdjustScrubIops {
        node_id: Some("node-1".into()),
        iops_limit: 500,
    }
}

async fn combined(scrub: Check, rebalance: Check, verify: bool) -> (RuleExecOutcome, AuditLog) {
    let action = RuleActionSpec::Tier1AndTier2 {
        tier1_actions: vec![
            scrub_action(),
            Tier1Action::SetRebalanceThrottle {
                target: Some("node-1".into()),
                mbps: 100,
            },
        ],
        tier2_action: Tier2Template::DecommissionNode {
            node_id: Some("node-1".into()),
            reason: "degraded".into(),
        },
        verify_after_exec: verify,
    };
    let (result, audit) = run_rule(action, scrub, rebalance).await;
    assert!(result.approval_card_id.is_some());
    (result, audit)
}

#[tokio::test]
async fn single_and_combined_dispatch_share_the_same_audit_prefix() {
    use Check::*;
    for (check, verify, status, expected) in [
        (
            Pass,
            true,
            PrescriptionStatus::Executed,
            &["executed", "verified_passed"][..],
        ),
        (Pass, false, PrescriptionStatus::Executed, &["executed"]),
        (
            RollBack,
            true,
            PrescriptionStatus::RolledBack,
            &["executed", "rolled_back"],
        ),
        (
            FailRollback,
            true,
            PrescriptionStatus::Failed,
            &["executed", "rollback_failed"],
        ),
        (
            BackendError,
            true,
            PrescriptionStatus::Failed,
            &["backend_error"],
        ),
    ] {
        let action = RuleActionSpec::Tier1 {
            action: scrub_action(),
            rollback_action: None,
            verify_after_exec: verify,
        };
        let (single, audit) = run_rule(action, check, Pass).await;
        assert_eq!(single.status, status);
        assert_eq!(
            audit
                .entries()
                .iter()
                .map(|e| e.status.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        let (multi, log) = combined(check, Pass, verify).await;
        for (i, entry) in audit.entries().iter().enumerate() {
            let step = &log.entries()[i];
            assert_eq!(
                (&entry.action, &entry.status, entry.seq),
                (&step.action, &step.status, step.seq)
            );
        }
        assert_eq!(log.entries()[expected.len()].action, "SetRebalanceThrottle");
        assert_eq!(
            log.entries().back().unwrap().status,
            "blocked_requires_human_approval"
        );
        if matches!(check, BackendError) {
            assert!(single.executed_tier1.is_empty());
            assert_eq!(single.verification, Some(VerificationOutcome::NotRequired));
            assert_eq!(multi.executed_tier1, ["SetRebalanceThrottle"]);
            assert_eq!(multi.status, PrescriptionStatus::Failed);
        } else {
            assert_eq!(single.executed_tier1, ["AdjustScrubIops"]);
            assert_eq!(
                multi.executed_tier1,
                ["AdjustScrubIops", "SetRebalanceThrottle"]
            );
            assert_eq!(single.verification, multi.verification);
        }
    }
}

#[tokio::test]
async fn later_pass_keeps_rollback_details_and_both_audit_events() {
    use Check::*;
    let reason = "AdjustScrubIops".to_owned();
    for (first, event, expected) in [
        (
            RollBack,
            "rolled_back",
            VerificationOutcome::RolledBack {
                reason: reason.clone(),
            },
        ),
        (
            FailRollback,
            "rollback_failed",
            VerificationOutcome::RollbackFailed {
                reason,
                rollback_error: "offline".into(),
            },
        ),
    ] {
        let (result, audit) = combined(first, Pass, true).await;
        assert_eq!(result.status, PrescriptionStatus::Failed);
        assert_eq!(result.verification, Some(expected));
        assert_eq!(
            audit
                .entries()
                .iter()
                .map(|e| e.status.as_str())
                .collect::<Vec<_>>(),
            [
                "executed",
                event,
                "executed",
                "verified_passed",
                "blocked_requires_human_approval"
            ]
        );
    }
}

#[tokio::test]
async fn worst_rollback_wins_with_first_reason_on_ties() {
    use Check::*;
    for (first, second, reason) in [
        (RollBack, FailRollback, "SetRebalanceThrottle"),
        (FailRollback, RollBack, "AdjustScrubIops"),
        (FailRollback, FailRollback, "AdjustScrubIops"),
    ] {
        let (result, _) = combined(first, second, true).await;
        assert_eq!(result.status, PrescriptionStatus::Failed);
        assert_eq!(
            result.verification,
            Some(VerificationOutcome::RollbackFailed {
                reason: reason.into(),
                rollback_error: "offline".into()
            })
        );
    }
}

#[tokio::test]
async fn successful_and_skipped_checks_leave_card_pending() {
    for (verify, expected) in [
        (
            true,
            VerificationOutcome::Passed {
                detail: "AdjustScrubIops".into(),
            },
        ),
        (false, VerificationOutcome::NotRequired),
    ] {
        let (result, _) = combined(Check::Pass, Check::Pass, verify).await;
        assert_eq!(result.status, PrescriptionStatus::PendingApproval);
        assert_eq!(result.verification, Some(expected));
    }
}
