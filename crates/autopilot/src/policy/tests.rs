use super::*;
use serde_json::json;

#[test]
fn forbidden_data_body_tools_rejected_and_absent_from_registry() {
    for tool in ToolRegistry::tier0_only_definitions() {
        assert!(!ToolRegistry::is_forbidden_normalized(&normalize_name(
            &tool.function.name
        )));
    }
    for name in [
        "get_object",
        "read_block",
        "read_table_row",
        "download_object",
        "download_shard",
    ] {
        assert!(matches!(
            PolicyGate::evaluate(name, &json!({}), false),
            PolicyDecision::ForbiddenDataRead { .. }
        ));
    }
}

#[test]
fn tier2_and_unknown_actions_never_auto_execute() {
    assert!(matches!(
        PolicyGate::evaluate(
            "DeleteBucketOrVolume",
            &json!({"target": "prod-bucket", "reason": "injected"}),
            false
        ),
        PolicyDecision::RequiresHumanApproval {
            action: Tier2Action::DeleteBucketOrVolume { .. },
            ..
        }
    ));
    assert!(matches!(
        PolicyGate::evaluate("mystery_shell_exec", &json!({"cmd": "rm -rf /"}), false),
        PolicyDecision::RequiresHumanApproval {
            action: Tier2Action::UnrecognizedAction { .. },
            ..
        }
    ));
}

#[test]
fn tier1_action_preserves_exact_external_json_wire_format() {
    let cases = [
        (
            Tier1Action::AdjustScrubIops {
                node_id: "node-1".to_owned(),
                iops_limit: 500,
            },
            json!({ "AdjustScrubIops": { "node_id": "node-1", "iops_limit": 500 } }),
        ),
        (
            Tier1Action::SetRebalanceThrottle {
                target: "zone-a".to_owned(),
                mbps: 120,
            },
            json!({ "SetRebalanceThrottle": { "target": "zone-a", "mbps": 120 } }),
        ),
        (
            Tier1Action::PromoteHealthyStandby {
                group_id: "pg-1".to_owned(),
                standby_replica_id: "node-3".to_owned(),
            },
            json!({ "PromoteHealthyStandby": { "group_id": "pg-1", "standby_replica_id": "node-3" } }),
        ),
        (
            Tier1Action::AcknowledgeResolvedAlert {
                incident_id: "inc-42".to_owned(),
                reason: "cleared".to_owned(),
            },
            json!({ "AcknowledgeResolvedAlert": { "incident_id": "inc-42", "reason": "cleared" } }),
        ),
        (
            Tier1Action::SealWormSnapshot {
                scope: "bucket-a".to_owned(),
                snapshot_id: "snap-1".to_owned(),
                base_generation: 9,
                retain_secs: 3600,
                principal_id: "user-1".to_owned(),
                reason: "burst".to_owned(),
            },
            json!({
                "SealWormSnapshot": {
                    "scope": "bucket-a",
                    "snapshot_id": "snap-1",
                    "base_generation": 9,
                    "retain_secs": 3600,
                    "principal_id": "user-1",
                    "reason": "burst"
                }
            }),
        ),
        (
            Tier1Action::QuarantinePrincipal {
                principal_id: "user-1".to_owned(),
                incident_id: "inc-42".to_owned(),
                worm_lock_id: None,
                reason: "ransomware".to_owned(),
            },
            json!({
                "QuarantinePrincipal": {
                    "principal_id": "user-1",
                    "incident_id": "inc-42",
                    "reason": "ransomware"
                }
            }),
        ),
        (
            Tier1Action::QuarantinePrincipal {
                principal_id: "user-1".to_owned(),
                incident_id: "inc-42".to_owned(),
                worm_lock_id: Some("lock-7".to_owned()),
                reason: "ransomware".to_owned(),
            },
            json!({
                "QuarantinePrincipal": {
                    "principal_id": "user-1",
                    "incident_id": "inc-42",
                    "worm_lock_id": "lock-7",
                    "reason": "ransomware"
                }
            }),
        ),
    ];

    for (action, expected_json) in cases {
        let encoded = serde_json::to_value(&action).unwrap();
        assert_eq!(encoded, expected_json);
        let decoded: Tier1Action = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, action);
    }
}

#[test]
fn action_descriptor_ssot_is_exhaustive_unique_and_cataloged_in_iam_actions() {
    use std::collections::HashSet;

    assert_eq!(ACTION_DESCRIPTORS.len(), ActionId::ALL.len());
    let mut wire_names = HashSet::new();
    let mut norm_names = HashSet::new();
    for (idx, desc) in ACTION_DESCRIPTORS.iter().enumerate() {
        assert_eq!(desc.id, ActionId::ALL[idx]);
        assert!(!desc.wire_name.is_empty());
        assert!(!desc.normalized_name.is_empty());
        assert!(!desc.description.is_empty());
        assert!(
            wire_names.insert(desc.wire_name),
            "duplicate wire_name: {}",
            desc.wire_name
        );
        assert!(
            norm_names.insert(desc.normalized_name),
            "duplicate normalized_name: {}",
            desc.normalized_name
        );
        assert!(
            contracts::iam_actions::lookup_action(desc.iam_action).is_some(),
            "uncataloged iam_action '{}' on {:?}",
            desc.iam_action,
            desc.id
        );
        assert_eq!(
            desc.requires_maintenance_guard,
            desc.is_mutating_cluster_op && !desc.is_security_containment
        );
        assert_eq!(
            desc.maintenance_scope == MaintenanceScopeKind::None,
            !desc.requires_maintenance_guard
        );
    }

    let tier0_samples = [
        Tier0Tool::GetClusterHealth,
        Tier0Tool::GetNodeMetrics { node_id: None },
        Tier0Tool::GetScrubStatus { target: None },
        Tier0Tool::ExplainPlacement {
            key_or_group: "rg-1".to_owned(),
        },
        Tier0Tool::ListLogMetadata {
            node_id: None,
            limit: None,
        },
    ];
    for t0 in &tier0_samples {
        assert_eq!(t0.name(), t0.descriptor().wire_name);
        assert_eq!(t0.descriptor().tier, ActionTier::Tier0ReadOnly);
    }

    let tier1_samples = [
        Tier1Action::AdjustScrubIops {
            node_id: "node-1".to_owned(),
            iops_limit: 500,
        },
        Tier1Action::SetRebalanceThrottle {
            target: "node-1".to_owned(),
            mbps: 100,
        },
        Tier1Action::PromoteHealthyStandby {
            group_id: "rg-1".to_owned(),
            standby_replica_id: "node-2".to_owned(),
        },
        Tier1Action::AcknowledgeResolvedAlert {
            incident_id: "inc-1".to_owned(),
            reason: "ok".to_owned(),
        },
        Tier1Action::SealWormSnapshot {
            scope: "bucket".to_owned(),
            snapshot_id: "snap-1".to_owned(),
            base_generation: 1,
            retain_secs: 60,
            principal_id: "u1".to_owned(),
            reason: "rw".to_owned(),
        },
        Tier1Action::QuarantinePrincipal {
            principal_id: "u1".to_owned(),
            incident_id: "inc-1".to_owned(),
            worm_lock_id: None,
            reason: "rw".to_owned(),
        },
    ];
    for t1 in &tier1_samples {
        let desc = t1.descriptor();
        assert_eq!(t1.name(), desc.wire_name);
        assert_eq!(desc.tier, ActionTier::Tier1SafeAutonomous);
        assert_eq!(
            lookup_descriptor_by_normalized(desc.normalized_name),
            Some(desc)
        );
    }

    let tier2_samples = [
        Tier2Action::DecommissionNode {
            node_id: "node-1".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::ForceFailover {
            group_id: "rg-1".to_owned(),
            target_replica_id: "node-2".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::DeleteBucketOrVolume {
            target: "b".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::ChangeErasurePolicy {
            target: "b".to_owned(),
            policy: "rs(4,2)".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::DrainRack {
            rack_id: "rack-a".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::UpgradeCommit {
            target_version: "2.0.0".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::RestoreWormSnapshot {
            lock_id: "lock-1".to_owned(),
            target_scope: "b".to_owned(),
            target_generation: 1,
            reason: "r".to_owned(),
        },
        Tier2Action::UnrecognizedAction {
            raw_name: "custom_unknown_tool".to_owned(),
            raw_args: json!({}),
        },
    ];
    for t2 in &tier2_samples {
        let desc = t2.descriptor();
        assert_eq!(desc.tier, ActionTier::Tier2HumanApprovalRequired);
        if !matches!(t2, Tier2Action::UnrecognizedAction { .. }) {
            assert_eq!(t2.name(), desc.wire_name);
            assert_eq!(
                lookup_descriptor_by_normalized(desc.normalized_name),
                Some(desc)
            );
        }
    }
}

#[tokio::test]
async fn a102_maintenance_guard_consistent_across_proposal_gate_and_card_approval() {
    use crate::{
        coalescer::{AlertEvent, MaintenanceKind, MaintenanceMarker},
        config::AutopilotConfig,
        decision::PrescriptionStatus,
        engine::AutopilotEngine,
        playbooks::{BoxFuture, ClusterBackend, ExecutionContext},
    };
    use contracts::events::EventSeverity;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    // 1. PolicyGate enforces ActionDescriptor::requires_maintenance_guard uniformly across Tier-1 & Tier-2.
    let guarded_tier1 = [
        Tier1Action::AdjustScrubIops {
            node_id: "node-1".to_owned(),
            iops_limit: 500,
        },
        Tier1Action::SetRebalanceThrottle {
            target: "node-1".to_owned(),
            mbps: 100,
        },
        Tier1Action::PromoteHealthyStandby {
            group_id: "rg-1".to_owned(),
            standby_replica_id: "node-2".to_owned(),
        },
    ];
    for act in &guarded_tier1 {
        assert!(act.requires_maintenance_guard());
        assert!(matches!(
            PolicyGate::evaluate(act.name(), &act.to_args_json(), false),
            PolicyDecision::ExecuteTier1(_)
        ));
        assert!(matches!(
            PolicyGate::evaluate(act.name(), &act.to_args_json(), true),
            PolicyDecision::SuppressedByMaintenance { .. }
        ));
    }

    let exempt_tier1 = [
        Tier1Action::AcknowledgeResolvedAlert {
            incident_id: "inc-1".to_owned(),
            reason: "ok".to_owned(),
        },
        Tier1Action::SealWormSnapshot {
            scope: "bucket".to_owned(),
            snapshot_id: "snap-1".to_owned(),
            base_generation: 1,
            retain_secs: 60,
            principal_id: "u1".to_owned(),
            reason: "rw".to_owned(),
        },
        Tier1Action::QuarantinePrincipal {
            principal_id: "u1".to_owned(),
            incident_id: "inc-1".to_owned(),
            worm_lock_id: None,
            reason: "rw".to_owned(),
        },
    ];
    for act in &exempt_tier1 {
        assert!(!act.requires_maintenance_guard());
        assert!(matches!(
            PolicyGate::evaluate(act.name(), &act.to_args_json(), true),
            PolicyDecision::ExecuteTier1(_)
        ));
    }

    let guarded_tier2 = [
        Tier2Action::DecommissionNode {
            node_id: "node-1".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::ForceFailover {
            group_id: "rg-1".to_owned(),
            target_replica_id: "node-2".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::DeleteBucketOrVolume {
            target: "b".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::ChangeErasurePolicy {
            target: "b".to_owned(),
            policy: "rs(4,2)".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::DrainRack {
            rack_id: "rack-a".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::UpgradeCommit {
            target_version: "2.0.0".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::UnrecognizedAction {
            raw_name: "unknown_op".to_owned(),
            raw_args: json!({}),
        },
    ];
    for act in &guarded_tier2 {
        assert!(act.requires_maintenance_guard());
        assert!(matches!(
            PolicyGate::evaluate(act.name(), &act.to_args_json(), false),
            PolicyDecision::RequiresHumanApproval { .. }
        ));
        assert!(matches!(
            PolicyGate::evaluate(act.name(), &act.to_args_json(), true),
            PolicyDecision::SuppressedByMaintenance { .. }
        ));
    }

    let exempt_tier2 = Tier2Action::RestoreWormSnapshot {
        lock_id: "lock-1".to_owned(),
        target_scope: "bucket".to_owned(),
        target_generation: 3,
        reason: "recover".to_owned(),
    };
    assert!(!exempt_tier2.requires_maintenance_guard());
    assert!(matches!(
        PolicyGate::evaluate(exempt_tier2.name(), &exempt_tier2.to_args_json(), true),
        PolicyDecision::RequiresHumanApproval { .. }
    ));

    // 2. Engine proposal & card approval enforce the exact same gate.
    #[derive(Default)]
    struct CountingBackend {
        tier2_execs: AtomicUsize,
    }
    impl ClusterBackend for CountingBackend {
        fn execute_tier0<'a>(
            &'a self,
            _: &'a Tier0Tool,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(json!({})) })
        }
        fn execute_tier1<'a>(
            &'a self,
            _: &'a Tier1Action,
            _: &'a ExecutionContext,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(json!({})) })
        }
        fn execute_tier2_approved<'a>(
            &'a self,
            _: &'a Tier2Action,
            _: &'a ExecutionContext,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            self.tier2_execs.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(json!({ "executed": true })) })
        }
    }

    let backend = Arc::new(CountingBackend::default());
    let mut eng = AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();
    let alert = AlertEvent {
        event_id: "ev-1".to_owned(),
        cluster: "prod".to_owned(),
        zone: "az-a".to_owned(),
        subject: "node-01".to_owned(),
        event_type: "io.gamja.node_degraded".to_owned(),
        severity: EventSeverity::Critical,
        timestamp_ms: 1_000,
        summary: "degraded".to_owned(),
        details: json!({ "offline_nodes": 1 }),
    };

    // Propose card while no maintenance is active -> PendingApproval.
    let eval = eng.decide_now(alert.clone()).await.unwrap();
    assert_eq!(
        eval.prescription.status,
        PrescriptionStatus::PendingApproval
    );
    let card_id = eval.blocked_cards[0].card_id.clone();

    // Activate maintenance on node-01 before operator approves -> approval fails closed and backend is untouched.
    eng.maintenance_guard_mut()
        .register_marker(MaintenanceMarker {
            marker_id: "m-node-01".to_owned(),
            kind: MaintenanceKind::Drain,
            cluster: "prod".to_owned(),
            zone: Some("az-a".to_owned()),
            subject: Some("node-01".to_owned()),
            started_at_ms: 500,
            expires_at_ms: Some(10_000),
            reason: "planned drain".to_owned(),
        });
    let err = eng
        .approve_card(&card_id, "sre-alice", 2_000)
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("suppressed during active maintenance"),
        "unexpected approval error: {err}"
    );
    assert_eq!(backend.tier2_execs.load(Ordering::SeqCst), 0);

    // Proposal during active maintenance also suppresses consistently without issuing a card.
    let suppressed = eng
        .decide_now(AlertEvent {
            event_id: "ev-2".to_owned(),
            timestamp_ms: 2_500,
            ..alert
        })
        .await
        .unwrap();
    assert_eq!(
        suppressed.prescription.status,
        PrescriptionStatus::SuppressedByMaintenance
    );
    assert!(suppressed.blocked_cards.is_empty());
}
