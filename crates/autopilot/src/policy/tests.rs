use super::*;
use serde_json::json;

#[test]
fn forbidden_data_body_tools_rejected_and_absent_from_registry() {
    for tool in ToolRegistry::allowed_tool_definitions() {
        assert!(!ToolRegistry::is_forbidden_data_body_tool(
            &tool.function.name
        ));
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
