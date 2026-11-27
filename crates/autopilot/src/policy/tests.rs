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
