//! Hard Rust-enforced 3-Tier Policy Gate & Tool Registry for Autopilot.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fmt;

/// Minimum allowed scrub IOPS limit for autonomous adjustment.
pub const MIN_SCRUB_IOPS: u32 = 100;
/// Maximum allowed scrub IOPS limit for autonomous adjustment.
pub const MAX_SCRUB_IOPS: u32 = 50_000;
/// Minimum allowed rebalance throttle (MB/s).
pub const MIN_REBALANCE_MBPS: u32 = 10;
/// Maximum allowed rebalance throttle (MB/s).
pub const MAX_REBALANCE_MBPS: u32 = 1_000;

/// Strict 3-tier execution policy enforced in Rust before any action executes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionTier {
    Tier0ReadOnly,
    Tier1SafeAutonomous,
    Tier2HumanApprovalRequired,
}

impl ActionTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier0ReadOnly => "tier0_read_only",
            Self::Tier1SafeAutonomous => "tier1_safe_autonomous",
            Self::Tier2HumanApprovalRequired => "tier2_human_approval_required",
        }
    }
}

impl fmt::Display for ActionTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tier-0 read-only metadata tools. Zero user data/object/block/table payload reads exist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum Tier0Tool {
    GetClusterHealth,
    GetNodeMetrics {
        #[serde(default)]
        node_id: Option<String>,
    },
    GetScrubStatus {
        #[serde(default)]
        target: Option<String>,
    },
    ExplainPlacement {
        key_or_group: String,
    },
    ListLogMetadata {
        #[serde(default)]
        node_id: Option<String>,
        #[serde(default)]
        limit: Option<usize>,
    },
}

impl Tier0Tool {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::GetClusterHealth => "get_cluster_health",
            Self::GetNodeMetrics { .. } => "get_node_metrics",
            Self::GetScrubStatus { .. } => "get_scrub_status",
            Self::ExplainPlacement { .. } => "explain_placement",
            Self::ListLogMetadata { .. } => "list_log_metadata",
        }
    }
}

/// Tier-1 bounded safe autonomous operational actions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier1Action {
    AdjustScrubIops {
        node_id: String,
        iops_limit: u32,
    },
    SetRebalanceThrottle {
        target: String,
        mbps: u32,
    },
    PromoteHealthyStandby {
        group_id: String,
        standby_replica_id: String,
    },
    AcknowledgeResolvedAlert {
        incident_id: String,
        reason: String,
    },
}

impl Tier1Action {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::AdjustScrubIops { .. } => "AdjustScrubIops",
            Self::SetRebalanceThrottle { .. } => "SetRebalanceThrottle",
            Self::PromoteHealthyStandby { .. } => "PromoteHealthyStandby",
            Self::AcknowledgeResolvedAlert { .. } => "AcknowledgeResolvedAlert",
        }
    }

    pub const fn is_mutating_cluster_op(&self) -> bool {
        !matches!(self, Self::AcknowledgeResolvedAlert { .. })
    }

    pub fn validate_bounds(&self) -> Result<(), String> {
        match self {
            Self::AdjustScrubIops {
                node_id,
                iops_limit,
            } => {
                if node_id.trim().is_empty() {
                    return Err("AdjustScrubIops requires non-empty node_id".to_owned());
                }
                if !(MIN_SCRUB_IOPS..=MAX_SCRUB_IOPS).contains(iops_limit) {
                    return Err(format!(
                        "AdjustScrubIops iops_limit {iops_limit} out of bounds {MIN_SCRUB_IOPS}..={MAX_SCRUB_IOPS}"
                    ));
                }
            }
            Self::SetRebalanceThrottle { target, mbps } => {
                if target.trim().is_empty() {
                    return Err("SetRebalanceThrottle requires non-empty target".to_owned());
                }
                if !(MIN_REBALANCE_MBPS..=MAX_REBALANCE_MBPS).contains(mbps) {
                    return Err(format!(
                        "SetRebalanceThrottle mbps {mbps} out of bounds {MIN_REBALANCE_MBPS}..={MAX_REBALANCE_MBPS}"
                    ));
                }
            }
            Self::PromoteHealthyStandby {
                group_id,
                standby_replica_id,
            } => {
                if group_id.trim().is_empty() || standby_replica_id.trim().is_empty() {
                    return Err(
                        "PromoteHealthyStandby requires non-empty group_id and standby_replica_id"
                            .to_owned(),
                    );
                }
            }
            Self::AcknowledgeResolvedAlert { incident_id, .. } => {
                if incident_id.trim().is_empty() {
                    return Err(
                        "AcknowledgeResolvedAlert requires non-empty incident_id".to_owned()
                    );
                }
            }
        }
        Ok(())
    }
}

/// Tier-2 high-impact actions that ALWAYS require human approval and NEVER auto-execute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier2Action {
    DecommissionNode {
        node_id: String,
        reason: String,
    },
    ForceFailover {
        group_id: String,
        target_replica_id: String,
        reason: String,
    },
    DeleteBucketOrVolume {
        target: String,
        reason: String,
    },
    ChangeErasurePolicy {
        target: String,
        policy: String,
        reason: String,
    },
    DrainRack {
        rack_id: String,
        reason: String,
    },
    UpgradeCommit {
        target_version: String,
        reason: String,
    },
    UnrecognizedAction {
        raw_name: String,
        raw_args: serde_json::Value,
    },
}

impl Tier2Action {
    pub fn name(&self) -> &str {
        match self {
            Self::DecommissionNode { .. } => "DecommissionNode",
            Self::ForceFailover { .. } => "ForceFailover",
            Self::DeleteBucketOrVolume { .. } => "DeleteBucketOrVolume",
            Self::ChangeErasurePolicy { .. } => "ChangeErasurePolicy",
            Self::DrainRack { .. } => "DrainRack",
            Self::UpgradeCommit { .. } => "UpgradeCommit",
            Self::UnrecognizedAction { raw_name, .. } => raw_name.as_str(),
        }
    }

    pub fn blast_radius(&self) -> String {
        match self {
            Self::DecommissionNode { node_id, .. } => {
                format!("Permanent node removal and data evacuation for '{node_id}'")
            }
            Self::ForceFailover {
                group_id,
                target_replica_id,
                ..
            } => format!(
                "Forced Raft leadership/authority override on group '{group_id}' -> '{target_replica_id}'"
            ),
            Self::DeleteBucketOrVolume { target, .. } => {
                format!("Irreversible namespace/volume deletion on '{target}'")
            }
            Self::ChangeErasurePolicy { target, policy, .. } => {
                format!("Cluster erasure encoding policy change on '{target}' -> '{policy}'")
            }
            Self::DrainRack { rack_id, .. } => {
                format!("Multi-node rack-wide evacuation for rack '{rack_id}'")
            }
            Self::UpgradeCommit { target_version, .. } => {
                format!("Irreversible cluster feature-gate commit to '{target_version}'")
            }
            Self::UnrecognizedAction { raw_name, .. } => {
                format!("Unrecognized/malformed action '{raw_name}' escalated fail-closed")
            }
        }
    }

    pub fn rollback_hint(&self) -> String {
        match self {
            Self::DecommissionNode { node_id, .. } => {
                format!("Re-join '{node_id}' with fresh join token before shard GC completes")
            }
            Self::ForceFailover { group_id, .. } => {
                format!("Step down leader on '{group_id}' and restore original replica set")
            }
            Self::DeleteBucketOrVolume { .. } => {
                "No automatic rollback; restore from verified backup snapshot".to_owned()
            }
            Self::ChangeErasurePolicy { target, .. } => {
                format!("Revert placement/erasure policy on '{target}' before background restripe")
            }
            Self::DrainRack { rack_id, .. } => {
                format!("Uncordon nodes in rack '{rack_id}' and cancel pending evacuations")
            }
            Self::UpgradeCommit { .. } => {
                "Feature-gate commit is one-way; restore control-plane snapshot if required"
                    .to_owned()
            }
            Self::UnrecognizedAction { .. } => {
                "Inspect raw tool call parameters and reject if unexpected".to_owned()
            }
        }
    }
}

/// Lifecycle state of a [`HumanApprovalCard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalCardStatus {
    Pending,
    Approved,
    Rejected,
}

/// Human-in-the-loop approval request emitted whenever a Tier-2 or unknown action is proposed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanApprovalCard {
    pub card_id: String,
    pub incident_id: Option<String>,
    pub action: Tier2Action,
    pub action_name: String,
    pub blast_radius: String,
    pub rollback_hint: String,
    pub evidence_summary: String,
    pub status: ApprovalCardStatus,
    pub created_at_ms: u64,
    pub decided_at_ms: Option<u64>,
    pub decided_by: Option<String>,
    pub decision_reason: Option<String>,
}

/// JSON Schema tool definition sent in OpenAI/OpenRouter `tools` array.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    #[serde(rename = "type")]
    pub tool_type: String,
    pub function: FunctionSchema,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionSchema {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

/// Result of evaluating a proposed LLM tool call through [`PolicyGate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
    ExecuteTier0(Tier0Tool),
    ExecuteTier1(Tier1Action),
    SuppressedByMaintenance {
        action_name: String,
        reason: String,
    },
    DeniedBounds {
        action_name: String,
        reason: String,
    },
    ForbiddenDataRead {
        tool_name: String,
        reason: String,
    },
    RequiresHumanApproval {
        action: Tier2Action,
        blast_radius: String,
        rollback_hint: String,
    },
}

/// Tool registry strictly excluding ALL data-body read operations.
pub struct ToolRegistry;

impl ToolRegistry {
    /// Returns `true` if `name` attempts any forbidden data/payload read operation.
    pub fn is_forbidden_data_body_tool(name: &str) -> bool {
        let norm = normalize_name(name);
        if norm.starts_with("download_") || norm.starts_with("download") && norm != "download" {
            return true;
        }
        matches!(
            norm.as_str(),
            "get_object"
                | "read_block"
                | "read_table_row"
                | "read_object"
                | "get_block"
                | "read_file"
                | "read_chunk"
                | "read_shard"
                | "cat_object"
                | "fetch_object"
                | "fetch_payload"
                | "read_payload"
                | "dump_table"
                | "select_rows"
        )
    }

    /// Tier-0 read-only metadata tools ONLY (used for `ask_operator` Q&A).
    pub fn tier0_only_definitions() -> Vec<ToolDefinition> {
        vec![
            fn_def(
                "get_cluster_health",
                "Read cluster health summary and quorum status (metadata only).",
                json!({"type": "object", "properties": {}, "additionalProperties": false}),
            ),
            fn_def(
                "get_node_metrics",
                "Read node CPU/RAM/NVMe latency/IOPS metrics (metadata only).",
                json!({
                    "type": "object",
                    "properties": { "node_id": { "type": "string" } }
                }),
            ),
            fn_def(
                "get_scrub_status",
                "Read background bit-rot scrub status and mismatch counts (metadata only).",
                json!({
                    "type": "object",
                    "properties": { "target": { "type": "string" } }
                }),
            ),
            fn_def(
                "explain_placement",
                "Explain shard/replica placement for a key or replica group (metadata only).",
                json!({
                    "type": "object",
                    "properties": { "key_or_group": { "type": "string" } },
                    "required": ["key_or_group"]
                }),
            ),
            fn_def(
                "list_log_metadata",
                "List scrubbed event/log metadata summaries (no object/table payloads).",
                json!({
                    "type": "object",
                    "properties": {
                        "node_id": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                    }
                }),
            ),
        ]
    }

    /// Full allowed tool definitions for ticket triage (Tier-0 + bounded Tier-1 + deep escalation).
    /// Zero data-body read tools are ever registered.
    pub fn allowed_tool_definitions() -> Vec<ToolDefinition> {
        let mut defs = Self::tier0_only_definitions();
        defs.extend([
            fn_def(
                "AdjustScrubIops",
                "Safely adjust background scrub IOPS within bounds (100..=50000).",
                json!({
                    "type": "object",
                    "properties": {
                        "node_id": { "type": "string" },
                        "iops_limit": { "type": "integer", "minimum": 100, "maximum": 50000 }
                    },
                    "required": ["node_id", "iops_limit"]
                }),
            ),
            fn_def(
                "SetRebalanceThrottle",
                "Safely adjust cluster/zone rebalance bandwidth limit in MB/s (10..=1000).",
                json!({
                    "type": "object",
                    "properties": {
                        "target": { "type": "string" },
                        "mbps": { "type": "integer", "minimum": 10, "maximum": 1000 }
                    },
                    "required": ["target", "mbps"]
                }),
            ),
            fn_def(
                "PromoteHealthyStandby",
                "Promote a verified healthy standby replica in a group when no maintenance is active.",
                json!({
                    "type": "object",
                    "properties": {
                        "group_id": { "type": "string" },
                        "standby_replica_id": { "type": "string" }
                    },
                    "required": ["group_id", "standby_replica_id"]
                }),
            ),
            fn_def(
                "AcknowledgeResolvedAlert",
                "Acknowledge an already-resolved alert with an operational note.",
                json!({
                    "type": "object",
                    "properties": {
                        "incident_id": { "type": "string" },
                        "reason": { "type": "string" }
                    },
                    "required": ["incident_id", "reason"]
                }),
            ),
            fn_def(
                "escalate_deep_rca",
                "Escalate triage from fast model to deep RCA model when root cause is unclear or critical.",
                json!({
                    "type": "object",
                    "properties": { "reason": { "type": "string" } },
                    "required": ["reason"]
                }),
            ),
        ]);
        defs
    }
}

fn fn_def(name: &str, description: &str, parameters: serde_json::Value) -> ToolDefinition {
    ToolDefinition {
        tool_type: "function".to_owned(),
        function: FunctionSchema {
            name: name.to_owned(),
            description: description.to_owned(),
            parameters,
        },
    }
}

/// Hard Rust-enforced 3-Tier Policy Gate.
pub struct PolicyGate;

impl PolicyGate {
    /// Classify and validate an LLM tool call before any runtime execution can happen.
    pub fn evaluate(
        name: &str,
        args: &serde_json::Value,
        maintenance_active: bool,
    ) -> PolicyDecision {
        if ToolRegistry::is_forbidden_data_body_tool(name) {
            return PolicyDecision::ForbiddenDataRead {
                tool_name: name.to_owned(),
                reason: format!(
                    "data-body read tool '{name}' is explicitly forbidden at the tool registry level"
                ),
            };
        }

        let norm = normalize_name(name);
        match norm.as_str() {
            "get_cluster_health" => {
                return PolicyDecision::ExecuteTier0(Tier0Tool::GetClusterHealth);
            }
            "get_node_metrics" => {
                let node_id = opt_str(args, "node_id");
                return PolicyDecision::ExecuteTier0(Tier0Tool::GetNodeMetrics { node_id });
            }
            "get_scrub_status" => {
                let target = opt_str(args, "target").or_else(|| opt_str(args, "pool_or_node"));
                return PolicyDecision::ExecuteTier0(Tier0Tool::GetScrubStatus { target });
            }
            "explain_placement" => {
                if let Some(key_or_group) = req_str(args, "key_or_group") {
                    return PolicyDecision::ExecuteTier0(Tier0Tool::ExplainPlacement {
                        key_or_group,
                    });
                }
            }
            "list_log_metadata" => {
                let node_id = opt_str(args, "node_id");
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).clamp(1, 100));
                return PolicyDecision::ExecuteTier0(Tier0Tool::ListLogMetadata { node_id, limit });
            }
            "adjust_scrub_iops" => {
                if let (Some(node_id), Some(iops_limit)) = (
                    req_str(args, "node_id"),
                    args.get("iops_limit").and_then(|v| v.as_u64()),
                ) {
                    let action = Tier1Action::AdjustScrubIops {
                        node_id,
                        iops_limit: u32::try_from(iops_limit).unwrap_or(u32::MAX),
                    };
                    return gate_tier1(action, maintenance_active);
                }
            }
            "set_rebalance_throttle" => {
                if let (Some(target), Some(mbps)) = (
                    req_str(args, "target").or_else(|| req_str(args, "cluster_or_zone")),
                    args.get("mbps").and_then(|v| v.as_u64()),
                ) {
                    let action = Tier1Action::SetRebalanceThrottle {
                        target,
                        mbps: u32::try_from(mbps).unwrap_or(u32::MAX),
                    };
                    return gate_tier1(action, maintenance_active);
                }
            }
            "promote_healthy_standby" => {
                if let (Some(group_id), Some(standby_replica_id)) = (
                    req_str(args, "group_id"),
                    req_str(args, "standby_replica_id"),
                ) {
                    let action = Tier1Action::PromoteHealthyStandby {
                        group_id,
                        standby_replica_id,
                    };
                    return gate_tier1(action, maintenance_active);
                }
            }
            "acknowledge_resolved_alert" => {
                if let Some(incident_id) = req_str(args, "incident_id") {
                    let reason = opt_str(args, "reason").unwrap_or_default();
                    let action = Tier1Action::AcknowledgeResolvedAlert {
                        incident_id,
                        reason,
                    };
                    return gate_tier1(action, maintenance_active);
                }
            }
            _ => {}
        }

        let tier2 = parse_tier2_or_unrecognized(name, &norm, args);
        PolicyDecision::RequiresHumanApproval {
            blast_radius: tier2.blast_radius(),
            rollback_hint: tier2.rollback_hint(),
            action: tier2,
        }
    }
}

fn gate_tier1(action: Tier1Action, maintenance_active: bool) -> PolicyDecision {
    if let Err(reason) = action.validate_bounds() {
        return PolicyDecision::DeniedBounds {
            action_name: action.name().to_owned(),
            reason,
        };
    }
    if maintenance_active && action.is_mutating_cluster_op() {
        return PolicyDecision::SuppressedByMaintenance {
            action_name: action.name().to_owned(),
            reason: "autonomous mutating action suppressed during active maintenance window"
                .to_owned(),
        };
    }
    PolicyDecision::ExecuteTier1(action)
}

fn parse_tier2_or_unrecognized(
    raw_name: &str,
    norm: &str,
    args: &serde_json::Value,
) -> Tier2Action {
    let reason = opt_str(args, "reason").unwrap_or_else(|| "proposed by autopilot".to_owned());
    match norm {
        "decommission_node" => Tier2Action::DecommissionNode {
            node_id: opt_str(args, "node_id").unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        "force_failover" => Tier2Action::ForceFailover {
            group_id: opt_str(args, "group_id").unwrap_or_else(|| "unspecified".to_owned()),
            target_replica_id: opt_str(args, "target_replica_id")
                .unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        "delete_bucket_or_volume" => Tier2Action::DeleteBucketOrVolume {
            target: opt_str(args, "target")
                .or_else(|| opt_str(args, "bucket"))
                .or_else(|| opt_str(args, "volume"))
                .unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        "change_erasure_policy" => Tier2Action::ChangeErasurePolicy {
            target: opt_str(args, "target").unwrap_or_else(|| "cluster".to_owned()),
            policy: opt_str(args, "policy").unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        "drain_rack" => Tier2Action::DrainRack {
            rack_id: opt_str(args, "rack_id").unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        "upgrade_commit" => Tier2Action::UpgradeCommit {
            target_version: opt_str(args, "target_version")
                .unwrap_or_else(|| "unspecified".to_owned()),
            reason,
        },
        _ => Tier2Action::UnrecognizedAction {
            raw_name: raw_name.to_owned(),
            raw_args: args.clone(),
        },
    }
}

fn normalize_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (idx, ch) in name.trim().chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' {
            out.push('_');
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

fn opt_str(args: &serde_json::Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn req_str(args: &serde_json::Value, key: &str) -> Option<String> {
    opt_str(args, key)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
