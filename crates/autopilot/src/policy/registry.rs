//! Tool registry strictly excluding ALL data-body read operations.

use super::normalize_name;
use serde::{Deserialize, Serialize};
use serde_json::json;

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

/// Tool registry strictly excluding ALL data-body read operations.
pub struct ToolRegistry;

impl ToolRegistry {
    /// Returns `true` if `name` attempts any forbidden data/payload read operation.
    pub fn is_forbidden_data_body_tool(name: &str) -> bool {
        let norm = normalize_name(name);
        Self::is_forbidden_normalized(&norm)
    }

    pub(crate) fn is_forbidden_normalized(norm: &str) -> bool {
        if norm.starts_with("download_") || (norm.starts_with("download") && norm != "download") {
            return true;
        }
        matches!(
            norm,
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
                "SealWormSnapshot",
                "Seal a fail-closed immutable WORM retention lock over a pre-infection snapshot.",
                json!({
                    "type": "object",
                    "properties": {
                        "scope": { "type": "string" },
                        "snapshot_id": { "type": "string" },
                        "base_generation": { "type": "integer", "minimum": 0 },
                        "retain_secs": { "type": "integer", "minimum": 1 },
                        "principal_id": { "type": "string" },
                        "reason": { "type": "string" }
                    },
                    "required": ["scope", "snapshot_id", "principal_id"]
                }),
            ),
            fn_def(
                "QuarantinePrincipal",
                "Quarantine a principal in the wait-free auth quarantine set.",
                json!({
                    "type": "object",
                    "properties": {
                        "principal_id": { "type": "string" },
                        "incident_id": { "type": "string" },
                        "worm_lock_id": { "type": "string" },
                        "reason": { "type": "string" }
                    },
                    "required": ["principal_id", "incident_id"]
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
