//! Tool registry strictly excluding ALL data-body read operations.

use super::{ACTION_DESCRIPTORS, ActionTier, descriptor::tool_parameters_schema, normalize_name};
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
        ACTION_DESCRIPTORS
            .iter()
            .filter(|desc| desc.tier == ActionTier::Tier0ReadOnly)
            .map(|desc| {
                fn_def(
                    desc.wire_name,
                    desc.description,
                    tool_parameters_schema(desc.id),
                )
            })
            .collect()
    }

    /// Full allowed tool definitions for ticket triage (Tier-0 + bounded Tier-1 + deep escalation).
    /// Zero data-body read tools are ever registered.
    pub fn allowed_tool_definitions() -> Vec<ToolDefinition> {
        let mut defs = Self::tier0_only_definitions();
        defs.extend(
            ACTION_DESCRIPTORS
                .iter()
                .filter(|desc| desc.tier == ActionTier::Tier1SafeAutonomous)
                .map(|desc| {
                    fn_def(
                        desc.wire_name,
                        desc.description,
                        tool_parameters_schema(desc.id),
                    )
                }),
        );
        defs.push(fn_def(
            "escalate_deep_rca",
            "Escalate triage from fast model to deep RCA model when root cause is unclear or critical.",
            json!({
                "type": "object",
                "properties": { "reason": { "type": "string" } },
                "required": ["reason"]
            }),
        ));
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
