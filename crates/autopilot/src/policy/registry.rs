//! Tool registry strictly excluding ALL data-body read operations.

use super::{ACTION_DESCRIPTORS, ActionTier, descriptor::tool_parameters_schema};
use serde::{Deserialize, Serialize};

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
