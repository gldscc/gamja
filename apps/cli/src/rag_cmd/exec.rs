//! Remote Console HTTP execution backend for `gamja rag ...`.

use super::parse::{ParsedRagCommand, RagAction};
use model::{Result, encoding::uri_encode};
use serde_json::json;

pub(super) fn execute(cmd: ParsedRagCommand) -> Result<()> {
    let format = cmd.format;
    let ep = cmd.backend.open_rag_backend()?;
    match cmd.action {
        RagAction::Create(req) => format.present(&ep.post("/create", &req)?),
        RagAction::List { bucket } => {
            let suffix = match &bucket {
                Some(b) => format!("?bucket={}", uri_encode(b.as_bytes())),
                None => String::new(),
            };
            format.present(&ep.get(&suffix)?)
        }
        RagAction::Status { policy_id } => {
            format.present(&ep.get(&format!("/{}", uri_encode(policy_id.as_bytes())))?)
        }
        RagAction::Delete { policy_id } => format.present(&ep.post(
            &format!("/{}/delete", uri_encode(policy_id.as_bytes())),
            &json!({}),
        )?),
    }
}
