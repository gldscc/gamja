//! Storage-Native Auto-RAG CLI subcommands: `gamja rag {create, list, status, delete}`
//! directly over cluster mTLS `:7000` (`AutoRagClient` via `AgentPool`).

mod exec;
mod parse;

use crate::{output::OutputFormat, remote::ConnectionFlags};
use model::Result;
use std::ffi::OsString;

/// Parse and execute `gamja rag ...` subcommands.
pub fn run(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    if let Some(cmd) = parse::parse_args(args, format)? {
        exec::execute(conn, cmd)?;
    }
    Ok(())
}
