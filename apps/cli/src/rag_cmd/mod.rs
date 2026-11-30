//! Storage-Native Auto-RAG CLI subcommands: `gamja rag {create, list, status, delete}`.

mod exec;
mod parse;

pub use parse::RAG_USAGE;

use crate::{output::OutputFormat, remote::ConnectionFlags};
use model::Result;
use std::ffi::OsString;

/// Parse and execute `gamja rag ...` subcommands.
pub fn run(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    if let Some(cmd) = parse::parse_args(conn, args, format)? {
        exec::execute(cmd)?;
    }
    Ok(())
}
