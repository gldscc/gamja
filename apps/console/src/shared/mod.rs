//! Shared HTTP error mapping, proxy transport, response/pagination builders,
//! auth gates, and `StateStore` pagination helpers for `gamja-console`.

pub(crate) mod auth_gate;
pub(crate) mod error_mapper;
pub(crate) mod http;
pub(crate) mod proxy_transport;
pub(crate) mod state_store;

#[cfg(test)]
pub(crate) mod tests;

pub(crate) use model::time::{now_ms, now_secs};
use model::{Error, Result};

pub(crate) fn validate_segment(val: &str, msg: &'static str) -> Result<()> {
    if val.is_empty()
        || val.len() > 128
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(msg.into()));
    }
    Ok(())
}

pub(crate) fn validate_segment_id(id: &str) -> Result<()> {
    validate_segment(id, "invalid resource identifier")
}

/// Fail-closed error returned by console control-plane backends when no durable
/// controller or state store is configured; maps to HTTP `503 Service Unavailable`.
pub(crate) fn controller_unavailable() -> Error {
    Error::backend_message("controller required for cluster control-plane operations")
}
