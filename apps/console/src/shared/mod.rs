//! Shared HTTP error mapping, proxy transport, response/pagination builders,
//! auth gates, and `StateStore` pagination helpers for `gamja-console`.

pub(crate) mod auth_gate;
pub(crate) mod error_mapper;
pub(crate) mod proxy_transport;
pub(crate) mod response_helpers;
pub(crate) mod state_store;

#[cfg(test)]
pub(crate) mod tests;

pub(crate) use model::time::{unix_now_ms as now_ms, unix_now_secs as now_secs};
use model::{Error, Result};

pub(crate) fn validate_segment(val: &str, msg: &'static str) -> Result<()> {
    if val.is_empty()
        || val.len() > 128
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(msg));
    }
    Ok(())
}

pub(crate) fn validate_segment_id(id: &str) -> Result<()> {
    validate_segment(id, "invalid resource identifier")
}
