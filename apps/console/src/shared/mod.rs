//! Shared HTTP error mapping, proxy transport, response/pagination builders,
//! auth gates, and `StateStore` pagination helpers for `gamja-console`.

pub(crate) mod auth_gate;
pub(crate) mod error_mapper;
pub(crate) mod proxy_transport;
pub(crate) mod response_helpers;
pub(crate) mod state_store;

#[cfg(test)]
mod tests;

use model::{Error, Result};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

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
