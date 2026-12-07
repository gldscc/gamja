#![forbid(unsafe_code)]
//! Thin re-export of the canonical `crates/branch::pin_cache` SSOT.

pub(crate) use branch::pin_cache::{BranchPinPresenceCache, for_store, has_any_pins_cached_tx};
#[cfg(test)]
pub(crate) use branch::pin_cache::{STATE_ABSENT, STATE_PRESENT, STATE_UNKNOWN};
