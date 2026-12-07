#![forbid(unsafe_code)]
//! Single Source of Truth (SSOT) for Gamja's COW branch storage keyspace,
//! `GJBR01` catalog codec, `as_of` time-travel resolution, and overlay iterators.

pub mod codec;
pub mod iter;
pub mod keys;
pub mod pin_cache;
pub mod view;

#[cfg(test)]
mod tests;

pub use codec::{REF_MAGIC, REF_VERSION, State, decode_ref, encode_ref};
pub use iter::{BaseRangeScanner, HistoryIter, RangeScanner, ScanRange};
pub use keys::{BRANCH_LOCK_SHARDS, branch_lock_shard};
pub use pin_cache::{
    BranchPinPresenceCache, for_store as pin_cache_for_store, has_any_branch_pins_snap,
    has_any_branch_pins_tx, has_any_pins_cached_tx, lookup_store as lookup_pin_cache,
};
pub use view::{
    BranchView, MAX_BRANCH_DEPTH, MAX_MERGED_SCAN, OverlayView, ScanArgs, View,
    get_branch_from_snapshot, is_main_latest_selector, read_base_at, resolve_as_of_snapshot,
};
