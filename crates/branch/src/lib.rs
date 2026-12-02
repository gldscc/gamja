#![forbid(unsafe_code)]
//! Single Source of Truth (SSOT) for Gamja's COW branch storage keyspace,
//! `GJBR01` catalog codec, `as_of` time-travel resolution, and overlay iterators.

pub mod codec;
pub mod iter;
pub mod keys;
pub mod view;

#[cfg(test)]
mod tests;

pub use codec::{
    BRANCH_REF_MAGIC, BRANCH_REF_VERSION, BranchInternalState, decode_branch_ref, encode_branch_ref,
};
pub use iter::{BaseRangeScanner, HistoryIter, OverlayRangeScanner, ScanRange};
pub use view::{
    BranchOverlayView, BranchView, MAX_BRANCH_DEPTH, MAX_MERGED_SCAN, ResolvedBranchView,
    get_branch_from_snapshot, is_main_latest_selector, read_base_at, resolve_as_of_snapshot,
};
