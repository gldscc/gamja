#![forbid(unsafe_code)]
//! Zero-copy COW data branching, `as_of` time-travel, `O(|delta|)` diff, atomic merge,
//! and online GC pin integration over `volume::Store`.

mod catalog;
mod commit;
mod diff_merge;
mod gc_roots;
pub mod keys;
mod overlay;

#[cfg(test)]
mod tests;

pub use catalog::BranchStore;
pub(crate) use catalog::{
    BranchPinPresenceCache, has_any_branch_pins_cached_tx, pin_cache_for_store,
    record_main_preimage,
};
#[cfg(test)]
pub(crate) use catalog::{STATE_ABSENT, STATE_PRESENT, STATE_UNKNOWN};
pub use commit::{BranchDurabilityBridge, NoopBranchBridge, PoolApprovalBranchBridge};
pub(crate) use gc_roots::visit_pinned_base_stages;
pub use gc_roots::{
    active_pin_count, max_active_pin_generation, overlay_entry_count,
    visit_branch_block_references, visit_branch_live_extents, visit_branch_live_receipts,
};
pub use overlay::BranchOverlayView;
