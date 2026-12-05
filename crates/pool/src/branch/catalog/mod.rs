#![forbid(unsafe_code)]
//! O(1) COW Branch Catalog backed by `volume::Store`.

mod mutate;
mod pin_cache;
mod query;

pub(crate) use mutate::record_main_preimage;
pub(crate) use pin_cache::{
    BranchPinPresenceCache, for_store as pin_cache_for_store,
    has_any_pins_cached_tx as has_any_branch_pins_cached_tx,
};
#[cfg(test)]
pub(crate) use pin_cache::{STATE_ABSENT, STATE_PRESENT, STATE_UNKNOWN};
pub(super) use query::{get_branch_in_tx, read_internal_state_tx, read_main_last_write_gen_tx};

use super::overlay::BranchOverlayView;
use contracts::branch::{
    AsOfPoint, BranchDiffEntry, BranchId, BranchPort, BranchRef, BranchScope, CreateBranchReq,
    DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
};
use model::{Result, time::now_ms};
use std::sync::Arc;
use volume::Store;

/// Embedded O(1) COW branch catalog and transaction coordinator.
#[derive(Clone)]
pub struct BranchStore {
    store: Arc<Store>,
    pin_cache: Arc<BranchPinPresenceCache>,
    clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl BranchStore {
    /// Open a branch store over an existing `volume::Store` using system wall-clock milliseconds.
    pub fn new(store: Arc<Store>) -> Self {
        let pin_cache = pin_cache::for_store(store.id());
        Self {
            store,
            pin_cache,
            clock_ms: Arc::new(now_ms),
        }
    }

    /// Open a branch store with an explicit deterministic millisecond clock (useful for tests).
    pub fn with_clock(store: Arc<Store>, clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        let pin_cache = pin_cache::for_store(store.id());
        Self {
            store,
            pin_cache,
            clock_ms,
        }
    }

    /// Borrow the underlying `volume::Store`.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Borrow the store-scoped atomic branch-pin presence cache.
    pub(crate) fn pin_cache(&self) -> &Arc<BranchPinPresenceCache> {
        &self.pin_cache
    }

    /// Current timestamp in milliseconds from this store's clock.
    pub(super) fn now_ms(&self) -> u64 {
        (self.clock_ms)()
    }

    /// Open a [`BranchOverlayView`] for a branch and optional `as_of` target.
    pub fn open_view(
        &self,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<BranchOverlayView> {
        BranchOverlayView::open(Arc::clone(&self.store), branch_id, as_of)
    }
}

impl BranchPort for BranchStore {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        Self::create_branch(self, req)
    }

    fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        Self::get_branch(self, branch_id)
    }

    fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        Self::list_branches(self, scope)
    }

    fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        Self::delete_branch(self, req)
    }

    fn diff_branches(&self, req: &DiffBranchReq) -> Result<Vec<BranchDiffEntry>> {
        Self::diff_branches(self, req)
    }

    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        Self::merge_branch(self, req)
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        Self::resolve_as_of(self, as_of)
    }
}
