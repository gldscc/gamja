#![forbid(unsafe_code)]
//! O(1) COW Branch Catalog backed by `volume::Store`.

mod mutate;
mod pin_cache;
mod query;

pub(crate) use mutate::record_main_preimage;
pub(crate) use mutate::record_main_preimage_ops;
pub(crate) use pin_cache::{
    BranchPinPresenceCache, for_store as pin_cache_for_store,
    has_any_pins_cached_tx as has_any_branch_pins_cached_tx,
};
#[cfg(test)]
pub(crate) use pin_cache::{STATE_ABSENT, STATE_PRESENT, STATE_UNKNOWN};
pub(super) use query::{has_active_child_branch_snap, read_internal_state_snap};
pub(crate) use query::{has_scoped_branch_snap, read_main_last_write_gen_snap};

use super::{overlay::BranchOverlayView, registry::MergeApplierRegistry};
use crate::approval::Runtime;
use contracts::{
    branch::{
        AsOfPoint, BranchId, BranchPort, BranchRef, BranchScope, CreateBranchReq, DeleteBranchReq,
        DiffBranchReq, DiffPage, MergeBranchReq, MergeReport,
    },
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
};
use model::{Result, time::now_ms};
use std::sync::Arc;
use volume::Store;

/// Embedded O(1) COW branch catalog and transaction coordinator.
#[derive(Clone)]
pub struct BranchStore {
    store: Arc<Store>,
    pin_cache: Arc<BranchPinPresenceCache>,
    bridge: Arc<dyn KvDurabilityPort>,
    clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    registry: Arc<MergeApplierRegistry>,
}

impl BranchStore {
    /// Open a branch store over an existing `volume::Store` using system wall-clock milliseconds.
    pub fn new(store: Arc<Store>) -> Self {
        Self::with_bridge(store, Arc::new(NoopKvDurabilityPort))
    }

    /// Open a branch store wired to `pool::approval::Runtime` for Tier-1 fencing and replication.
    pub fn with_runtime(store: Arc<Store>, runtime: Arc<Runtime>) -> Self {
        Self::with_bridge(store, runtime)
    }

    /// Open a branch store with an explicit [`KvDurabilityPort`].
    pub fn with_bridge(store: Arc<Store>, bridge: Arc<dyn KvDurabilityPort>) -> Self {
        let pin_cache = pin_cache::for_store(store.id());
        let this = Self {
            store,
            pin_cache,
            bridge,
            clock_ms: Arc::new(now_ms),
            registry: Arc::new(MergeApplierRegistry::new()),
        };
        let _ = this.backfill_history_index_if_needed();
        this
    }

    /// Open a branch store with an explicit deterministic millisecond clock (useful for tests).
    pub fn with_clock(store: Arc<Store>, clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        let pin_cache = pin_cache::for_store(store.id());
        let this = Self {
            store,
            pin_cache,
            bridge: Arc::new(NoopKvDurabilityPort),
            clock_ms,
            registry: Arc::new(MergeApplierRegistry::new()),
        };
        let _ = this.backfill_history_index_if_needed();
        this
    }

    /// Attach a [`KvDurabilityPort`] (builder-style).
    pub fn with_durability(mut self, bridge: Arc<dyn KvDurabilityPort>) -> Self {
        self.bridge = bridge;
        self
    }

    /// Attach a `pool::approval::Runtime` for Tier-1 fencing and replication (builder-style).
    pub fn with_approval_runtime(self, runtime: Arc<Runtime>) -> Self {
        self.with_durability(runtime)
    }

    /// Borrow the underlying `volume::Store`.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Borrow the configured [`KvDurabilityPort`].
    pub(crate) fn bridge(&self) -> &dyn KvDurabilityPort {
        self.bridge.as_ref()
    }

    /// Borrow the store-scoped atomic branch-pin presence cache.
    pub(crate) fn pin_cache(&self) -> &Arc<BranchPinPresenceCache> {
        &self.pin_cache
    }

    /// Current timestamp in milliseconds from this store's clock.
    pub(super) fn now_ms(&self) -> u64 {
        (self.clock_ms)()
    }

    /// Attach a [`MergeApplierRegistry`] for typed diff decoding and per-service write-path merge.
    pub fn with_merge_registry(mut self, registry: Arc<MergeApplierRegistry>) -> Self {
        self.registry = registry;
        self
    }

    /// Borrow the configured [`MergeApplierRegistry`].
    pub fn merge_registry(&self) -> &Arc<MergeApplierRegistry> {
        &self.registry
    }

    /// Returns `true` when at least one active branch pin exists in this store.
    pub fn has_active_pins(&self) -> Result<bool> {
        let snap = self.store.snapshot()?;
        self.pin_cache.has_any_pins_snap(&snap)
    }

    /// Record a `main` S3 pre-image in `\x82branch_hist/` when active branch pins exist.
    pub fn record_main_s3_preimage(
        &self,
        dataset_id: model::DatasetId,
        key: &str,
        previous_etag: Option<&str>,
    ) -> Result<()> {
        let snap = self.store.snapshot()?;
        if !self.pin_cache.has_any_pins_snap(&snap)? {
            return Ok(());
        }
        let user_key = objects::dataset_obj_key(dataset_id, key)?;
        let write_gen = snap.generation().saturating_add(1);
        drop(snap);
        let hist_key = branch::keys::branch_hist_key(&user_key, write_gen)?;
        let val = match previous_etag {
            Some(etag) => branch::keys::encode_live_value(etag.as_bytes())?,
            None => branch::keys::encode_tombstone().to_vec(),
        };
        super::commit::commit_branch_ops(
            &self.store,
            self.bridge(),
            &[super::commit::OwnedKvOp::Put(hist_key, val)],
            false,
        )
    }

    /// Open a [`BranchOverlayView`] for a branch and optional `as_of` target.
    pub fn open_view(
        &self,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<BranchOverlayView> {
        Ok(
            BranchOverlayView::open(Arc::clone(&self.store), branch_id, as_of)?
                .with_bridge(Arc::clone(&self.bridge)),
        )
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

    fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        Self::diff_branches(self, req)
    }

    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        Self::merge_branch(self, req)
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        Self::resolve_as_of(self, as_of)
    }
}
