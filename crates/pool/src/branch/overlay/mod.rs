#![forbid(unsafe_code)]
//! Pool-owned mutable overlay view delegating all read/resolution operations to [`branch::BranchOverlayView`].

mod write;

use contracts::branch::{AsOfPoint, BranchId};
use model::Result;
use std::sync::Arc;
use volume::{Snapshot, Store};

/// Isolated COW branch & time-travel overlay view over `volume::Store` with pool-owned mutations.
#[derive(Clone)]
pub struct BranchOverlayView {
    inner: branch::BranchOverlayView,
}

impl BranchOverlayView {
    /// Open a view for `branch_id` (optionally pinned to `as_of`).
    pub fn open(store: Arc<Store>, branch_id: &BranchId, as_of: Option<AsOfPoint>) -> Result<Self> {
        Ok(Self {
            inner: branch::BranchOverlayView::open(store, branch_id, as_of)?,
        })
    }

    /// Attach an exact pinned base `Snapshot` matching `as_of_generation` for direct base reads.
    pub fn with_base_snapshot(self, base: Arc<Snapshot>) -> Result<Self> {
        Ok(Self {
            inner: self.inner.with_base_snapshot(base)?,
        })
    }

    /// Borrow the target [`BranchId`].
    pub fn branch_id(&self) -> &BranchId {
        self.inner.branch_id()
    }

    /// Effective `as_of` store generation pinned by this view.
    pub const fn as_of_generation(&self) -> u64 {
        self.inner.as_of_generation()
    }

    /// Ancestor branch chain ordered from leaf (`branch_id`) to root parent before `"main"`.
    pub fn parent_chain(&self) -> &[BranchId] {
        self.inner.parent_chain()
    }

    /// Read `key` through the bounded parent overlay chain, falling back to `as_of_generation`.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.inner.get(key)
    }

    /// Merged prefix scan combining parent overlay chain + historical/base snapshot.
    pub fn scan_merged(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.inner.scan_merged(prefix, after, limit)
    }
}
