#![forbid(unsafe_code)]
//! Zero-overhead `main` fast path and isolated `BranchOverlayView`.

mod read;
mod write;

pub(super) use read::read_base_at;

use super::{catalog::get_branch_from_snapshot, keys};
use contracts::branch::{AsOfPoint, BranchId, BranchStatus};
use model::{Error, Result};
use std::sync::Arc;
use volume::{Snapshot, Store};

/// Maximum nested parent branch chain depth supported by [`BranchOverlayView`].
pub const MAX_BRANCH_DEPTH: usize = 16;
pub(super) const SCAN_PAGE: usize = volume::tree::MAX_SCAN;

/// Zero-overhead dispatch view: `main` + `Latest` bypasses directly to `&Snapshot` (0ns).
pub enum BranchView<'a> {
    MainFast(&'a Snapshot),
    Overlay(BranchOverlayView),
}

impl<'a> BranchView<'a> {
    /// Open a read view. When `branch_id` is `None` or `"main"` and `as_of` is `None` or `Latest`,
    /// returns [`BranchView::MainFast`] immediately with zero allocations or catalog lookups.
    pub fn open(
        store: &Arc<Store>,
        snapshot: &'a Snapshot,
        branch_id: Option<&BranchId>,
        as_of: Option<AsOfPoint>,
    ) -> Result<Self> {
        let is_main = branch_id.is_none_or(BranchId::is_main);
        let is_latest = as_of.is_none_or(AsOfPoint::is_latest);
        if is_main && is_latest {
            return Ok(Self::MainFast(snapshot));
        }
        let target = branch_id.cloned().unwrap_or_else(BranchId::main);
        Ok(Self::Overlay(BranchOverlayView::open(
            Arc::clone(store),
            &target,
            as_of,
        )?))
    }

    /// Point lookup across fast path or branch overlay + time-travel base.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self {
            Self::MainFast(snap) => Ok(snap.get(key)?.map(|v| v.as_slice().to_vec())),
            Self::Overlay(view) => view.get(key),
        }
    }

    /// Prefix scan across fast path or merged branch overlay + time-travel base.
    pub fn scan_prefix(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        match self {
            Self::MainFast(snap) => {
                let scan = snap.scan_prefix(prefix, after, limit.min(SCAN_PAGE))?;
                Ok(scan
                    .entries
                    .iter()
                    .filter(|(k, _)| !keys::is_internal_branch_key(k))
                    .cloned()
                    .collect())
            }
            Self::Overlay(view) => view.scan_merged(prefix, after, limit),
        }
    }
}

/// Isolated COW branch & time-travel overlay view over `volume::Store`.
#[derive(Clone)]
pub struct BranchOverlayView {
    pub(super) store: Arc<Store>,
    pub(super) branch_id: BranchId,
    pub(super) chain: Vec<BranchId>,
    pub(super) as_of_generation: u64,
    pub(super) base_snapshot: Option<Arc<Snapshot>>,
}

impl BranchOverlayView {
    /// Open a view for `branch_id` (optionally pinned to `as_of`).
    pub fn open(store: Arc<Store>, branch_id: &BranchId, as_of: Option<AsOfPoint>) -> Result<Self> {
        let snap = store.snapshot()?;
        let catalog = super::BranchStore::new(Arc::clone(&store));
        if branch_id.is_main() {
            let as_of_generation = match as_of {
                Some(point) => catalog.resolve_as_of(point)?,
                None => snap.generation(),
            };
            return Ok(Self {
                store,
                branch_id: BranchId::main(),
                chain: Vec::new(),
                as_of_generation,
                base_snapshot: None,
            });
        }

        let mut chain = Vec::new();
        let mut cur = branch_id.clone();
        let mut root_base_gen = snap.generation();
        for depth in 0..MAX_BRANCH_DEPTH {
            let meta = get_branch_from_snapshot(&snap, &cur)?;
            if meta.status == BranchStatus::Deleted {
                return Err(Error::NotFound);
            }
            if depth == 0 {
                root_base_gen = meta.base_generation;
            }
            chain.push(meta.branch_id);
            match meta.parent_branch {
                Some(parent) if !parent.is_main() => cur = parent,
                _ => break,
            }
            if depth + 1 == MAX_BRANCH_DEPTH {
                return Err(Error::InvalidArgument(
                    "branch parent chain exceeds maximum nesting depth",
                ));
            }
        }
        let as_of_generation = match as_of {
            Some(AsOfPoint::Latest) | None => root_base_gen,
            Some(point) => catalog.resolve_as_of(point)?,
        };
        Ok(Self {
            store,
            branch_id: branch_id.clone(),
            chain,
            as_of_generation,
            base_snapshot: None,
        })
    }

    /// Attach an exact pinned base `Snapshot` matching `as_of_generation` for direct base reads.
    pub fn with_base_snapshot(mut self, base: Arc<Snapshot>) -> Result<Self> {
        if base.generation() != self.as_of_generation {
            return Err(Error::InvalidArgument(
                "base snapshot generation does not match branch as_of_generation",
            ));
        }
        self.base_snapshot = Some(base);
        Ok(self)
    }

    pub fn branch_id(&self) -> &BranchId {
        &self.branch_id
    }

    pub const fn as_of_generation(&self) -> u64 {
        self.as_of_generation
    }

    pub fn parent_chain(&self) -> &[BranchId] {
        &self.chain
    }
}
