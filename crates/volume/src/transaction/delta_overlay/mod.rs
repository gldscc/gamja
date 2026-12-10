//! Approval-backed sorted write-back delta overlay with lock-free multi-tier reads,
//! `MemoryLease`-bounded buffering, background CoW B+Tree merge, and RPO=0 WAL recovery.

mod bg_flush;
mod flush;
#[cfg(test)]
pub(in crate::transaction) use flush::inject;
mod group_commit;
mod guard;
mod snapshot;
mod state;
#[cfg(test)]
mod tests;
mod writer;

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwap;
use model::{LockDomain, OrderedMutex};

use super::{Inner, LOCK_LEVEL_DELTA_OVERLAY, lock_error, overlay_wal::OverlayWal};
use crate::{
    Error, Limits, Result,
    budget::{Budget, Class},
    device::Group,
    tree,
};

pub(crate) use bg_flush::BgFlushOwner;
#[cfg(test)]
pub(super) use snapshot::take_forward_visits;
pub(crate) use snapshot::{OverlayExportCursor, OverlaySnapshot};
use state::DeltaOverlayState;

pub const DEFAULT_KV_COMMIT_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const ENTRY_OVERHEAD_BYTES: usize = 64;
pub(super) const HOT_CLONE_CAP: usize = 64;
pub(super) const RUN_FANOUT: usize = 4;
pub(super) const MAX_RUNS: usize = 6;
pub(super) const DEFAULT_FLUSH_WAIT: Duration = Duration::from_secs(30);
const SOFT_WATERMARK_DEN: usize = 4;

pub(super) fn soft_flush_watermark_bytes(threshold: usize) -> usize {
    if threshold == 0 {
        return 0;
    }
    // 75% soft watermark relative to `flush_threshold_bytes`.
    (threshold - (threshold / SOFT_WATERMARK_DEN)).max(1)
}

/// Statistics returned after flushing the sorted write-back delta overlay into the COW B+Tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OverlayFlushStats {
    pub flushed_ops: usize,
    pub flushed_bytes: usize,
    pub generation: u64,
}

/// Durability classification of a failed overlay KV commit for external resource guards.
#[derive(Debug)]
pub enum KvCommitFailure {
    /// Definitely rejected before any byte of this batch reached the WAL or CoW commit.
    /// External staged resources (such as `SlabPort` extents) can be safely rolled back.
    RejectedBeforeDurability(Error),
    /// Failed at or after the durability boundary; recovery may replay this batch.
    /// External staged resources must be retained so replayed metadata remains readable.
    MayBeDurable(Error),
}

impl KvCommitFailure {
    pub fn error(&self) -> &Error {
        match self {
            Self::RejectedBeforeDurability(err) | Self::MayBeDurable(err) => err,
        }
    }

    pub fn into_error(self) -> Error {
        match self {
            Self::RejectedBeforeDurability(err) | Self::MayBeDurable(err) => err,
        }
    }

    pub fn may_be_durable(&self) -> bool {
        matches!(self, Self::MayBeDurable(_))
    }

    pub(super) fn duplicate(&self) -> Self {
        match self {
            Self::RejectedBeforeDurability(err) => Self::RejectedBeforeDurability(err.duplicate()),
            Self::MayBeDurable(err) => Self::MayBeDurable(err.duplicate()),
        }
    }
}

/// Single KV mutation operation admitted via `Store::commit_kv_ops` into the
/// write-back delta overlay or CoW B+Tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvOp<'a> {
    Put(&'a [u8], &'a [u8]),
    Delete(&'a [u8]),
}

/// Atomic precondition checked against committed state before applying [`KvOp`] mutations in
/// [`crate::Store::commit_kv_ops_checked`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvGuard<'a> {
    /// Key must not exist in the committed store.
    Absent(&'a [u8]),
    /// Key's committed value must equal the given bytes.
    Equal(&'a [u8], &'a [u8]),
}

impl<'a> KvGuard<'a> {
    pub(super) fn key(self) -> &'a [u8] {
        match self {
            Self::Absent(key) | Self::Equal(key, _) => key,
        }
    }

    pub(super) fn validate(self) -> Result<()> {
        if self.key().len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("kv key exceeds 8192 bytes".into()));
        }
        if let Self::Equal(_, value) = self
            && value.len() > tree::MAX_VALUE_BYTES
        {
            return Err(Error::InvalidArgument(
                "kv value exceeds 65536 bytes".into(),
            ));
        }
        Ok(())
    }
}

impl<'a> KvOp<'a> {
    pub(super) fn key(self) -> &'a [u8] {
        match self {
            Self::Put(key, _) | Self::Delete(key) => key,
        }
    }

    pub(super) fn value(self) -> Option<&'a [u8]> {
        match self {
            Self::Put(_, value) => Some(value),
            Self::Delete(_) => None,
        }
    }

    pub(super) fn validate(self) -> Result<()> {
        if self.key().len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("kv key exceeds 8192 bytes".into()));
        }
        if let Some(value) = self.value()
            && value.len() > tree::MAX_VALUE_BYTES
        {
            return Err(Error::InvalidArgument(
                "kv value exceeds 65536 bytes".into(),
            ));
        }
        Ok(())
    }
}

pub(crate) fn default_flush_threshold_bytes(limits: &Limits) -> usize {
    (limits.memory_bytes / 16).clamp(64 * 1024, 16 * 1024 * 1024)
}

pub(super) fn entry_charge(key_len: usize, value: Option<&[u8]>) -> usize {
    ENTRY_OVERHEAD_BYTES + key_len + value.map_or(0, <[u8]>::len)
}

pub(super) type OverlayMap = BTreeMap<Arc<[u8]>, Option<Arc<[u8]>>>;
pub(super) type OverlayEntry<'a> = (&'a Arc<[u8]>, &'a Option<Arc<[u8]>>);

pub(crate) struct DeltaOverlayManager {
    state: OrderedMutex<LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
    group_committer: group_commit::GroupCommitter,
    pub(super) bg_flush: Arc<bg_flush::BgFlusher>,
    published: ArcSwap<OverlaySnapshot>,
    pending_count: AtomicUsize,
    pending_bytes: AtomicUsize,
    flush_threshold_bytes: AtomicUsize,
}

impl DeltaOverlayManager {
    pub(crate) fn open(
        group: &mut Group,
        limits: &Limits,
        budget: &Budget,
        lock_domain: LockDomain,
    ) -> Result<Self> {
        let container = group.block_container();
        let (mut wal, recovered) = OverlayWal::open_and_replay(container)?;
        let mut threshold = default_flush_threshold_bytes(limits);
        let ring_cap = wal.ring_capacity();
        threshold = threshold.min((ring_cap as usize / 2).max(64 * 1024));
        let bg_flush = Arc::new(bg_flush::BgFlusher::new());
        let mut charged = 0usize;
        if !recovered.is_empty() {
            for (key, value) in &recovered {
                charged = charged
                    .checked_add(entry_charge(key.len(), value.as_deref()))
                    .ok_or_else(crate::budget::exhausted)?;
            }
            // If recovered entries exceed the threshold or cannot fit in the current
            // MemoryLease budget (e.g. reopened with tighter Limits), flush directly into Group.
            let lease_attempt = if charged < threshold {
                budget.reserve(charged, Class::General)
            } else {
                Err(crate::budget::exhausted())
            };
            match lease_attempt {
                Ok(lease) => {
                    let control_lease = budget.reserve(0, Class::Control)?;
                    let base_map: OverlayMap = recovered
                        .into_iter()
                        .map(|(key, value)| (Arc::from(key), value.map(Arc::from)))
                        .collect();
                    let pending_count = base_map.len();
                    let runs = if base_map.is_empty() {
                        Vec::new()
                    } else {
                        let run_lease = state::OverlayLease::from_leases(lease, control_lease);
                        vec![Arc::new(state::OverlayRun::new(
                            base_map, charged, run_lease,
                        ))]
                    };
                    let staging_lease = state::OverlayLease::empty(budget)?;
                    let snapshot = OverlaySnapshot::from_runs(runs.clone());
                    return Ok(Self {
                        state: OrderedMutex::new_in(
                            lock_domain,
                            DeltaOverlayState {
                                runs,
                                hot: None,
                                active_charged: charged,
                                active_unique_entries: pending_count,
                                flushing: None,
                                staging_lease,
                                wal,
                                #[cfg(test)]
                                fail_lease_resize_after: 0,
                            },
                        ),
                        group_committer: group_commit::GroupCommitter::new(limits),
                        bg_flush,
                        published: ArcSwap::from(snapshot),
                        pending_count: AtomicUsize::new(pending_count),
                        pending_bytes: AtomicUsize::new(charged),
                        flush_threshold_bytes: AtomicUsize::new(threshold),
                    });
                }
                Err(_) => {
                    flush::flush_recovered_into_group(group, limits, &recovered)?;
                    if let Err(err) = wal.checkpoint() {
                        let _ = crate::fault::must_fence(&err, crate::fault::WritePhase::Published);
                        return Err(Error::OutcomeUnknown(
                            format!("recovered overlay WAL checkpoint failed: {err}").into(),
                        ));
                    }
                    charged = 0;
                }
            }
        }
        let staging_lease = state::OverlayLease::empty(budget)?;
        let snapshot = Arc::new(OverlaySnapshot::empty());
        Ok(Self {
            state: OrderedMutex::new_in(
                lock_domain,
                DeltaOverlayState {
                    runs: Vec::new(),
                    hot: None,
                    active_charged: charged,
                    active_unique_entries: 0,
                    flushing: None,
                    staging_lease,
                    wal,
                    #[cfg(test)]
                    fail_lease_resize_after: 0,
                },
            ),
            group_committer: group_commit::GroupCommitter::new(limits),
            bg_flush,
            published: ArcSwap::from(snapshot),
            pending_count: AtomicUsize::new(0),
            pending_bytes: AtomicUsize::new(0),
            flush_threshold_bytes: AtomicUsize::new(threshold),
        })
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.pending_count.load(Ordering::Acquire) > 0
    }

    pub(crate) fn load(&self) -> arc_swap::Guard<Arc<OverlaySnapshot>> {
        self.published.load()
    }

    pub(crate) fn snapshot(&self) -> Arc<OverlaySnapshot> {
        Arc::clone(&self.published.load())
    }

    pub(crate) fn shutdown_bg_flush(&self) {
        self.bg_flush.shutdown_and_join();
    }

    fn lock_state(
        &self,
        inner: &Inner,
    ) -> Result<model::OrderedMutexGuard<'_, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>> {
        self.state.lock().map_err(|_| {
            inner.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    fn try_lock_state(
        &self,
        inner: &Inner,
    ) -> Result<Option<model::OrderedMutexGuard<'_, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>>>
    {
        match self.state.try_lock() {
            Ok(guard) => Ok(Some(guard)),
            Err(std::sync::TryLockError::WouldBlock) => Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                inner.fenced.store(true, Ordering::Release);
                Err(lock_error())
            }
        }
    }
}
