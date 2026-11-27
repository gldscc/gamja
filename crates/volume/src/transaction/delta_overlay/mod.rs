//! Approval-backed sorted write-back delta overlay with lock-free 2-tier reads,
//! `MemoryLease`-bounded buffering, bulk COW B+Tree merge, and RPO=0 WAL recovery.

mod flush;
mod group_commit;
mod snapshot;

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwap;
use model::{LockDomain, OrderedMutex};

use super::{Inner, LOCK_LEVEL_DELTA_OVERLAY, Store, fenced, lock_error, overlay_wal::OverlayWal};
use crate::{
    Error, Limits, Result,
    budget::{Budget, Class, Lease},
    device::Group,
    tree,
};
pub(crate) use snapshot::OverlaySnapshot;

const ENTRY_OVERHEAD_BYTES: usize = 64;
const DELTA_COMPACT_LIMIT: usize = 64;
const DEFAULT_FLUSH_WAIT: Duration = Duration::from_secs(30);

/// Statistics returned after flushing the sorted write-back delta overlay into the COW B+Tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OverlayFlushStats {
    pub flushed_ops: usize,
    pub flushed_bytes: usize,
    pub generation: u64,
}

/// Single mutation operation admitted into the write-back delta overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayOp<'a> {
    Put(&'a [u8], &'a [u8]),
    Delete(&'a [u8]),
}

impl<'a> OverlayOp<'a> {
    fn key(self) -> &'a [u8] {
        match self {
            Self::Put(key, _) | Self::Delete(key) => key,
        }
    }

    fn value(self) -> Option<&'a [u8]> {
        match self {
            Self::Put(_, value) => Some(value),
            Self::Delete(_) => None,
        }
    }

    fn validate(self) -> Result<()> {
        if self.key().len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("overlay key exceeds 8192 bytes"));
        }
        if let Some(value) = self.value()
            && value.len() > tree::MAX_VALUE_BYTES
        {
            return Err(Error::InvalidArgument("overlay value exceeds 65536 bytes"));
        }
        Ok(())
    }
}

pub(crate) fn default_flush_threshold_bytes(limits: &Limits) -> usize {
    (limits.memory_bytes / 16).clamp(64 * 1024, 16 * 1024 * 1024)
}

fn entry_charge(key_len: usize, value: Option<&[u8]>) -> usize {
    ENTRY_OVERHEAD_BYTES + key_len + value.map_or(0, <[u8]>::len)
}

pub(super) struct DeltaOverlayState {
    pub(super) entries: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    pub(super) base: Arc<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
    pub(super) delta: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    pub(super) charged: usize,
    pub(super) lease: Lease,
    pub(super) wal: OverlayWal,
}

impl DeltaOverlayState {
    pub(super) fn rebuild_snapshot(&self) -> Arc<OverlaySnapshot> {
        OverlaySnapshot::from_parts(self.base.clone(), self.delta.clone())
    }

    fn apply_in_memory(&mut self, ops: &[OverlayOp<'_>]) {
        let need_compact = self.delta.len() + ops.len() >= DELTA_COMPACT_LIMIT;
        for &op in ops {
            let key = op.key();
            let value = op.value();
            let new_charge = entry_charge(key.len(), value);
            if let Some(slot) = self.entries.get_mut(key) {
                let old_charge = entry_charge(key.len(), slot.as_deref());
                *slot = value.map(<[u8]>::to_vec);
                self.charged = self.charged - old_charge + new_charge;
            } else {
                self.entries.insert(key.to_vec(), value.map(<[u8]>::to_vec));
                self.charged += new_charge;
            }
            if !need_compact {
                self.delta.insert(key.to_vec(), value.map(<[u8]>::to_vec));
            }
        }
        if need_compact {
            self.base = Arc::new(self.entries.clone());
            self.delta.clear();
        }
    }

    pub(super) fn clear_after_flush(&mut self) -> Result<()> {
        self.entries.clear();
        self.delta.clear();
        self.base = Arc::new(BTreeMap::new());
        self.charged = 0;
        self.lease.resize(0)?;
        self.wal.checkpoint()?;
        Ok(())
    }
}

pub(crate) struct DeltaOverlayManager {
    state: OrderedMutex<LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
    group_committer: group_commit::GroupCommitter,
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
        let (control_path, is_image, group_id) = group.control_device_info();
        let (mut wal, mut recovered) =
            OverlayWal::open_and_replay(control_path, is_image, group_id)?;
        let threshold = default_flush_threshold_bytes(limits);
        let mut entries = BTreeMap::new();
        let mut charged = 0usize;
        if !recovered.is_empty() {
            for (key, value) in &recovered {
                charged = charged
                    .checked_add(entry_charge(key.len(), value.as_deref()))
                    .ok_or_else(crate::budget::exhausted)?;
            }
            // If recovered entries exceed the soft threshold or cannot fit in the current
            // MemoryLease budget (e.g. reopened with tighter Limits), flush directly into Group.
            let lease_attempt = if charged < threshold {
                budget.reserve(charged, Class::General)
            } else {
                Err(crate::budget::exhausted())
            };
            match lease_attempt {
                Ok(lease) => {
                    entries = std::mem::take(&mut recovered);
                    let base = Arc::new(entries.clone());
                    let snapshot = OverlaySnapshot::from_parts(base.clone(), BTreeMap::new());
                    let pending_count = entries.len();
                    return Ok(Self {
                        state: OrderedMutex::new_in(
                            lock_domain,
                            DeltaOverlayState {
                                entries,
                                base,
                                delta: BTreeMap::new(),
                                charged,
                                lease,
                                wal,
                            },
                        ),
                        group_committer: group_commit::GroupCommitter::new(limits),
                        published: ArcSwap::from(snapshot),
                        pending_count: AtomicUsize::new(pending_count),
                        pending_bytes: AtomicUsize::new(charged),
                        flush_threshold_bytes: AtomicUsize::new(threshold),
                    });
                }
                Err(_) => {
                    flush::flush_recovered_into_group(group, limits, &recovered)?;
                    wal.checkpoint()?;
                    charged = 0;
                }
            }
        }
        let lease = budget.reserve(0, Class::General)?;
        let snapshot = Arc::new(OverlaySnapshot::empty());
        Ok(Self {
            state: OrderedMutex::new_in(
                lock_domain,
                DeltaOverlayState {
                    entries,
                    base: Arc::new(BTreeMap::new()),
                    delta: BTreeMap::new(),
                    charged,
                    lease,
                    wal,
                },
            ),
            group_committer: group_commit::GroupCommitter::new(limits),
            published: ArcSwap::from(snapshot),
            pending_count: AtomicUsize::new(0),
            pending_bytes: AtomicUsize::new(0),
            flush_threshold_bytes: AtomicUsize::new(threshold),
        })
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.pending_count.load(Ordering::Acquire) > 0
    }

    pub(crate) fn snapshot(&self) -> Arc<OverlaySnapshot> {
        self.published.load_full()
    }

    pub(super) fn lock_state(
        &self,
        inner: &Inner,
    ) -> Result<model::OrderedMutexGuard<'_, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>> {
        self.state.lock().map_err(|_| {
            inner.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(super) fn try_lock_state(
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

struct OverlayWriterGuard<'a> {
    inner: &'a Inner,
    active: bool,
}

impl<'a> OverlayWriterGuard<'a> {
    fn enter(inner: &'a Inner) -> Result<Self> {
        let mut admission = inner.lock_admission()?;
        if inner.fenced.load(Ordering::Acquire) {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".to_owned()));
        }
        admission.overlay_writers += 1;
        Ok(Self {
            inner,
            active: true,
        })
    }
}

impl Drop for OverlayWriterGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(mut admission) = self.inner.lock_admission() {
            admission.overlay_writers -= 1;
            if admission.draining && admission.overlay_writers == 0 {
                self.inner.changed.notify_all();
            }
        } else {
            self.inner.changed.notify_all();
        }
    }
}

impl Store {
    /// Open an existing `Group` and replay any un-checkpointed `overlay.wal` records (RPO=0).
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::new(Group::open(paths)?, limits)
    }

    pub fn overlay_flush_threshold_bytes(&self) -> usize {
        self.inner
            .delta_overlay
            .flush_threshold_bytes
            .load(Ordering::Relaxed)
    }

    pub fn set_overlay_flush_threshold_bytes(&self, bytes: usize) -> Result<()> {
        if bytes == 0 {
            return Err(Error::InvalidArgument(
                "overlay flush threshold must be nonzero",
            ));
        }
        self.inner
            .delta_overlay
            .flush_threshold_bytes
            .store(bytes, Ordering::Relaxed);
        Ok(())
    }

    pub fn overlay_pending_ops(&self) -> usize {
        self.inner
            .delta_overlay
            .pending_count
            .load(Ordering::Acquire)
    }

    pub fn overlay_pending_bytes(&self) -> usize {
        self.inner
            .delta_overlay
            .pending_bytes
            .load(Ordering::Acquire)
    }

    pub fn put_overlay(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.apply_overlay_batch(&[OverlayOp::Put(key, value)])
    }

    pub fn delete_overlay(&self, key: &[u8]) -> Result<()> {
        self.apply_overlay_batch(&[OverlayOp::Delete(key)])
    }

    pub fn apply_overlay_batch(&self, ops: &[OverlayOp<'_>]) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        if ops.is_empty() {
            return Ok(());
        }
        let mut added_bytes = 0usize;
        let mut wal_bytes = 0usize;
        for &op in ops {
            op.validate()?;
            added_bytes = added_bytes
                .checked_add(entry_charge(op.key().len(), op.value()))
                .ok_or_else(crate::budget::exhausted)?;
            wal_bytes =
                wal_bytes
                    .checked_add(super::overlay_wal::wal_op_bytes(op).ok_or(
                        Error::InvalidArgument("delta overlay WAL batch exceeds frame limit"),
                    )?)
                    .ok_or(Error::InvalidArgument(
                        "delta overlay WAL batch exceeds frame limit",
                    ))?;
        }
        let _guard = OverlayWriterGuard::enter(&self.inner)?;
        self.inner
            .delta_overlay
            .group_committer
            .submit(self, ops, added_bytes, wal_bytes)
    }

    pub(super) fn commit_overlay_epoch(
        &self,
        ops: &[OverlayOp<'_>],
        added_bytes: usize,
    ) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        let target_peak = state
            .charged
            .checked_add(added_bytes)
            .ok_or_else(crate::budget::exhausted)?;
        if state.lease.resize(target_peak).is_err() {
            if !state.entries.is_empty() {
                self.flush_overlay_state(&mut state)?;
                state.lease.resize(added_bytes)?;
            } else {
                state.lease.resize(target_peak)?;
            }
        }

        if let Err(error) = state.wal.append_batch(ops) {
            let charged = state.charged;
            let _ = state.lease.resize(charged);
            if matches!(error, Error::Io(_) | Error::Corruption(_)) {
                self.inner.fenced.store(true, Ordering::Release);
            }
            return Err(error);
        }

        state.apply_in_memory(ops);
        let charged = state.charged;
        state.lease.resize(charged)?;
        self.inner
            .delta_overlay
            .published
            .store(state.rebuild_snapshot());
        self.inner
            .delta_overlay
            .pending_count
            .store(state.entries.len(), Ordering::Release);
        self.inner
            .delta_overlay
            .pending_bytes
            .store(state.charged, Ordering::Release);

        let threshold = self.overlay_flush_threshold_bytes();
        if state.charged >= threshold {
            self.flush_overlay_state(&mut state)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn overlay_wal_path(&self) -> Result<PathBuf> {
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        Ok(state.wal.path().to_path_buf())
    }
}
