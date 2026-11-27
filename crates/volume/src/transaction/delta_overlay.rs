//! Approval-backed sorted write-back delta overlay with lock-free 2-tier reads,
//! `MemoryLease`-bounded buffering, bulk COW B+Tree merge, and RPO=0 WAL recovery.

use std::{
    collections::{BTreeMap, btree_map::Range},
    ops::Bound,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwap;
use model::{LockDomain, OrderedMutex};

use super::{
    Inner, LOCK_LEVEL_DELTA_OVERLAY, Store, fenced, lock_error, overlay_wal::OverlayWal,
    reserve_working,
};
use crate::{
    Error, Limits, Result,
    budget::{Budget, Class, Lease},
    device::Group,
    tree::{self, Mutation, Tree},
};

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

fn next_chunk_end(
    mutations: &[Mutation<'_>],
    start: usize,
    max_chunk_ops: usize,
    max_chunk_bytes: usize,
) -> usize {
    let mut end = start;
    let mut chunk_bytes = 0usize;
    while end < mutations.len() && (end - start) < max_chunk_ops {
        let m = mutations[end];
        let m_bytes = m.key.len() + m.value.map_or(0, <[u8]>::len);
        if end > start && chunk_bytes + m_bytes > max_chunk_bytes {
            break;
        }
        chunk_bytes += m_bytes;
        end += 1;
    }
    end
}

/// Immutable point-in-time overlay published via `ArcSwap` for lock-free 2-tier reads.
///
/// Uses a two-tier sorted representation (`base` shared via `Arc` + bounded `delta` of at most
/// `DELTA_COMPACT_LIMIT` entries) so repeated single-key `put_overlay` calls amortize map cloning.
#[derive(Debug, Clone)]
pub(crate) struct OverlaySnapshot {
    base: Arc<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
    delta: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl OverlaySnapshot {
    pub(crate) fn empty() -> Self {
        Self {
            base: Arc::new(BTreeMap::new()),
            delta: BTreeMap::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.base.is_empty() && self.delta.is_empty()
    }

    pub(crate) fn contains_key(&self, key: &[u8]) -> bool {
        self.delta.contains_key(key) || self.base.contains_key(key)
    }

    /// Returns `None` if absent from the overlay, `Some(None)` for a tombstone, or
    /// `Some(Some(value))` for a live overlay value.
    pub(crate) fn get(&self, key: &[u8]) -> Option<Option<&[u8]>> {
        if let Some(entry) = self.delta.get(key) {
            return Some(entry.as_deref());
        }
        self.base.get(key).map(|entry| entry.as_deref())
    }

    pub(crate) fn range_scan<'a>(
        &'a self,
        after: Option<&[u8]>,
        reverse: bool,
    ) -> OverlayRangeIter<'a> {
        let bounds = if reverse {
            (
                Bound::Unbounded,
                after.map_or(Bound::Unbounded, Bound::Excluded),
            )
        } else {
            (
                after.map_or(Bound::Unbounded, Bound::Excluded),
                Bound::Unbounded,
            )
        };
        let mut base = self.base.range::<[u8], _>(bounds);
        let mut delta = self.delta.range::<[u8], _>(bounds);
        let base_next = if reverse {
            base.next_back()
        } else {
            base.next()
        };
        let delta_next = if reverse {
            delta.next_back()
        } else {
            delta.next()
        };
        OverlayRangeIter {
            base,
            delta,
            base_next,
            delta_next,
            reverse,
        }
    }
}

pub(crate) struct OverlayRangeIter<'a> {
    base: Range<'a, Vec<u8>, Option<Vec<u8>>>,
    delta: Range<'a, Vec<u8>, Option<Vec<u8>>>,
    base_next: Option<(&'a Vec<u8>, &'a Option<Vec<u8>>)>,
    delta_next: Option<(&'a Vec<u8>, &'a Option<Vec<u8>>)>,
    reverse: bool,
}

impl<'a> OverlayRangeIter<'a> {
    fn step_base(&mut self) -> Option<(&'a Vec<u8>, &'a Option<Vec<u8>>)> {
        if self.reverse {
            self.base.next_back()
        } else {
            self.base.next()
        }
    }

    fn step_delta(&mut self) -> Option<(&'a Vec<u8>, &'a Option<Vec<u8>>)> {
        if self.reverse {
            self.delta.next_back()
        } else {
            self.delta.next()
        }
    }
}

impl<'a> Iterator for OverlayRangeIter<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let entry = match (self.base_next, self.delta_next) {
                (None, None) => return None,
                (Some((bk, bv)), None) => {
                    self.base_next = self.step_base();
                    (bk.as_slice(), bv.as_deref())
                }
                (None, Some((dk, dv))) => {
                    self.delta_next = self.step_delta();
                    (dk.as_slice(), dv.as_deref())
                }
                (Some((bk, bv)), Some((dk, dv))) => {
                    let ord = if self.reverse { dk.cmp(bk) } else { bk.cmp(dk) };
                    match ord {
                        std::cmp::Ordering::Equal => {
                            // `delta` overrides `base` for the same key.
                            self.base_next = self.step_base();
                            self.delta_next = self.step_delta();
                            (dk.as_slice(), dv.as_deref())
                        }
                        std::cmp::Ordering::Less if !self.reverse => {
                            self.base_next = self.step_base();
                            (bk.as_slice(), bv.as_deref())
                        }
                        std::cmp::Ordering::Greater if self.reverse => {
                            self.delta_next = self.step_delta();
                            (dk.as_slice(), dv.as_deref())
                        }
                        _ if !self.reverse => {
                            self.delta_next = self.step_delta();
                            (dk.as_slice(), dv.as_deref())
                        }
                        _ => {
                            self.base_next = self.step_base();
                            (bk.as_slice(), bv.as_deref())
                        }
                    }
                }
            };
            if let (key, Some(value)) = entry {
                return Some((key, value));
            }
        }
    }
}

struct DeltaOverlayState {
    entries: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    base: Arc<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
    delta: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    charged: usize,
    lease: Lease,
    wal: OverlayWal,
}

impl DeltaOverlayState {
    fn rebuild_snapshot(&self) -> Arc<OverlaySnapshot> {
        Arc::new(OverlaySnapshot {
            base: self.base.clone(),
            delta: self.delta.clone(),
        })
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

    fn clear_after_flush(&mut self) -> Result<()> {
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
                    let snapshot = Arc::new(OverlaySnapshot {
                        base: base.clone(),
                        delta: BTreeMap::new(),
                    });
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
                        published: ArcSwap::from(snapshot),
                        pending_count: AtomicUsize::new(pending_count),
                        pending_bytes: AtomicUsize::new(charged),
                        flush_threshold_bytes: AtomicUsize::new(threshold),
                    });
                }
                Err(_) => {
                    flush_recovered_into_group(group, limits, &recovered)?;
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

/// Apply recovered overlay mutations directly into `Group` during `Store::new` startup.
fn flush_recovered_into_group(
    group: &mut Group,
    limits: &Limits,
    entries: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let mutations: Vec<Mutation<'_>> = entries
        .iter()
        .map(|(k, v)| Mutation {
            key: k.as_slice(),
            value: v.as_deref(),
        })
        .collect();
    let max_chunk_bytes =
        (limits.max_write_bytes / 2).max(tree::MAX_VALUE_BYTES + tree::MAX_KEY_BYTES);
    let max_chunk_ops = ((limits.memory_bytes / 4).saturating_sub(tree::WORKING_BYTES) / 1024)
        .max(1)
        .min(limits.max_write_operations.max(1));

    let mut tree = Tree::new(group.root());
    let mut start = 0usize;
    while start < mutations.len() {
        let end = next_chunk_end(&mutations, start, max_chunk_ops, max_chunk_bytes);
        let updated = tree.apply_batch(group, &mutations[start..end])?;
        if updated.root() != tree.root() {
            group.commit_app_data(updated.root())?;
            tree = updated;
        }
        start = end;
    }
    Ok(())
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
        for &op in ops {
            op.validate()?;
        }

        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        let _guard = OverlayWriterGuard::enter(&self.inner)?;

        // Compute upper bound for the incoming batch's memory lease expansion.
        let mut added_bytes = 0usize;
        for &op in ops {
            added_bytes = added_bytes
                .checked_add(entry_charge(op.key().len(), op.value()))
                .ok_or_else(crate::budget::exhausted)?;
        }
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

    pub fn flush_delta_overlay(&self) -> Result<OverlayFlushStats> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        self.flush_overlay_state(&mut state)
    }

    pub(crate) fn flush_delta_overlay_if_pending(&self, nonblocking: bool) -> Result<()> {
        if !self.inner.delta_overlay.has_pending() {
            return Ok(());
        }
        if nonblocking {
            let Some(mut state) = self.inner.delta_overlay.try_lock_state(&self.inner)? else {
                return Err(Error::ResourceExhausted("raw writer is busy".to_owned()));
            };
            if !state.entries.is_empty() {
                self.flush_overlay_state(&mut state)?;
            }
        } else {
            let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
            if !state.entries.is_empty() {
                self.flush_overlay_state(&mut state)?;
            }
        }
        Ok(())
    }

    /// Flush any pending delta overlay once `Store::drain` has closed admission and waited idle.
    pub(crate) fn flush_delta_overlay_drained(&self) -> Result<()> {
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        if state.entries.is_empty() {
            return Ok(());
        }
        let _working = reserve_working(&self.inner)?;
        let mut group = self.inner.lock_group()?;
        flush_recovered_into_group(&mut group, self.limits(), &state.entries)?;
        state.clear_after_flush()?;
        self.inner
            .delta_overlay
            .published
            .store(state.rebuild_snapshot());
        self.inner
            .delta_overlay
            .pending_count
            .store(0, Ordering::Release);
        self.inner
            .delta_overlay
            .pending_bytes
            .store(0, Ordering::Release);
        Ok(())
    }

    fn flush_overlay_state(&self, state: &mut DeltaOverlayState) -> Result<OverlayFlushStats> {
        if state.entries.is_empty() {
            return Ok(OverlayFlushStats {
                flushed_ops: 0,
                flushed_bytes: 0,
                generation: self.generation()?,
            });
        }
        let flushed_ops = state.entries.len();
        let flushed_bytes = state.charged;
        let generation = self.commit_overlay_entries(&state.entries)?;
        state.clear_after_flush()?;
        self.inner
            .delta_overlay
            .published
            .store(state.rebuild_snapshot());
        self.inner
            .delta_overlay
            .pending_count
            .store(0, Ordering::Release);
        self.inner
            .delta_overlay
            .pending_bytes
            .store(0, Ordering::Release);
        Ok(OverlayFlushStats {
            flushed_ops,
            flushed_bytes,
            generation,
        })
    }

    fn commit_overlay_entries(&self, entries: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> Result<u64> {
        let mutations: Vec<Mutation<'_>> = entries
            .iter()
            .map(|(k, v)| Mutation {
                key: k.as_slice(),
                value: v.as_deref(),
            })
            .collect();

        let limits = self.limits();
        let max_chunk_bytes =
            (limits.max_write_bytes / 2).max(tree::MAX_VALUE_BYTES + tree::MAX_KEY_BYTES);
        let max_chunk_ops =
            ((limits.memory_bytes / 4).saturating_sub(tree::WORKING_BYTES) / 1024).max(1);

        let mut last_generation = self.generation()?;
        let mut start = 0usize;
        while start < mutations.len() {
            let end = next_chunk_end(&mutations, start, max_chunk_ops, max_chunk_bytes);
            let tx = self.begin_write_for_overlay_flush(DEFAULT_FLUSH_WAIT)?;
            last_generation = tx.commit_overlay_batch(&mutations[start..end])?;
            start = end;
        }
        Ok(last_generation)
    }

    #[cfg(test)]
    pub(crate) fn overlay_wal_path(&self) -> Result<PathBuf> {
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        Ok(state.wal.path().to_path_buf())
    }
}
