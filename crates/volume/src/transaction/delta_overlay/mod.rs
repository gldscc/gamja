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
const SOFT_WATERMARK_DEN: usize = 4;
const PROACTIVE_CHUNK_BYTES_CAP: usize = 2 * 1024 * 1024;

pub(super) fn soft_flush_watermark_bytes(threshold: usize) -> usize {
    if threshold == 0 {
        return 0;
    }
    // 75% soft watermark relative to `flush_threshold_bytes`.
    (threshold - (threshold / SOFT_WATERMARK_DEN)).max(1)
}

pub(super) fn proactive_step_bytes(threshold: usize, added_bytes: usize) -> usize {
    let base_step = (threshold / 8).max(1);
    base_step
        .max(added_bytes.saturating_mul(2))
        .min(PROACTIVE_CHUNK_BYTES_CAP)
        .min(threshold.max(1))
}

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

pub(super) type OverlayMap = BTreeMap<Arc<[u8]>, Option<Arc<[u8]>>>;
pub(super) type OverlayEntry<'a> = (&'a Arc<[u8]>, &'a Option<Arc<[u8]>>);

enum KeyInput<'a> {
    Borrowed(&'a [u8]),
    Owned(Arc<[u8]>),
}

impl KeyInput<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(key) => key,
            Self::Owned(key) => key.as_ref(),
        }
    }

    fn into_arc(self) -> Arc<[u8]> {
        match self {
            Self::Borrowed(key) => Arc::from(key),
            Self::Owned(key) => key,
        }
    }
}

pub(super) struct DeltaOverlayState {
    pub(super) base: Arc<OverlayMap>,
    pub(super) delta: OverlayMap,
    pub(super) charged: usize,
    pub(super) unique_entries: usize,
    pub(super) proactive_draining: bool,
    pub(super) lease: Lease,
    pub(super) wal: OverlayWal,
}

impl DeltaOverlayState {
    pub(super) fn is_empty(&self) -> bool {
        self.base.is_empty() && self.delta.is_empty()
    }

    pub(super) fn rebuild_snapshot(&self) -> Arc<OverlaySnapshot> {
        OverlaySnapshot::from_parts(Arc::clone(&self.base), self.delta.clone())
    }

    fn apply_entry(&mut self, key: KeyInput<'_>, value: Option<Arc<[u8]>>) {
        let key_slice = key.as_slice();
        let key_len = key_slice.len();
        let new_charge = entry_charge(key_len, value.as_deref());
        if let Some(slot) = self.delta.get_mut(key_slice) {
            let old_charge = entry_charge(key_len, slot.as_deref());
            *slot = value;
            debug_assert!(self.charged >= old_charge);
            self.charged = self.charged - old_charge + new_charge;
        } else if let Some((existing_key, base_value)) = self.base.get_key_value(key_slice) {
            let old_charge = entry_charge(key_len, base_value.as_deref());
            self.delta.insert(Arc::clone(existing_key), value);
            debug_assert!(self.charged >= old_charge);
            self.charged = self.charged - old_charge + new_charge;
        } else {
            self.delta.insert(key.into_arc(), value);
            self.charged += new_charge;
            self.unique_entries += 1;
        }
    }

    fn maybe_compact_delta(&mut self) {
        if self.delta.len() >= self.base.len().max(DELTA_COMPACT_LIMIT) {
            let base_map = Arc::make_mut(&mut self.base);
            for (k, v) in std::mem::take(&mut self.delta) {
                base_map.insert(k, v);
            }
            debug_assert_eq!(base_map.len(), self.unique_entries);
        }
    }

    fn apply_in_memory(&mut self, ops: &[OverlayOp<'_>]) {
        for &op in ops {
            self.apply_entry(KeyInput::Borrowed(op.key()), op.value().map(Arc::from));
        }
        self.maybe_compact_delta();
    }

    /// Move pre-allocated `Arc<[u8]>` keys and values from group commit directly into `delta`/`base`
    /// without a second heap allocation or payload byte copy.
    fn apply_owned_batch(&mut self, ops: Vec<group_commit::OwnedOverlayOp>) {
        for op in ops {
            self.apply_entry(KeyInput::Owned(op.key), op.value);
        }
        self.maybe_compact_delta();
    }

    /// Prune keys strictly before `split_key` after they have been durably committed to the
    /// COW B+Tree. Preserves RPO=0: `wal.checkpoint()` only executes once `self.is_empty()`.
    pub(super) fn prune_prefix_before(
        &mut self,
        split_key: &[u8],
        flushed_ops: usize,
        flushed_charge: usize,
    ) -> Result<()> {
        if self
            .base
            .first_key_value()
            .is_some_and(|(k, _)| k.as_ref() < split_key)
        {
            if self
                .base
                .last_key_value()
                .is_some_and(|(k, _)| k.as_ref() < split_key)
            {
                self.base = Arc::new(BTreeMap::new());
            } else {
                let tail: OverlayMap = self
                    .base
                    .range::<[u8], _>((
                        std::ops::Bound::Included(split_key),
                        std::ops::Bound::Unbounded,
                    ))
                    .map(|(k, v)| (Arc::clone(k), v.clone()))
                    .collect();
                self.base = Arc::new(tail);
            }
        }
        if self
            .delta
            .first_key_value()
            .is_some_and(|(k, _)| k.as_ref() < split_key)
        {
            if self
                .delta
                .last_key_value()
                .is_some_and(|(k, _)| k.as_ref() < split_key)
            {
                self.delta.clear();
            } else {
                self.delta = self.delta.split_off(split_key);
            }
        }
        debug_assert!(self.charged >= flushed_charge);
        debug_assert!(self.unique_entries >= flushed_ops);
        self.charged -= flushed_charge;
        self.unique_entries -= flushed_ops;
        self.lease.resize(self.charged)?;
        if self.is_empty() {
            self.proactive_draining = false;
            self.wal.checkpoint()?;
        }
        Ok(())
    }

    pub(super) fn clear_after_flush(&mut self) -> Result<()> {
        self.delta.clear();
        self.base = Arc::new(BTreeMap::new());
        self.charged = 0;
        self.unique_entries = 0;
        self.proactive_draining = false;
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
        let (mut wal, recovered) = OverlayWal::open_and_replay(control_path, is_image, group_id)?;
        let threshold = default_flush_threshold_bytes(limits);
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
                    let base_map: OverlayMap = recovered
                        .into_iter()
                        .map(|(key, value)| (Arc::from(key), value.map(Arc::from)))
                        .collect();
                    let pending_count = base_map.len();
                    let base = Arc::new(base_map);
                    let snapshot = OverlaySnapshot::from_parts(Arc::clone(&base), BTreeMap::new());
                    return Ok(Self {
                        state: OrderedMutex::new_in(
                            lock_domain,
                            DeltaOverlayState {
                                base,
                                delta: BTreeMap::new(),
                                charged,
                                unique_entries: pending_count,
                                proactive_draining: false,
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
                    base: Arc::new(BTreeMap::new()),
                    delta: BTreeMap::new(),
                    charged,
                    unique_entries: 0,
                    proactive_draining: false,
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

    pub(crate) fn load(&self) -> arc_swap::Guard<Arc<OverlaySnapshot>> {
        self.published.load()
    }

    pub(crate) fn snapshot(&self) -> Arc<OverlaySnapshot> {
        Arc::clone(&self.published.load())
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

enum EpochBatch<'a> {
    Borrowed(&'a [OverlayOp<'a>]),
    Owned(Vec<group_commit::OwnedOverlayOp>),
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

    pub fn overlay_soft_watermark_bytes(&self) -> usize {
        soft_flush_watermark_bytes(self.overlay_flush_threshold_bytes())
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

    pub(super) fn publish_overlay_state(&self, state: &DeltaOverlayState) {
        self.inner
            .delta_overlay
            .published
            .store(state.rebuild_snapshot());
        self.inner
            .delta_overlay
            .pending_count
            .store(state.unique_entries, Ordering::Release);
        self.inner
            .delta_overlay
            .pending_bytes
            .store(state.charged, Ordering::Release);
    }

    pub(super) fn commit_overlay_epoch(
        &self,
        ops: &[OverlayOp<'_>],
        added_bytes: usize,
    ) -> Result<()> {
        self.commit_overlay_epoch_inner(EpochBatch::Borrowed(ops), added_bytes)
    }

    fn commit_owned_overlay_epoch(
        &self,
        ops: Vec<group_commit::OwnedOverlayOp>,
        added_bytes: usize,
    ) -> Result<()> {
        self.commit_overlay_epoch_inner(EpochBatch::Owned(ops), added_bytes)
    }

    fn commit_overlay_epoch_inner(&self, batch: EpochBatch<'_>, added_bytes: usize) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        let target_peak = state
            .charged
            .checked_add(added_bytes)
            .ok_or_else(crate::budget::exhausted)?;
        if state.lease.resize(target_peak).is_err() {
            if !state.is_empty() {
                self.flush_overlay_state(&mut state)?;
                state.lease.resize(added_bytes)?;
            } else {
                state.lease.resize(target_peak)?;
            }
        }

        let wal_res = match &batch {
            EpochBatch::Borrowed(ops) => state.wal.append_batch(ops),
            EpochBatch::Owned(ops) => {
                let wal_ops: Vec<OverlayOp<'_>> = ops
                    .iter()
                    .map(group_commit::OwnedOverlayOp::as_op)
                    .collect();
                state.wal.append_batch(&wal_ops)
            }
        };
        if let Err(error) = wal_res {
            let charged = state.charged;
            let _ = state.lease.resize(charged);
            if matches!(error, Error::Io(_) | Error::Corruption(_)) {
                self.inner.fenced.store(true, Ordering::Release);
            }
            return Err(error);
        }

        match batch {
            EpochBatch::Borrowed(ops) => state.apply_in_memory(ops),
            EpochBatch::Owned(ops) => state.apply_owned_batch(ops),
        }
        let charged = state.charged;
        state.lease.resize(charged)?;
        self.publish_overlay_state(&state);

        let threshold = self.overlay_flush_threshold_bytes();
        let soft_watermark = soft_flush_watermark_bytes(threshold);
        if state.charged >= threshold {
            self.flush_overlay_state(&mut state)?;
        } else if state.charged >= soft_watermark || state.proactive_draining {
            state.proactive_draining = true;
            let step_bytes = proactive_step_bytes(threshold, added_bytes);
            self.flush_overlay_chunk_proactive(&mut state, step_bytes)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn overlay_wal_path(&self) -> Result<PathBuf> {
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        Ok(state.wal.path().to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::Group;

    fn expected_charge(model: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> usize {
        model
            .iter()
            .map(|(k, v)| entry_charge(k.len(), v.as_deref()))
            .sum()
    }

    #[test]
    fn amortized_doubling_compaction_arc_sharing_and_exact_charge() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("delta-overlay-unit.img");
        let limits = Limits::for_memory_budget(16 * 1024 * 1024)?;
        let store = Store::new(Group::create_image(&path, 32 << 20)?, limits)?;

        let mut model: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();

        // 1. Insert 63 keys: no compaction yet (`delta.len() < 64`).
        for i in 0..63u32 {
            let key = format!("k/{i:04}").into_bytes();
            let val = format!("v/{i:04}").into_bytes();
            store.put_overlay(&key, &val)?;
            model.insert(key, Some(val));
        }
        {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(state.base.len(), 0);
            assert_eq!(state.delta.len(), 63);
            assert_eq!(state.unique_entries, 63);
            assert_eq!(state.charged, expected_charge(&model));
            assert_eq!(state.lease.bytes(), state.charged);
        }

        // 2. 64th key compacts `delta` into `base` (`64 >= 0.max(64)`).
        store.put_overlay(b"k/0063", b"v/0063")?;
        model.insert(b"k/0063".to_vec(), Some(b"v/0063".to_vec()));

        // Pin a snapshot so `Arc::strong_count(&state.base) > 1` on the next compaction,
        // and capture the `Arc<[u8]>` data pointers for `k/0000`.
        let snap_64 = store.snapshot()?;
        let (k0_ptr, v0_ptr) = {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(state.base.len(), 64);
            assert_eq!(state.delta.len(), 0);
            assert_eq!(state.unique_entries, 64);
            let (k0, v0) = state
                .base
                .get_key_value(b"k/0000".as_slice())
                .ok_or_else(|| Error::Corruption("missing k/0000".into()))?;
            (
                Arc::as_ptr(k0),
                v0.as_ref()
                    .map(Arc::as_ptr)
                    .ok_or_else(|| Error::Corruption("missing v0".into()))?,
            )
        };

        // 3. Insert 63 more keys (total 127): still in `delta` (`63 < base.len() == 64`).
        for i in 64..127u32 {
            let key = format!("k/{i:04}").into_bytes();
            let val = format!("v/{i:04}").into_bytes();
            store.put_overlay(&key, &val)?;
            model.insert(key, Some(val));
        }
        {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(state.base.len(), 64);
            assert_eq!(state.delta.len(), 63);
            assert_eq!(state.unique_entries, 127);
        }

        // 4. 128th key compacts (`64 >= 64`) via `Arc::make_mut`, preserving `Arc<[u8]>` pointers
        // without copying existing payload bytes even while `snap_64` is alive.
        store.put_overlay(b"k/0127", b"v/0127")?;
        model.insert(b"k/0127".to_vec(), Some(b"v/0127".to_vec()));
        {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(state.base.len(), 128);
            assert_eq!(state.delta.len(), 0);
            assert_eq!(state.unique_entries, 128);
            let (k0, v0) = state
                .base
                .get_key_value(b"k/0000".as_slice())
                .ok_or_else(|| Error::Corruption("missing k/0000 after compact".into()))?;
            assert!(std::ptr::eq(Arc::as_ptr(k0), k0_ptr));
            assert!(std::ptr::eq(
                v0.as_ref()
                    .map(Arc::as_ptr)
                    .ok_or_else(|| Error::Corruption("missing v0 after compact".into()))?,
                v0_ptr
            ));
        }
        assert!(snap_64.get(b"k/0064")?.is_none());
        assert_eq!(snap_64.get(b"k/0063")?.unwrap().as_slice(), b"v/0063");

        // 5. Insert 127 more keys (total 255): must NOT compact at 64, stays in `delta` until 128.
        for i in 128..255u32 {
            let key = format!("k/{i:04}").into_bytes();
            let val = format!("v/{i:04}").into_bytes();
            store.put_overlay(&key, &val)?;
            model.insert(key, Some(val));
        }
        {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(state.base.len(), 128);
            assert_eq!(state.delta.len(), 127);
            assert_eq!(state.unique_entries, 255);
        }

        // 6. 256th distinct key triggers compaction (`128 >= 128`) to `base.len() == 256`.
        store.put_overlay(b"k/0255", b"v/0255")?;
        model.insert(b"k/0255".to_vec(), Some(b"v/0255".to_vec()));
        {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(state.base.len(), 256);
            assert_eq!(state.delta.len(), 0);
            assert_eq!(state.unique_entries, 256);
            assert_eq!(state.charged, expected_charge(&model));
            assert_eq!(state.lease.bytes(), state.charged);
        }

        // 7. Add new keys to `delta`, then overwrite & delete keys in both `base` and `delta`
        // so both tiers are populated and overlapping at flush time.
        store.put_overlay(b"k/0256", b"v/0256")?;
        store.put_overlay(b"k/0257", b"v/0257")?;
        model.insert(b"k/0256".to_vec(), Some(b"v/0256".to_vec()));
        model.insert(b"k/0257".to_vec(), Some(b"v/0257".to_vec()));

        store.apply_overlay_batch(&[
            OverlayOp::Put(b"k/0001", b"base-overwrite-long-value"),
            OverlayOp::Put(b"k/0001", b"base-overwrite-short"),
            OverlayOp::Delete(b"k/0002"),
            OverlayOp::Put(b"k/0256", b"delta-overwrite"),
            OverlayOp::Delete(b"k/0257"),
        ])?;
        model.insert(b"k/0001".to_vec(), Some(b"base-overwrite-short".to_vec()));
        model.insert(b"k/0002".to_vec(), None);
        model.insert(b"k/0256".to_vec(), Some(b"delta-overwrite".to_vec()));
        model.insert(b"k/0257".to_vec(), None);

        {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(state.base.len(), 256);
            assert_eq!(state.delta.len(), 4);
            assert_eq!(state.unique_entries, model.len());
            assert_eq!(state.charged, expected_charge(&model));
            assert_eq!(state.lease.bytes(), state.charged);
            assert_eq!(store.overlay_pending_ops(), model.len());
            assert_eq!(store.overlay_pending_bytes(), state.charged);
        }

        let stats = store.flush_delta_overlay()?;
        assert_eq!(stats.flushed_ops, 258);
        assert_eq!(stats.flushed_bytes, expected_charge(&model));
        {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert!(state.is_empty());
            assert_eq!(state.unique_entries, 0);
            assert_eq!(state.charged, 0);
            assert_eq!(state.lease.bytes(), 0);
        }
        assert!(store.get(b"k/0002")?.is_none());
        assert!(store.get(b"k/0257")?.is_none());
        assert_eq!(
            store.get(b"k/0001")?.unwrap().as_slice(),
            b"base-overwrite-short"
        );
        assert_eq!(
            store.get(b"k/0256")?.unwrap().as_slice(),
            b"delta-overwrite"
        );
        Ok(())
    }

    #[test]
    fn apply_owned_batch_moves_arc_ownership_without_copy_and_preserves_exact_charge() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("delta-overlay-owned-zero-copy.img");
        let limits = Limits::for_memory_budget(16 * 1024 * 1024)?;
        let store = Store::new(Group::create_image(&path, 32 << 20)?, limits)?;

        let mut model: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let owned_k1 = group_commit::OwnedOverlayOp::from_op(OverlayOp::Put(
            b"zc/alpha",
            b"payload-alpha-zero-copy",
        ));
        let owned_k2 = group_commit::OwnedOverlayOp::from_op(OverlayOp::Put(
            b"zc/beta",
            b"payload-beta-zero-copy",
        ));
        let k1_ptr = Arc::as_ptr(&owned_k1.key);
        let v1_ptr = owned_k1
            .value
            .as_ref()
            .map(Arc::as_ptr)
            .ok_or_else(|| Error::Corruption("missing owned_k1 value".into()))?;
        let k2_ptr = Arc::as_ptr(&owned_k2.key);
        let v2_ptr = owned_k2
            .value
            .as_ref()
            .map(Arc::as_ptr)
            .ok_or_else(|| Error::Corruption("missing owned_k2 value".into()))?;

        model.insert(
            b"zc/alpha".to_vec(),
            Some(b"payload-alpha-zero-copy".to_vec()),
        );
        model.insert(
            b"zc/beta".to_vec(),
            Some(b"payload-beta-zero-copy".to_vec()),
        );

        let added = entry_charge(b"zc/alpha".len(), Some(b"payload-alpha-zero-copy"))
            + entry_charge(b"zc/beta".len(), Some(b"payload-beta-zero-copy"));
        store.commit_owned_overlay_epoch(vec![owned_k1, owned_k2], added)?;

        {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            let (stored_k1, stored_v1) = state
                .delta
                .get_key_value(b"zc/alpha".as_slice())
                .ok_or_else(|| Error::Corruption("missing zc/alpha".into()))?;
            let (stored_k2, stored_v2) = state
                .delta
                .get_key_value(b"zc/beta".as_slice())
                .ok_or_else(|| Error::Corruption("missing zc/beta".into()))?;

            // Exact pointer identity proves zero-copy Arc<[u8]> ownership transfer.
            assert!(std::ptr::eq(Arc::as_ptr(stored_k1), k1_ptr));
            assert!(std::ptr::eq(
                stored_v1
                    .as_ref()
                    .map(Arc::as_ptr)
                    .ok_or_else(|| Error::Corruption("missing stored_v1".into()))?,
                v1_ptr
            ));
            assert!(std::ptr::eq(Arc::as_ptr(stored_k2), k2_ptr));
            assert!(std::ptr::eq(
                stored_v2
                    .as_ref()
                    .map(Arc::as_ptr)
                    .ok_or_else(|| Error::Corruption("missing stored_v2".into()))?,
                v2_ptr
            ));
            assert_eq!(state.charged, expected_charge(&model));
            assert_eq!(state.lease.bytes(), state.charged);
            assert_eq!(store.overlay_pending_bytes(), state.charged);
        }

        // Overwrite an existing delta key with a new OwnedOverlayOp -> value Arc moves zero-copy.
        let owned_update =
            group_commit::OwnedOverlayOp::from_op(OverlayOp::Put(b"zc/alpha", b"updated-alpha"));
        let v1_new_ptr = owned_update
            .value
            .as_ref()
            .map(Arc::as_ptr)
            .ok_or_else(|| Error::Corruption("missing updated value".into()))?;
        let owned_delete = group_commit::OwnedOverlayOp::from_op(OverlayOp::Delete(b"zc/beta"));
        model.insert(b"zc/alpha".to_vec(), Some(b"updated-alpha".to_vec()));
        model.insert(b"zc/beta".to_vec(), None);

        let added2 = entry_charge(b"zc/alpha".len(), Some(b"updated-alpha"))
            + entry_charge(b"zc/beta".len(), None);
        store.commit_owned_overlay_epoch(vec![owned_update, owned_delete], added2)?;

        {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            let (stored_k1, stored_v1) = state
                .delta
                .get_key_value(b"zc/alpha".as_slice())
                .ok_or_else(|| Error::Corruption("missing zc/alpha after update".into()))?;
            assert!(std::ptr::eq(Arc::as_ptr(stored_k1), k1_ptr));
            assert!(std::ptr::eq(
                stored_v1
                    .as_ref()
                    .map(Arc::as_ptr)
                    .ok_or_else(|| Error::Corruption("missing updated stored_v1".into()))?,
                v1_new_ptr
            ));
            assert_eq!(state.unique_entries, 2);
            assert_eq!(state.charged, expected_charge(&model));
            assert_eq!(state.lease.bytes(), state.charged);
        }

        assert_eq!(
            store.get(b"zc/alpha")?.unwrap().as_slice(),
            b"updated-alpha"
        );
        assert!(store.get(b"zc/beta")?.is_none());

        drop(store);
        let reopened = Store::open(
            std::slice::from_ref(&path),
            Limits::for_memory_budget(16 * 1024 * 1024)?,
        )?;
        assert_eq!(
            reopened.get(b"zc/alpha")?.unwrap().as_slice(),
            b"updated-alpha"
        );
        assert!(reopened.get(b"zc/beta")?.is_none());
        Ok(())
    }

    #[test]
    fn soft_watermark_proactive_chunk_flush_drains_without_early_wal_checkpoint() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("delta-overlay-soft-watermark.img");
        let limits = Limits::for_memory_budget(4 * 1024 * 1024)?;
        let store = Store::new(Group::create_image(&path, 32 << 20)?, limits)?;
        store.set_overlay_flush_threshold_bytes(32 * 1024)?;
        assert_eq!(store.overlay_soft_watermark_bytes(), 24 * 1024);

        let gen0 = store.generation()?;
        let payload = vec![0xA5u8; 2048];
        let mut expected = BTreeMap::new();

        // 11 entries * (64 + 8 + 2048) = 23,320 bytes < 24,576 (75% soft watermark).
        for i in 0u32..11 {
            let key = format!("sw/{i:05}").into_bytes();
            store.put_overlay(&key, &payload)?;
            expected.insert(key, payload.clone());
        }
        assert_eq!(store.generation()?, gen0);
        assert_eq!(store.overlay_pending_ops(), 11);
        assert!(store.overlay_pending_bytes() < store.overlay_soft_watermark_bytes());
        assert!(store.try_flush_delta_overlay_proactive()?.is_none());

        // 12th entry crosses 24 KiB soft watermark while remaining well below 32 KiB hard limit,
        // triggering a bounded proactive chunk flush without checkpointing the un-drained WAL.
        let k11 = b"sw/00011".to_vec();
        store.put_overlay(&k11, &payload)?;
        expected.insert(k11, payload.clone());

        let gen_after_soft = store.generation()?;
        assert!(gen_after_soft > gen0);
        let pending_after_soft = store.overlay_pending_bytes();
        assert!(pending_after_soft > 0 && pending_after_soft < 24 * 1024);

        let wal_path = store.overlay_wal_path()?;
        {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert!(state.proactive_draining);
            assert_eq!(state.lease.bytes(), state.charged);
            assert_eq!(store.overlay_pending_bytes(), state.charged);
            assert!(std::fs::metadata(&wal_path)?.len() > crate::PAGE_BYTES as u64);
        }

        // Complete draining via non-blocking proactive steps; WAL checkpoints only when empty.
        let mut steps = 0usize;
        while store.overlay_pending_ops() > 0 {
            let stats = store
                .try_flush_delta_overlay_proactive()?
                .ok_or_else(|| Error::Corruption("expected proactive flush step".into()))?;
            assert!(stats.flushed_ops > 0);
            steps += 1;
            assert!(steps < 32, "proactive drain should converge rapidly");
        }
        assert_eq!(store.overlay_pending_bytes(), 0);
        {
            let state = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert!(!state.proactive_draining);
            assert_eq!(state.lease.bytes(), 0);
            assert_eq!(
                std::fs::metadata(&wal_path)?.len(),
                crate::PAGE_BYTES as u64
            );
        }

        for (k, v) in &expected {
            assert_eq!(store.get(k)?.unwrap().as_slice(), v.as_slice());
        }
        Ok(())
    }
}
