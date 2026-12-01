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
    use crate::test_support::{create_store, open_store};

    fn expected_charge(model: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> usize {
        model
            .iter()
            .map(|(k, v)| entry_charge(k.len(), v.as_deref()))
            .sum()
    }

    fn ptr_of(v: &Option<Arc<[u8]>>) -> Result<*const u8> {
        v.as_ref()
            .map(|b| Arc::as_ptr(b) as *const u8)
            .ok_or_else(|| Error::Corruption("missing value".into()))
    }

    #[test]
    fn amortized_doubling_compaction_arc_sharing_and_exact_charge() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::for_memory_budget(16 << 20)?;
        let store = create_store(dir.path(), "delta-overlay-unit.img", 32 << 20, limits);
        let mut model: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let insert_range = |model: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
                            r: std::ops::Range<u32>|
         -> Result<()> {
            for i in r {
                let (k, v) = (
                    format!("k/{i:04}").into_bytes(),
                    format!("v/{i:04}").into_bytes(),
                );
                store.put_overlay(&k, &v)?;
                model.insert(k, Some(v));
            }
            Ok(())
        };

        insert_range(&mut model, 0..63)?;
        {
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(
                (
                    s.base.len(),
                    s.delta.len(),
                    s.unique_entries,
                    s.charged,
                    s.lease.bytes()
                ),
                (0, 63, 63, expected_charge(&model), expected_charge(&model))
            );
        }
        insert_range(&mut model, 63..64)?;
        let snap_64 = store.snapshot()?;
        let (k0_ptr, v0_ptr) = {
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!((s.base.len(), s.delta.len(), s.unique_entries), (64, 0, 64));
            let (k0, v0) = s.base.get_key_value(b"k/0000".as_slice()).unwrap();
            (Arc::as_ptr(k0), ptr_of(v0)?)
        };

        insert_range(&mut model, 64..127)?;
        {
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(
                (s.base.len(), s.delta.len(), s.unique_entries),
                (64, 63, 127)
            );
        }
        insert_range(&mut model, 127..128)?;
        {
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(
                (s.base.len(), s.delta.len(), s.unique_entries),
                (128, 0, 128)
            );
            let (k0, v0) = s.base.get_key_value(b"k/0000".as_slice()).unwrap();
            assert!(std::ptr::eq(Arc::as_ptr(k0), k0_ptr) && std::ptr::eq(ptr_of(v0)?, v0_ptr));
        }
        assert!(
            snap_64.get(b"k/0064")?.is_none()
                && snap_64.get(b"k/0063")?.unwrap().as_slice() == b"v/0063"
        );

        insert_range(&mut model, 128..255)?;
        {
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(
                (s.base.len(), s.delta.len(), s.unique_entries),
                (128, 127, 255)
            );
        }
        insert_range(&mut model, 255..256)?;
        {
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(
                (
                    s.base.len(),
                    s.delta.len(),
                    s.unique_entries,
                    s.charged,
                    s.lease.bytes()
                ),
                (
                    256,
                    0,
                    256,
                    expected_charge(&model),
                    expected_charge(&model)
                )
            );
        }

        insert_range(&mut model, 256..258)?;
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
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert_eq!(
                (
                    s.base.len(),
                    s.delta.len(),
                    s.unique_entries,
                    s.charged,
                    s.lease.bytes(),
                    store.overlay_pending_ops(),
                    store.overlay_pending_bytes()
                ),
                (
                    256,
                    4,
                    model.len(),
                    expected_charge(&model),
                    expected_charge(&model),
                    model.len(),
                    expected_charge(&model)
                )
            );
        }

        let stats = store.flush_delta_overlay()?;
        assert_eq!(
            (stats.flushed_ops, stats.flushed_bytes),
            (258, expected_charge(&model))
        );
        {
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert!(
                s.is_empty() && s.unique_entries == 0 && s.charged == 0 && s.lease.bytes() == 0
            );
        }
        assert!(store.get(b"k/0002")?.is_none() && store.get(b"k/0257")?.is_none());
        assert_eq!(
            (
                store.get(b"k/0001")?.unwrap().as_slice(),
                store.get(b"k/0256")?.unwrap().as_slice()
            ),
            (
                b"base-overwrite-short".as_slice(),
                b"delta-overwrite".as_slice()
            )
        );
        Ok(())
    }

    #[test]
    fn apply_owned_batch_moves_arc_ownership_without_copy_and_preserves_exact_charge() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let limits = Limits::for_memory_budget(16 << 20)?;
        let store = create_store(
            dir.path(),
            "delta-overlay-owned-zero-copy.img",
            32 << 20,
            limits.clone(),
        );
        let mut model: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let owned_k1 = group_commit::OwnedOverlayOp::from_op(OverlayOp::Put(
            b"zc/alpha",
            b"payload-alpha-zero-copy",
        ));
        let owned_k2 = group_commit::OwnedOverlayOp::from_op(OverlayOp::Put(
            b"zc/beta",
            b"payload-beta-zero-copy",
        ));
        let (k1_ptr, v1_ptr, k2_ptr, v2_ptr) = (
            Arc::as_ptr(&owned_k1.key),
            ptr_of(&owned_k1.value)?,
            Arc::as_ptr(&owned_k2.key),
            ptr_of(&owned_k2.value)?,
        );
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
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            let (sk1, sv1) = s.delta.get_key_value(b"zc/alpha".as_slice()).unwrap();
            let (sk2, sv2) = s.delta.get_key_value(b"zc/beta".as_slice()).unwrap();
            assert!(
                std::ptr::eq(Arc::as_ptr(sk1), k1_ptr)
                    && std::ptr::eq(ptr_of(sv1)?, v1_ptr)
                    && std::ptr::eq(Arc::as_ptr(sk2), k2_ptr)
                    && std::ptr::eq(ptr_of(sv2)?, v2_ptr)
            );
            assert_eq!(
                (s.charged, s.lease.bytes(), store.overlay_pending_bytes()),
                (
                    expected_charge(&model),
                    expected_charge(&model),
                    expected_charge(&model)
                )
            );
        }

        let owned_update =
            group_commit::OwnedOverlayOp::from_op(OverlayOp::Put(b"zc/alpha", b"updated-alpha"));
        let v1_new_ptr = ptr_of(&owned_update.value)?;
        let owned_delete = group_commit::OwnedOverlayOp::from_op(OverlayOp::Delete(b"zc/beta"));
        model.insert(b"zc/alpha".to_vec(), Some(b"updated-alpha".to_vec()));
        model.insert(b"zc/beta".to_vec(), None);
        store.commit_owned_overlay_epoch(
            vec![owned_update, owned_delete],
            entry_charge(b"zc/alpha".len(), Some(b"updated-alpha"))
                + entry_charge(b"zc/beta".len(), None),
        )?;
        {
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            let (sk1, sv1) = s.delta.get_key_value(b"zc/alpha".as_slice()).unwrap();
            assert!(
                std::ptr::eq(Arc::as_ptr(sk1), k1_ptr) && std::ptr::eq(ptr_of(sv1)?, v1_new_ptr)
            );
            assert_eq!(
                (s.unique_entries, s.charged, s.lease.bytes()),
                (2, expected_charge(&model), expected_charge(&model))
            );
        }
        assert!(
            store.get(b"zc/alpha")?.unwrap().as_slice() == b"updated-alpha"
                && store.get(b"zc/beta")?.is_none()
        );
        drop(store);

        let reopened = open_store(dir.path(), "delta-overlay-owned-zero-copy.img", limits);
        assert!(
            reopened.get(b"zc/alpha")?.unwrap().as_slice() == b"updated-alpha"
                && reopened.get(b"zc/beta")?.is_none()
        );
        Ok(())
    }

    #[test]
    fn soft_watermark_proactive_chunk_flush_drains_without_early_wal_checkpoint() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(
            dir.path(),
            "delta-overlay-soft-watermark.img",
            32 << 20,
            Limits::for_memory_budget(4 << 20)?,
        );
        store.set_overlay_flush_threshold_bytes(32 * 1024)?;
        assert_eq!(store.overlay_soft_watermark_bytes(), 24 * 1024);

        let (gen0, payload) = (store.generation()?, vec![0xA5u8; 2048]);
        let mut expected = BTreeMap::new();
        for i in 0u32..11 {
            let key = format!("sw/{i:05}").into_bytes();
            store.put_overlay(&key, &payload)?;
            expected.insert(key, payload.clone());
        }
        assert!(
            store.generation()? == gen0
                && store.overlay_pending_ops() == 11
                && store.overlay_pending_bytes() < store.overlay_soft_watermark_bytes()
                && store.try_flush_delta_overlay_proactive()?.is_none()
        );

        store.put_overlay(b"sw/00011", &payload)?;
        expected.insert(b"sw/00011".to_vec(), payload);
        assert!(
            store.generation()? > gen0
                && store.overlay_pending_bytes() > 0
                && store.overlay_pending_bytes() < 24 * 1024
        );

        let wal_path = store.overlay_wal_path()?;
        {
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert!(
                s.proactive_draining
                    && s.lease.bytes() == s.charged
                    && store.overlay_pending_bytes() == s.charged
                    && std::fs::metadata(&wal_path)?.len() > crate::PAGE_BYTES as u64
            );
        }
        let mut steps = 0usize;
        while store.overlay_pending_ops() > 0 {
            assert!(
                store
                    .try_flush_delta_overlay_proactive()?
                    .unwrap()
                    .flushed_ops
                    > 0
            );
            steps += 1;
            assert!(steps < 32);
        }
        assert_eq!(store.overlay_pending_bytes(), 0);
        {
            let s = store.inner.delta_overlay.lock_state(&store.inner)?;
            assert!(
                !s.proactive_draining
                    && s.lease.bytes() == 0
                    && std::fs::metadata(&wal_path)?.len() == crate::PAGE_BYTES as u64
            );
        }
        for (k, v) in &expected {
            assert_eq!(store.get(k)?.unwrap().as_slice(), v.as_slice());
        }
        Ok(())
    }
}
