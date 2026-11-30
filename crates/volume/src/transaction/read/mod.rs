use std::{
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

use super::{
    Inner, Permit, PublishedView, READ_VIEW_SHARDS, Store, current_view_shard,
    delta_overlay::OverlaySnapshot,
    fenced, lock_error,
    pins::{PinHandle, SLOT_PENDING, SnapshotPinRef},
};
use crate::{
    Address, Error, PAGE_BYTES, Result,
    budget::{Budget, Class, Lease, VIEW_BYTES},
    device::{Group, SegmentRef, SnapshotReader},
    page::{PageRead, VerifiedPage},
    tree::{self, Mutation, Tree, filter::PrefixFilter},
};
mod batch;
mod cached;
mod scan;

pub(super) use scan::{
    ALLOCATION_OVERHEAD, collect_scan, collect_scan_prefix, get_value, next_row, next_row_where,
    read_payload, retain_row, retain_value,
};
pub use scan::{Scan, Value};

pub(super) fn pin_expired() -> Error {
    Error::Conflict("snapshot pin expired; retry on a fresh snapshot".into())
}

pub(super) fn reserve_cursor(inner: &Inner) -> Result<Lease> {
    inner.reserve(
        tree::CURSOR_WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES,
        Class::General,
    )
}

/// One immutable root and its committed device bounds. It never holds the writer mutex.
pub struct Snapshot {
    pub(super) reader: SnapshotReader,
    pub(super) tree: Tree,
    pub(super) filter: Arc<PrefixFilter>,
    pub(super) overlay: Arc<OverlaySnapshot>,
    pub(super) inner: Arc<Inner>,
    pub(super) pin: SnapshotPinRef,
    _view_memory: Lease,
    _permit: Permit,
}

impl Store {
    pub fn snapshot(&self) -> Result<Snapshot> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let (reader, filter, overlay, permit, pin) = self
            .admit_published_view(None)?
            .ok_or_else(|| Error::Corruption("missing unconditional snapshot view".into()))?;
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        Ok(self.snapshot_from_reader(permit, memory, reader, filter, overlay, pin))
    }

    /// Return no new value when the caller cached this key at the exact published generation.
    /// Both paths require ordinary read admission. A miss reads from the captured root.
    pub fn get_if_published_generation_changed(
        &self,
        key: &[u8],
        generation: u64,
    ) -> Result<Option<(u64, Option<Value>)>> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let Some((reader, filter, overlay, permit, pin)) =
            self.admit_published_view(Some(generation))?
        else {
            return Ok(None);
        };
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        let view = self.snapshot_from_reader(permit, memory, reader, filter, overlay, pin);
        Ok(Some((view.generation(), view.get(key)?)))
    }

    /// Atomically load the published `(PublishedView, Arc<OverlaySnapshot>)` pair via wait-free
    /// `ArcSwap` loads and record the pinned generation in the caller's wait-free `EpochSlot`
    /// (falling back to the overflow `ReadViewShard` map only for `>256` views or same-thread
    /// nested views). Because publishers commit `published.store(new)` strictly before clearing
    /// `delta_overlay`, any consistent `(overlay1, published, overlay2)` observation with
    /// `Arc::ptr_eq(&overlay1, &overlay2)` and post-`SeqCst`-store `published` re-check is
    /// linearizable and never misses flushed entries or admitted readers.
    #[allow(clippy::type_complexity)]
    fn admit_published_view(
        &self,
        skip_if_generation: Option<u64>,
    ) -> Result<
        Option<(
            SnapshotReader,
            Arc<PrefixFilter>,
            Arc<OverlaySnapshot>,
            Permit,
            SnapshotPinRef,
        )>,
    > {
        if self.is_fenced() {
            return Err(fenced());
        }
        if self.inner.admission.is_poisoned() {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(lock_error());
        }
        let mut guard = self.inner.read_views.acquire_view_guard(
            &self.inner,
            self.limits().max_read_views,
            false,
        )?;
        if let Some((idx, seq)) = guard.epoch_slot() {
            let slot = self.inner.read_views.epoch_slot(idx);
            let mut overflow_fallback = false;
            let admitted = loop {
                if slot.seq.load(Ordering::Acquire) != seq {
                    return Err(pin_expired());
                }
                let overlay_before = self.inner.delta_overlay.load();
                let published = self.inner.published.load();
                let view = published
                    .as_ref()
                    .ok_or_else(|| Error::ResourceExhausted("raw store is draining".into()))?;
                let overlay_after = self.inner.delta_overlay.load();
                let overlay_changed = !Arc::ptr_eq(&overlay_before, &overlay_after);
                drop(overlay_after);
                if overlay_changed {
                    continue;
                }
                let generation = view.reader.generation();
                if overlay_before.is_empty() && skip_if_generation == Some(generation) {
                    return Ok(None);
                }
                if generation >= SLOT_PENDING {
                    overflow_fallback = true;
                    break None;
                }
                // Linearization point: store reader generation (`SeqCst`), issue a `SeqCst` fence,
                // then re-check `published` so `min_active_reader_gen` cannot miss this reader.
                slot.publish_generation(generation);
                std::sync::atomic::fence(Ordering::SeqCst);
                let published_after = self.inner.published.load();
                if published_after
                    .as_ref()
                    .is_some_and(|recheck| Arc::ptr_eq(view, recheck))
                {
                    break Some((
                        view.reader.clone(),
                        view.filter.clone(),
                        Arc::clone(&overlay_before),
                    ));
                }
            };
            if let Some((reader, filter, overlay)) = admitted {
                guard.disarm();
                return Ok(Some(self.finish_admitted_view(
                    reader,
                    filter,
                    overlay,
                    PinHandle::EpochSlot { idx, seq },
                )));
            }
            if overflow_fallback {
                guard.release_epoch_slot_for_overflow();
            }
        }
        let shard_idx = current_view_shard();
        let mut shard = self.inner.read_views.lock_shard(shard_idx);
        let (reader, filter, overlay) = loop {
            let overlay_before = self.inner.delta_overlay.load();
            let published = self.inner.published.load();
            let view = published
                .as_ref()
                .ok_or_else(|| Error::ResourceExhausted("raw store is draining".into()))?;
            let overlay_after = self.inner.delta_overlay.load();
            let overlay_matches = Arc::ptr_eq(&overlay_before, &overlay_after);
            drop(overlay_after);
            if overlay_matches {
                if overlay_before.is_empty() && skip_if_generation == Some(view.reader.generation())
                {
                    return Ok(None);
                }
                break (
                    view.reader.clone(),
                    view.filter.clone(),
                    Arc::clone(&overlay_before),
                );
            }
        };
        let overflow_pin = shard.insert(shard_idx, reader.generation(), Instant::now());
        guard.disarm();
        drop(shard);
        Ok(Some(self.finish_admitted_view(
            reader,
            filter,
            overlay,
            PinHandle::Overflow(overflow_pin),
        )))
    }

    fn finish_admitted_view(
        &self,
        reader: SnapshotReader,
        filter: Arc<PrefixFilter>,
        overlay: Arc<OverlaySnapshot>,
        pin_handle: PinHandle,
    ) -> (
        SnapshotReader,
        Arc<PrefixFilter>,
        Arc<OverlaySnapshot>,
        Permit,
        SnapshotPinRef,
    ) {
        let pin = SnapshotPinRef::new(pin_handle.clone(), self.inner.read_views.clone());
        (
            reader,
            filter,
            overlay,
            Permit::new_view(self.inner.clone(), pin_handle),
            pin,
        )
    }

    fn snapshot_from_reader(
        &self,
        permit: Permit,
        memory: Lease,
        reader: SnapshotReader,
        filter: Arc<PrefixFilter>,
        overlay: Arc<OverlaySnapshot>,
        pin: SnapshotPinRef,
    ) -> Snapshot {
        let tree = Tree::new(reader.root());
        Snapshot {
            reader,
            tree,
            filter,
            overlay,
            inner: self.inner.clone(),
            pin,
            _view_memory: memory,
            _permit: permit,
        }
    }
}

struct CachedReader<'a> {
    reader: &'a SnapshotReader,
    cache: &'a super::cache::Cache,
    budget: &'a Budget,
}

impl PageRead for CachedReader<'_> {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        self.cache.read(self.reader, self.budget, address)
    }

    fn read_verified_page(&self, address: Address) -> Result<VerifiedPage> {
        self.cache.read_verified(self.reader, self.budget, address)
    }
}

impl Inner {
    pub(super) fn published_reader(&self) -> Result<SnapshotReader> {
        if self.fenced.load(std::sync::atomic::Ordering::Acquire) {
            return Err(fenced());
        }
        let view = self.published.load();
        let published = view
            .as_ref()
            .ok_or_else(|| Error::ResourceExhausted("raw store is draining".into()))?;
        Ok(published.reader.clone())
    }

    // The caller holds the writer mutex. Construct the reader before publishing wait-free via RCU.
    pub(super) fn finish_online_commit<T>(&self, group: &Group, commit: Result<T>) -> Result<T> {
        let result = commit.and_then(|value| {
            let publish = || {
                let reader = group.snapshot_reader()?;
                let filter = self.filter_state.lock().clone();
                self.published
                    .store(Some(Arc::new(PublishedView { reader, filter })));
                Ok::<_, Error>(value)
            };
            publish().map_err(|error| {
                Error::OutcomeUnknown(format!(
                    "durable root could not be published to readers: {error}"
                ))
            })
        });
        if result.is_err() {
            self.fenced
                .store(true, std::sync::atomic::Ordering::Release);
        }
        result
    }

    pub(super) fn finish_online_commit_with_mutations<T>(
        &self,
        group: &Group,
        commit: Result<T>,
        tree: Tree,
        mutations: &[Mutation<'_>],
    ) -> Result<T> {
        let result = commit.and_then(|value| {
            let publish = || {
                let reader = group.snapshot_reader()?;
                let mut next_filter = (**self.filter_state.lock()).clone();
                let cached = CachedReader {
                    reader: &reader,
                    cache: &self.cache,
                    budget: &self.budget,
                };
                next_filter.apply_mutations(&cached, &tree, mutations)?;
                let filter = Arc::new(next_filter);
                *self.filter_state.lock() = filter.clone();
                self.published
                    .store(Some(Arc::new(PublishedView { reader, filter })));
                Ok::<_, Error>(value)
            };
            publish().map_err(|error| {
                Error::OutcomeUnknown(format!(
                    "durable root could not be published to readers: {error}"
                ))
            })
        });
        if result.is_err() {
            self.fenced
                .store(true, std::sync::atomic::Ordering::Release);
        }
        result
    }

    pub(super) fn rebuild_filter_if_dirty_deletes(&self, group: &Group) -> Result<()> {
        let mut guard = self.filter_state.lock();
        if guard.deletes_since_rebuild() == 0 {
            return Ok(());
        }
        let reader = group.snapshot_reader()?;
        let tree = Tree::new(reader.root());
        let cached = CachedReader {
            reader: &reader,
            cache: &self.cache,
            budget: &self.budget,
        };
        let mut next = (**guard).clone();
        next.rebuild_if_dirty_deletes(&cached, &tree)?;
        *guard = Arc::new(next);
        Ok(())
    }

    // Only after admission has closed and all online users have left.
    pub(super) fn retire_published_reader(&self) {
        self.published.store(None);
    }
}

impl Snapshot {
    /// An admitted view belongs to one owner instance, even when another opens the same Group ID.
    pub fn belongs_to(&self, store: &Store) -> bool {
        Arc::ptr_eq(&self.inner, &store.inner)
    }

    /// True if this snapshot's pin was revoked by the starvation guard under disk pressure.
    pub fn is_pin_revoked(&self) -> bool {
        self.pin.is_revoked()
    }

    pub(crate) fn check_pin(&self) -> Result<()> {
        if self.pin.is_revoked() {
            return Err(pin_expired());
        }
        Ok(())
    }

    pub(super) fn enter_read_epoch(&self) -> Result<parking_lot::RwLockReadGuard<'_, ()>> {
        let guard = self.inner.read_epoch[super::current_epoch_shard()].0.read();
        if self.pin.is_revoked() {
            return Err(pin_expired());
        }
        Ok(guard)
    }

    pub fn space_stats(&self) -> Result<crate::device::SpaceStats> {
        let _epoch = self.enter_read_epoch()?;
        self.reader.space_stats()
    }

    /// Active append cursor segments (data and metadata) captured by this immutable snapshot.
    pub fn active_cursor_segments(&self) -> Vec<SegmentRef> {
        self.reader.active_cursor_segments()
    }

    /// Enumerate allocated, non-free, closed physical segments with allocation generation `< allocated_before_gen`.
    pub fn allocated_closed_segments(&self, allocated_before_gen: u64) -> Result<Vec<SegmentRef>> {
        let _epoch = self.enter_read_epoch()?;
        self.reader.allocated_closed_segments(allocated_before_gen)
    }

    /// Return the exact readable payload byte length (`[PAGE_BYTES .. seg_end)`) of a closed,
    /// allocated, non-free physical segment in this snapshot.
    pub fn closed_segment_payload_len(&self, seg: SegmentRef) -> Result<u64> {
        let _epoch = self.enter_read_epoch()?;
        self.reader.closed_segment_payload_len(seg)
    }

    pub(super) fn from_reader(inner: Arc<Inner>, reader: SnapshotReader) -> Result<Self> {
        let memory = inner.reserve(VIEW_BYTES, Class::General)?;
        let pin_handle = inner.read_views.acquire_view_pin(
            &inner,
            inner.budget.limits().max_read_views,
            true,
            reader.generation(),
        )?;
        let overlay = inner.delta_overlay.snapshot();
        let pin = SnapshotPinRef::new(pin_handle.clone(), inner.read_views.clone());
        Ok(Self {
            tree: Tree::new(reader.root()),
            filter: Arc::new(PrefixFilter::all_present()),
            reader,
            overlay,
            pin,
            _view_memory: memory,
            _permit: Permit::new_view(inner.clone(), pin_handle),
            inner,
        })
    }

    fn pin_shard_idx(&self) -> usize {
        match &self.pin.handle {
            PinHandle::EpochSlot { .. } => current_view_shard(),
            PinHandle::Overflow(pin) => (pin.view_id as usize) & (READ_VIEW_SHARDS - 1),
        }
    }

    /// Fork this exact protected root, including during an owner drain. Never admits a newer root.
    pub fn try_clone(&self) -> Result<Self> {
        self.check_pin()?;
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        let _epoch = self.enter_read_epoch()?;
        let pin_handle = self.inner.read_views.admit_clone_in_shard(
            self.pin_shard_idx(),
            self.inner.budget.limits().max_read_views,
            self.reader.generation(),
            &self.pin.handle,
        )?;
        drop(_epoch);
        let pin = SnapshotPinRef::new(pin_handle.clone(), self.inner.read_views.clone());
        Ok(Self {
            reader: self.reader.clone(),
            tree: self.tree,
            filter: self.filter.clone(),
            overlay: self.overlay.clone(),
            inner: self.inner.clone(),
            pin,
            _view_memory: memory,
            _permit: Permit::new_view(self.inner.clone(), pin_handle),
        })
    }
    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        retain_value(&self.inner, bytes)
    }
    /// Reserve scratch for this admitted root from its Store budget, including during drain.
    pub fn reserve_memory(&self, bytes: usize) -> Result<crate::budget::MemoryLease> {
        self.inner.reserve(bytes, Class::General)
    }
    pub fn generation(&self) -> u64 {
        self.reader.generation()
    }
    pub fn root(&self) -> Option<Address> {
        self.tree.root()
    }
    pub fn id(&self) -> [u8; 16] {
        self.reader.id()
    }

    /// Stream changed and removed rows strictly below a prefix, using immutable
    /// page addresses and value descriptors to skip shared subtrees and unchanged
    /// payloads. Both views must be pinned in this Store. Callback slices remain
    /// valid only during the call.
    pub fn visit_prefix_changes(
        &self,
        previous: &Self,
        prefix: &[u8],
        visit: impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        self.check_pin()?;
        previous.check_pin()?;
        if !Arc::ptr_eq(&self.inner, &previous.inner) || previous.generation() > self.generation() {
            return Err(Error::InvalidArgument(
                "delta needs ordered snapshots of the same Store",
            ));
        }
        let _old_cursor = reserve_cursor(&self.inner)?;
        let _new_cursor = reserve_cursor(&self.inner)?;
        let _row = self.reserve_memory(tree::MAX_VALUE_BYTES)?;
        previous
            .tree
            .visit_prefix_changes(previous, &self.tree, self, prefix, visit)
    }

    /// Zero-false-negatives membership check for an exact key in this snapshot.
    pub fn may_contain_key(&self, key: &[u8]) -> bool {
        if self.pin.is_revoked() {
            return true;
        }
        if let Some(entry) = self.overlay.get(key) {
            return entry.is_some();
        }
        self.filter.may_contain_key(key)
    }

    /// Zero-false-negatives membership check for any key starting with `prefix` in this snapshot.
    pub fn may_contain_prefix(&self, prefix: &[u8]) -> bool {
        if self.pin.is_revoked() {
            return true;
        }
        if prefix.is_empty() {
            return !self.filter.is_empty() || self.overlay.has_any_live();
        }
        if self.overlay.has_live_prefix(prefix) {
            return true;
        }
        self.filter.may_contain_prefix(prefix)
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Value>> {
        let started = std::time::Instant::now();
        let result = self.get_measured(key);
        let bytes = result
            .as_ref()
            .ok()
            .and_then(|v| v.as_ref())
            .map_or(0, |v| v.len() as u64);
        self.inner
            .metrics
            .observe(false, bytes, started.elapsed(), result.is_err());
        result
    }
    fn get_measured(&self, key: &[u8]) -> Result<Option<Value>> {
        self.check_pin()?;
        if key.len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("raw key exceeds tree limit"));
        }
        if let Some(entry) = self.overlay.get(key) {
            return match entry {
                Some(bytes) => Ok(Some(retain_value(&self.inner, bytes)?)),
                None => Ok(None),
            };
        }
        if !self.filter.may_contain_key(key) {
            return Ok(None);
        }
        let _working = self.inner.reserve(
            tree::POINT_WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES,
            Class::General,
        )?;
        get_value(&self.tree, self, &self.inner, key)
    }
    /// Read a bounded batch from this root. Values are borrowed for each callback.
    pub fn visit_inline_sorted(
        &self,
        keys: &[&[u8]],
        mut visit: impl FnMut(usize, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let started = std::time::Instant::now();
        self.check_pin()?;
        let _working = self.inner.reserve(
            Tree::inline_batch_working_bytes(keys.len())? + crate::budget::BACKEND_WORKING_BYTES,
            Class::General,
        )?;
        let mut returned = 0;
        let result = self.tree.visit_inline_sorted(self, keys, |i, value| {
            returned += value.map_or(0, |bytes| bytes.len() as u64);
            visit(i, value)
        });
        self.inner
            .metrics
            .observe(false, returned, started.elapsed(), result.is_err());
        result
    }

    pub fn scan_prefix(&self, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.check_pin()?;
        let _working = reserve_cursor(&self.inner)?;
        collect_scan_prefix(self, prefix, after, limit)
    }
    pub fn scan(&self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.check_pin()?;
        let _working = reserve_cursor(&self.inner)?;
        collect_scan(
            &self.tree,
            &self.overlay,
            self,
            &self.inner,
            after,
            limit,
            false,
        )
    }
    pub fn scan_reverse(&self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.check_pin()?;
        let _working = reserve_cursor(&self.inner)?;
        collect_scan(
            &self.tree,
            &self.overlay,
            self,
            &self.inner,
            before,
            limit,
            true,
        )
    }
    pub fn journal_segment_bytes(&self, address: Address) -> Result<u64> {
        self.check_pin()?;
        self.inner.journal_segment_bytes(address)
    }

    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let _epoch = self.enter_read_epoch()?;
        read_payload(&self.inner, &self.reader, address, output)
    }
}

impl PageRead for Snapshot {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        let _epoch = self.enter_read_epoch()?;
        self.inner
            .cache
            .read(&self.reader, &self.inner.budget, address)
    }
    fn read_verified_page(&self, address: Address) -> Result<crate::page::VerifiedPage> {
        let _epoch = self.enter_read_epoch()?;
        self.inner
            .cache
            .read_verified(&self.reader, &self.inner.budget, address)
    }
}
