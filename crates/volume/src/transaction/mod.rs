//! One authoritative COW root per Group, with explicit fully drained collection capability.
//! Writer guards are for trusted bounded metadata operations, never client streams.
mod cache;
#[forbid(unsafe_code)]
mod delta_overlay;
mod export;
mod journal_admission;
mod lifecycle;
mod maintenance;
pub use maintenance::Maintenance;
#[forbid(unsafe_code)]
mod overlay_wal;
mod pins;
mod queue;
pub use queue::{CommitClassStats, CommitQueueStats};
mod read;
mod reclaim;
#[cfg(test)]
mod tests;
mod write;

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Condvar, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

use arc_swap::ArcSwapOption;
use model::{LockDomain, OrderedMutex, OrderedMutexGuard};

use crate::{
    Address, Error, Result,
    budget::{Budget, BudgetTelemetry, Class, Limits, Stats},
    device::{Group, SegmentRef, SnapshotReader},
};

pub use cache::CacheTelemetry;
pub use delta_overlay::{OverlayFlushStats, OverlayOp};
pub use export::{Export, Row};
pub use journal_admission::NodeJournalAdmission;
pub use pins::{
    DEFAULT_HIGH_PRESSURE_PIN_TTL, DEFAULT_SNAPSHOT_PIN_TTL, HIGH_PRESSURE_DISK_USAGE_PCT,
    SnapshotPinPolicy,
};
use pins::{EPOCH_SLOT_COUNT, EpochSlot, PinHandle, SLOT_PENDING, SnapshotPin};
pub use read::{Scan, Snapshot, Value};
pub use write::Transaction;

/// Verified strictly-ascending lock-order hierarchy for `Store::Inner`.
pub(crate) const LOCK_LEVEL_DELTA_OVERLAY: u8 = 5;
pub(crate) const LOCK_LEVEL_GROUP: u8 = 10;
pub(crate) const LOCK_LEVEL_ADMISSION: u8 = 20;
pub(crate) const LOCK_LEVEL_PENDING_FREE: u8 = 30;
pub(crate) const LOCK_LEVEL_PIN_POLICY: u8 = 40;

const EPOCH_SHARDS: usize = 64;
const READ_VIEW_SHARDS: usize = 16;

const DRAINING_BIT: usize = 1usize << (usize::BITS - 1);
const COLLECTING_BIT: usize = 1usize << (usize::BITS - 2);
const CLOSED_BITS: usize = DRAINING_BIT | COLLECTING_BIT;
const VIEW_COUNT_MASK: usize = !CLOSED_BITS;

/// Cache-line-padded per-shard EBR epoch RwLock so hot physical reads never share cache lines.
pub(crate) struct PaddedEpochShard(pub(crate) model::CachePadded<parking_lot::RwLock<()>>);

impl Default for PaddedEpochShard {
    fn default() -> Self {
        Self(model::CachePadded::new(parking_lot::RwLock::new(())))
    }
}

pub(super) fn current_epoch_shard() -> usize {
    static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (EPOCH_SHARDS - 1);
    }
    SHARD.try_with(|&idx| idx).unwrap_or(0)
}

pub(super) fn current_epoch_slot() -> usize {
    static NEXT_SLOT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SLOT: usize = NEXT_SLOT.fetch_add(1, Ordering::Relaxed) & (EPOCH_SLOT_COUNT - 1);
    }
    SLOT.try_with(|&idx| idx).unwrap_or(0)
}

pub(super) fn current_view_shard() -> usize {
    static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (READ_VIEW_SHARDS - 1);
    }
    SHARD.try_with(|&idx| idx).unwrap_or(0)
}

#[derive(Default)]
pub(crate) struct ReadViewShard {
    next_seq: u64,
    pub(crate) views: BTreeMap<u64, Arc<SnapshotPin>>,
}

impl ReadViewShard {
    pub(crate) fn insert(
        &mut self,
        shard_idx: usize,
        generation: u64,
        created: Instant,
    ) -> Arc<SnapshotPin> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let view_id = (seq << 4) | (shard_idx as u64);
        let pin = Arc::new(SnapshotPin::new(view_id, generation, created));
        self.views.insert(view_id, pin.clone());
        pin
    }
}

/// Wait-free 256-slot EBR table + 16-shard overflow fallback registry of active read snapshots.
///
/// Fast-path snapshot open and drop only touch the packed atomic state and one cache-line-padded
/// `EpochSlot` (zero shard mutexes, zero heap allocations). Overflow shards handle `>256`
/// concurrent views, same-thread nested views, and `try_clone()` forks.
pub(crate) struct ReadViewRegistry {
    state: model::CachePadded<AtomicUsize>,
    epoch_origin: Instant,
    slots: [model::CachePadded<EpochSlot>; EPOCH_SLOT_COUNT],
    shards: [model::CachePadded<parking_lot::Mutex<ReadViewShard>>; READ_VIEW_SHARDS],
}

impl Default for ReadViewRegistry {
    fn default() -> Self {
        Self {
            state: model::CachePadded::new(AtomicUsize::new(0)),
            epoch_origin: Instant::now(),
            slots: std::array::from_fn(|_| model::CachePadded::new(EpochSlot::new())),
            shards: std::array::from_fn(|_| {
                model::CachePadded::new(parking_lot::Mutex::new(ReadViewShard::default()))
            }),
        }
    }
}

pub(crate) struct ViewSlotGuard<'a> {
    registry: &'a ReadViewRegistry,
    inner: &'a Inner,
    armed: bool,
    epoch_slot: Option<(u16, u64)>,
}

impl ViewSlotGuard<'_> {
    pub(crate) fn epoch_slot(&self) -> Option<(u16, u64)> {
        self.epoch_slot
    }

    pub(crate) fn release_epoch_slot_for_overflow(&mut self) {
        if let Some((idx, seq)) = self.epoch_slot.take() {
            self.registry.slots[idx as usize].release(seq);
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
        self.epoch_slot = None;
    }
}

impl Drop for ViewSlotGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let notify = match self.epoch_slot.take() {
            Some((idx, seq)) => self
                .registry
                .release_view(&PinHandle::EpochSlot { idx, seq }),
            None => self.registry.release_slot(),
        };
        if notify {
            let _admission = self.inner.lock_admission();
            self.inner.changed.notify_all();
        }
    }
}

impl ReadViewRegistry {
    pub(crate) fn active_views(&self) -> usize {
        self.state.load(Ordering::SeqCst) & VIEW_COUNT_MASK
    }

    pub(crate) fn is_draining(&self) -> bool {
        (self.state.load(Ordering::Acquire) & DRAINING_BIT) != 0
    }

    pub(crate) fn set_draining(&self) {
        self.state.fetch_or(DRAINING_BIT, Ordering::SeqCst);
    }

    pub(crate) fn try_start_collecting(&self) -> bool {
        self.state
            .compare_exchange(0, COLLECTING_BIT, Ordering::SeqCst, Ordering::Acquire)
            .is_ok()
    }

    pub(crate) fn finish_collecting(&self) {
        self.state.fetch_and(!COLLECTING_BIT, Ordering::SeqCst);
    }

    fn encode_ms(&self, instant: Instant) -> u64 {
        let signed: i64 = if instant >= self.epoch_origin {
            instant
                .saturating_duration_since(self.epoch_origin)
                .as_millis()
                .min(i64::MAX as u128) as i64
        } else {
            // Floor toward negative infinity so `encode_ms(now) - encode_ms(now - d) >= d`
            // holds without off-by-1ms truncation across the epoch origin.
            let micros = self
                .epoch_origin
                .saturating_duration_since(instant)
                .as_micros();
            -(micros.div_ceil(1000).min(i64::MAX as u128) as i64)
        };
        signed.cast_unsigned()
    }

    fn decode_instant(&self, encoded_ms: u64) -> Instant {
        let signed = encoded_ms.cast_signed();
        if signed >= 0 {
            self.epoch_origin + std::time::Duration::from_millis(signed as u64)
        } else {
            self.epoch_origin
                .checked_sub(std::time::Duration::from_millis(signed.unsigned_abs()))
                .unwrap_or(self.epoch_origin)
        }
    }

    fn age_from_encoded(&self, now: Instant, encoded_ms: u64) -> std::time::Duration {
        let now_signed = self.encode_ms(now).cast_signed();
        let created_signed = encoded_ms.cast_signed();
        let diff_ms = now_signed.saturating_sub(created_signed);
        if diff_ms <= 0 {
            std::time::Duration::ZERO
        } else {
            std::time::Duration::from_millis(diff_ms as u64)
        }
    }

    pub(crate) fn try_acquire_raw(&self, max_read_views: usize, allow_closed: bool) -> Result<()> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if !allow_closed && (cur & CLOSED_BITS) != 0 {
                return Err(Error::ResourceExhausted("raw store is draining".to_owned()));
            }
            let count = cur & VIEW_COUNT_MASK;
            if count >= max_read_views {
                return Err(Error::ResourceExhausted(
                    "raw read-view limit reached".to_owned(),
                ));
            }
            let next = (cur & CLOSED_BITS) | (count + 1);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(observed) => cur = observed,
            }
        }
    }

    pub(crate) fn acquire_view_guard<'a>(
        &'a self,
        inner: &'a Inner,
        max_read_views: usize,
        allow_closed: bool,
    ) -> Result<ViewSlotGuard<'a>> {
        self.try_acquire_raw(max_read_views, allow_closed)?;
        let created_ms = self.encode_ms(Instant::now());
        let idx = current_epoch_slot();
        let epoch_slot = self.slots[idx]
            .try_acquire(created_ms)
            .map(|seq| (idx as u16, seq));
        Ok(ViewSlotGuard {
            registry: self,
            inner,
            armed: true,
            epoch_slot,
        })
    }

    pub(crate) fn acquire_view_pin(
        &self,
        inner: &Inner,
        max_read_views: usize,
        allow_closed: bool,
        generation: u64,
    ) -> Result<PinHandle> {
        let mut guard = self.acquire_view_guard(inner, max_read_views, allow_closed)?;
        if let Some((idx, seq)) = guard.epoch_slot() {
            if generation < SLOT_PENDING {
                self.slots[idx as usize].publish_generation(generation);
                guard.disarm();
                return Ok(PinHandle::EpochSlot { idx, seq });
            }
            guard.release_epoch_slot_for_overflow();
        }
        let shard_idx = current_view_shard();
        let pin = self
            .lock_shard(shard_idx)
            .insert(shard_idx, generation, Instant::now());
        guard.disarm();
        Ok(PinHandle::Overflow(pin))
    }

    pub(crate) fn lock_shard(
        &self,
        shard_idx: usize,
    ) -> parking_lot::MutexGuard<'_, ReadViewShard> {
        self.shards[shard_idx & (READ_VIEW_SHARDS - 1)].lock()
    }

    #[inline]
    pub(crate) fn epoch_slot(&self, idx: u16) -> &EpochSlot {
        &self.slots[idx as usize]
    }

    #[inline]
    pub(crate) fn is_pin_revoked(&self, pin: &PinHandle) -> bool {
        match pin {
            PinHandle::EpochSlot { idx, seq } => self.slots[*idx as usize].is_revoked_for(*seq),
            PinHandle::Overflow(pin) => pin.is_revoked(),
        }
    }

    pub(crate) fn pin_created(&self, pin: &PinHandle) -> Option<Instant> {
        match pin {
            PinHandle::EpochSlot { idx, seq } => self.slots[*idx as usize]
                .snapshot_created_ms(*seq)
                .map(|ms| self.decode_instant(ms)),
            PinHandle::Overflow(pin) => (!pin.is_revoked()).then_some(pin.created),
        }
    }

    pub(crate) fn admit_clone_in_shard(
        &self,
        shard_idx: usize,
        max_read_views: usize,
        generation: u64,
        parent_pin: &PinHandle,
    ) -> Result<PinHandle> {
        let mut shard = self.lock_shard(shard_idx);
        let Some(created) = self.pin_created(parent_pin) else {
            return Err(read::pin_expired());
        };
        self.try_acquire_raw(max_read_views, true)?;
        Ok(PinHandle::Overflow(
            shard.insert(shard_idx, generation, created),
        ))
    }

    fn release_slot(&self) -> bool {
        let prev = self.state.fetch_sub(1, Ordering::SeqCst);
        (prev & DRAINING_BIT) != 0
    }

    pub(crate) fn release_view(&self, pin: &PinHandle) -> bool {
        match pin {
            PinHandle::EpochSlot { idx, seq } => self.slots[*idx as usize].release(*seq),
            PinHandle::Overflow(pin) => {
                let shard_idx = (pin.view_id as usize) & (READ_VIEW_SHARDS - 1);
                let mut shard = self.shards[shard_idx].lock();
                shard.views.remove(&pin.view_id);
            }
        }
        self.release_slot()
    }

    pub(crate) fn min_active_reader_gen(&self) -> Option<u64> {
        // Pair with the SeqCst store+fence in `admit_published_view` so `reclaim_eligible_segments`
        // can never miss an admitted reader on weakly-ordered architectures.
        std::sync::atomic::fence(Ordering::SeqCst);
        let mut min_gen: Option<u64> = None;
        for slot in &self.slots {
            if let Some(generation) = slot.active_generation() {
                min_gen = Some(min_gen.map_or(generation, |cur| cur.min(generation)));
            }
        }
        for shard in &self.shards {
            let guard = shard.lock();
            for pin in guard.views.values() {
                if !pin.is_revoked() {
                    min_gen = Some(min_gen.map_or(pin.generation, |cur| cur.min(pin.generation)));
                }
            }
        }
        min_gen
    }

    pub(crate) fn oldest_pinned_age_secs(&self, now: Instant) -> u64 {
        let mut max_age = 0u64;
        for slot in &self.slots {
            if let Some(created_ms) = slot.active_created_ms() {
                max_age = max_age.max(self.age_from_encoded(now, created_ms).as_secs());
            }
        }
        for shard in &self.shards {
            let guard = shard.lock();
            for pin in guard.views.values() {
                if !pin.is_revoked() {
                    max_age = max_age.max(now.saturating_duration_since(pin.created).as_secs());
                }
            }
        }
        max_age
    }

    pub(crate) fn count_expired_pins(&self, now: Instant, ttl: std::time::Duration) -> usize {
        let mut count = 0usize;
        for slot in &self.slots {
            if let Some(created_ms) = slot.active_created_ms()
                && self.age_from_encoded(now, created_ms) >= ttl
            {
                count += 1;
            }
        }
        for shard in &self.shards {
            let guard = shard.lock();
            count += guard
                .views
                .values()
                .filter(|pin| {
                    !pin.is_revoked() && now.saturating_duration_since(pin.created) >= ttl
                })
                .count();
        }
        count
    }

    pub(crate) fn expire_stale_pins(&self, now: Instant, ttl: std::time::Duration) -> u64 {
        let mut expired = 0u64;
        for slot in &self.slots {
            if slot.try_revoke_if_stale(|created_ms| self.age_from_encoded(now, created_ms) >= ttl)
            {
                expired = expired.saturating_add(1);
            }
        }
        for shard in &self.shards {
            let mut guard = shard.lock();
            let mut revoked_ids = Vec::new();
            for (&id, pin) in &guard.views {
                if !pin.is_revoked() && now.saturating_duration_since(pin.created) >= ttl {
                    pin.revoked.store(true, Ordering::Release);
                    revoked_ids.push(id);
                    expired = expired.saturating_add(1);
                }
            }
            for id in revoked_ids {
                guard.views.remove(&id);
            }
        }
        expired
    }

    #[cfg(test)]
    pub(crate) fn active_epoch_slot_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.active_generation().is_some())
            .count()
    }

    #[cfg(test)]
    pub(crate) fn active_overflow_view_count(&self) -> usize {
        self.shards.iter().map(|s| s.lock().views.len()).sum()
    }

    #[cfg(test)]
    pub(crate) fn backdate_pin_for_test(&self, pin: &PinHandle, backdated: Instant) {
        match pin {
            PinHandle::EpochSlot { idx, seq } => {
                let slot = &self.slots[*idx as usize];
                assert_eq!(slot.seq.load(Ordering::Acquire), *seq);
                slot.created_ms
                    .store(self.encode_ms(backdated), Ordering::Release);
            }
            PinHandle::Overflow(pin) => {
                let shard_idx = (pin.view_id as usize) & (READ_VIEW_SHARDS - 1);
                let mut shard = self.lock_shard(shard_idx);
                let pinned_gen = shard.views[&pin.view_id].generation;
                shard.views.insert(
                    pin.view_id,
                    Arc::new(SnapshotPin::new(pin.view_id, pinned_gen, backdated)),
                );
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryTelemetry {
    pub budget: BudgetTelemetry,
    pub cache: CacheTelemetry,
}

#[derive(Clone)]
pub struct Store {
    pub(crate) inner: Arc<Inner>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Activity {
    pub transactions: usize,
    pub journal_appends: usize,
    pub journal_waiters: usize,
    pub read_views: usize,
    pub write_waiters: usize,
    pub draining: bool,
}

pub(crate) struct PublishedView {
    pub(crate) reader: SnapshotReader,
    pub(crate) filter: Arc<crate::tree::filter::PrefixFilter>,
}

pub(crate) struct Inner {
    pub journal_segments: [OnceLock<Arc<crate::journal::Segments>>; crate::journal::DEVICES],
    pub(crate) approved_backings: OnceLock<std::collections::BTreeSet<String>>,
    node_journal_admission: OnceLock<Arc<NodeJournalAdmission>>,
    pub metrics: crate::telemetry::Metrics,
    pub(crate) delta_overlay: delta_overlay::DeltaOverlayManager,
    pub group: OrderedMutex<LOCK_LEVEL_GROUP, Group>,
    pub(crate) published: ArcSwapOption<PublishedView>,
    pub(crate) filter_state: parking_lot::Mutex<Arc<crate::tree::filter::PrefixFilter>>,
    pub budget: Budget,
    pub cache: Arc<cache::Cache>,
    pub(crate) read_views: Arc<ReadViewRegistry>,
    pub admission: OrderedMutex<LOCK_LEVEL_ADMISSION, Admission>,
    /// Sharded EBR epoch read-guard: physical snapshot reads hold their thread's shard read lock
    /// while checking `SnapshotPin::revoked`; pin revocation acquires and releases write locks
    /// across all 64 shards so no revoked snapshot can have an in-flight physical read when
    /// segments are reclaimed.
    pub(crate) read_epoch: [PaddedEpochShard; EPOCH_SHARDS],
    pub(crate) pin_policy: OrderedMutex<LOCK_LEVEL_PIN_POLICY, SnapshotPinPolicy>,
    /// Closed segments verified unreachable at `retired_at` generation, awaiting epoch advancement.
    pub(crate) pending_free: OrderedMutex<LOCK_LEVEL_PENDING_FREE, BTreeMap<SegmentRef, u64>>,
    pub(crate) pending_free_count: AtomicU64,
    pub changed: Condvar,
    pub fenced: AtomicBool,
    pub last_pending_free_segments: AtomicU64,
    pub id: [u8; 16],
    _metadata_pair_lease: Option<crate::budget::Lease>,
}

impl Inner {
    pub fn reserve(&self, bytes: usize, class: Class) -> Result<crate::budget::Lease> {
        self.budget.reserve(bytes, class)
    }

    pub(crate) fn lock_group(&self) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_GROUP, Group>> {
        self.group.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(crate) fn lock_admission(
        &self,
    ) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_ADMISSION, Admission>> {
        self.admission.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(crate) fn lock_pending_free(
        &self,
    ) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_PENDING_FREE, BTreeMap<SegmentRef, u64>>> {
        self.pending_free.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(crate) fn lock_pin_policy(
        &self,
    ) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_PIN_POLICY, SnapshotPinPolicy>> {
        self.pin_policy.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }
}

pub(crate) struct Admission {
    pub draining: bool,
    collecting: bool,
    last_capacity_sweep: Option<u64>,
    pub writers: usize,
    pub overlay_writers: usize,
    pub journal_appends: usize,
    journal_slots: Option<usize>,
    read_views: Arc<ReadViewRegistry>,
    pub waiters: usize,
    queue: Option<Box<queue::CommitQueue>>,
    journal_waiters: usize,
}

impl Admission {
    fn new(read_views: Arc<ReadViewRegistry>) -> Self {
        Self {
            draining: false,
            collecting: false,
            last_capacity_sweep: None,
            writers: 0,
            overlay_writers: 0,
            journal_appends: 0,
            journal_slots: None,
            read_views,
            waiters: 0,
            queue: None,
            journal_waiters: 0,
        }
    }

    pub(crate) fn set_draining(&mut self) {
        self.draining = true;
        self.read_views.set_draining();
    }

    pub(crate) fn try_start_collection(&mut self) -> bool {
        if self.is_closed() || !self.is_idle_non_view() {
            return false;
        }
        if !self.read_views.try_start_collecting() {
            return false;
        }
        self.collecting = true;
        self.writers = 1;
        true
    }

    fn finish_collection(&mut self) {
        self.collecting = false;
        self.writers -= 1;
        self.read_views.finish_collecting();
    }

    fn is_closed(&self) -> bool {
        self.draining || self.collecting
    }

    fn is_idle_non_view(&self) -> bool {
        self.writers == 0
            && self.overlay_writers == 0
            && self.journal_appends == 0
            && self.waiters == 0
            && self.journal_waiters == 0
    }

    fn is_idle(&self) -> bool {
        self.is_idle_non_view() && self.read_views.active_views() == 0
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Writer,
    Journal,
    View,
    Collection,
}

pub(crate) struct Permit {
    // Return the local slot before waking the next user of the node slot.
    _local: AdmissionLease,
    shared: Option<journal_admission::NodeJournalPermit>,
}

impl Permit {
    fn new(inner: Arc<Inner>, kind: Kind) -> Self {
        Self {
            _local: AdmissionLease {
                inner,
                kind,
                view_pin: None,
                writer: matches!(kind, Kind::Writer)
                    .then(queue::probe::WriterProbe::admitted)
                    .flatten(),
            },
            shared: None,
        }
    }

    pub(crate) fn new_view(inner: Arc<Inner>, pin: PinHandle) -> Self {
        Self {
            _local: AdmissionLease {
                inner,
                kind: Kind::View,
                view_pin: Some(pin),
                writer: None,
            },
            shared: None,
        }
    }
}

struct AdmissionLease {
    inner: Arc<Inner>,
    kind: Kind,
    view_pin: Option<PinHandle>,
    writer: Option<Box<queue::probe::WriterProbe>>,
}

impl Drop for AdmissionLease {
    fn drop(&mut self) {
        if matches!(self.kind, Kind::View) {
            if let Some(pin) = self.view_pin.take()
                && self.inner.read_views.release_view(&pin)
            {
                // Drain waits on `changed` while holding the admission mutex; acquire it before notifying.
                let _admission = self.inner.lock_admission();
                self.inner.changed.notify_all();
            }
            return;
        }
        let Ok(mut admission) = self.inner.lock_admission() else {
            self.inner.changed.notify_all();
            if matches!(self.kind, Kind::Collection)
                && let Some(node) = self.inner.node_journal_admission.get()
            {
                node.notify_waiters();
            }
            return;
        };
        match self.kind {
            Kind::Writer => admission.writers -= 1,
            Kind::Journal => admission.journal_appends -= 1,
            Kind::View => unreachable!("handled by lock-free ReadViewRegistry fast path"),
            Kind::Collection => admission.finish_collection(),
        };
        let released = self
            .writer
            .as_ref()
            .map(|_| model::io::trace::monotonic_ns());
        // Writers do not wait for views. Drain does, and registers under this same mutex.
        if admission.draining
            || matches!(self.kind, Kind::Collection)
            || (matches!(self.kind, Kind::Writer) && admission.waiters != 0)
            || (matches!(self.kind, Kind::Journal)
                && admission.journal_waiters != 0
                && self.inner.node_journal_admission.get().is_none())
        {
            self.inner.changed.notify_all();
        }
        drop(admission);
        if matches!(self.kind, Kind::Collection)
            && let Some(node) = self.inner.node_journal_admission.get()
        {
            node.notify_waiters();
        }
        if let Some((writer, released)) = self.writer.as_ref().zip(released) {
            writer.released(self.inner.id, released);
        }
    }
}

impl Store {
    pub fn telemetry(&self) -> crate::telemetry::Counters {
        self.inner.metrics.counters()
    }

    pub fn activity(&self) -> Activity {
        let Ok(state) = self.inner.lock_admission() else {
            return Activity {
                transactions: 0,
                journal_appends: 0,
                journal_waiters: 0,
                read_views: 0,
                write_waiters: 0,
                draining: true,
            };
        };
        Activity {
            transactions: state.writers,
            journal_appends: state.journal_appends,
            journal_waiters: state.journal_waiters,
            read_views: self.inner.read_views.active_views(),
            write_waiters: state.waiters,
            draining: state.draining,
        }
    }

    /// Reserve caller-managed codec/batch memory. Keep the lease alive until all buffers are freed.
    pub fn reserve_memory(&self, bytes: usize) -> Result<crate::budget::MemoryLease> {
        self.memory_admission()?;
        self.inner.reserve(bytes, Class::General)
    }

    pub fn owns_memory_lease(&self, lease: &crate::budget::MemoryLease) -> bool {
        self.inner.budget.owns(lease)
    }

    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        self.memory_admission()?;
        read::retain_value(&self.inner, bytes)
    }

    fn memory_admission(&self) -> Result<()> {
        let admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".to_owned()));
        }
        Ok(())
    }

    pub fn new(mut group: Group, limits: Limits) -> Result<Self> {
        if group.is_fenced() {
            return Err(fenced());
        }
        let id = group.id();
        let budget = Budget::new(limits)?;
        let cache = cache::Cache::new(&budget)?;
        // Optional optimization: leave the original mandatory working/result headroom intact.
        let mandatory = Limits::min_memory_bytes();
        let pair_bytes = 2 * crate::PAGE_BYTES;
        let metadata_pair_lease = if budget
            .limits()
            .memory_bytes
            .saturating_sub(budget.stats().used_bytes)
            >= mandatory + pair_bytes
        {
            let lease = budget.reserve(pair_bytes, Class::General)?;
            group.enable_metadata_pair();
            Some(lease)
        } else {
            None
        };
        let commit_metrics = Arc::new(crate::telemetry::CommitMetrics::default());
        group.commit_metrics = Some(commit_metrics.clone());
        let lock_domain = LockDomain::fresh();
        let delta_overlay = delta_overlay::DeltaOverlayManager::open(
            &mut group,
            budget.limits(),
            &budget,
            lock_domain,
        )?;
        let published = group.snapshot_reader()?;
        let max_filter_bytes = crate::tree::filter::max_filter_bytes_for_limits(budget.limits());
        let initial_filter = Arc::new(crate::tree::filter::PrefixFilter::empty(max_filter_bytes));
        let read_views = Arc::new(ReadViewRegistry::default());
        let store = Self {
            inner: Arc::new(Inner {
                journal_segments: std::array::from_fn(|_| OnceLock::new()),
                node_journal_admission: OnceLock::new(),
                approved_backings: OnceLock::new(),
                metrics: crate::telemetry::Metrics::with_commit(commit_metrics),
                delta_overlay,
                group: OrderedMutex::new_in(lock_domain, group),
                published: ArcSwapOption::from_pointee(PublishedView {
                    reader: published,
                    filter: initial_filter.clone(),
                }),
                filter_state: parking_lot::Mutex::new(initial_filter),
                budget,
                cache,
                read_views: Arc::clone(&read_views),
                admission: OrderedMutex::new_in(lock_domain, Admission::new(read_views)),
                read_epoch: std::array::from_fn(|_| PaddedEpochShard::default()),
                pin_policy: OrderedMutex::new_in(lock_domain, SnapshotPinPolicy::default()),
                pending_free: OrderedMutex::new_in(lock_domain, BTreeMap::new()),
                pending_free_count: AtomicU64::new(0),
                changed: Condvar::new(),
                fenced: AtomicBool::new(false),
                last_pending_free_segments: AtomicU64::new(0),
                id,
                _metadata_pair_lease: metadata_pair_lease,
            }),
        };
        {
            let snapshot = store.snapshot()?;
            if snapshot.root().is_some() {
                let _working = reserve_working(&store.inner)?;
                let _result = store
                    .inner
                    .reserve(crate::tree::MAX_VALUE_BYTES + 128, Class::General)?;
                // Group validates root/witness records; Tree validates the chosen root payload.
                // Corruption is returned, never hidden by falling back to an older root slot.
                drop(snapshot.tree.get(&snapshot, &[])?);
                let built = Arc::new(crate::tree::filter::PrefixFilter::build_from_tree(
                    &snapshot,
                    &snapshot.tree,
                    max_filter_bytes,
                )?);
                *store.inner.filter_state.lock() = built.clone();
                store.inner.published.store(Some(Arc::new(PublishedView {
                    reader: snapshot.reader.clone(),
                    filter: built,
                })));
            }
        }
        Ok(store)
    }

    pub fn limits(&self) -> &Limits {
        self.inner.budget.limits()
    }

    pub fn id(&self) -> [u8; 16] {
        self.inner.id
    }

    pub fn generation(&self) -> Result<u64> {
        Ok(self.inner.lock_group()?.generation())
    }

    pub fn root(&self) -> Result<Option<Address>> {
        Ok(self.inner.lock_group()?.root())
    }

    pub fn stats(&self) -> Result<crate::device::Stats> {
        Ok(self.inner.lock_group()?.stats())
    }

    pub fn probe_stats(&self) -> Result<crate::device::Stats> {
        Ok(self.inner.lock_group()?.probe_stats())
    }

    pub fn budget_stats(&self) -> Stats {
        self.inner.budget.stats()
    }

    /// Snapshot of elastic memory budget and S3-FIFO page cache telemetry (never takes writer lock).
    pub fn memory_telemetry(&self) -> MemoryTelemetry {
        MemoryTelemetry {
            budget: self.inner.budget.telemetry(),
            cache: self.inner.cache.telemetry(),
        }
    }

    pub fn is_fenced(&self) -> bool {
        self.inner.fenced.load(Ordering::Acquire)
    }

    pub fn is_draining(&self) -> bool {
        self.inner.read_views.is_draining() || self.inner.admission.is_poisoned()
    }

    pub(crate) fn admit(&self, kind: Kind) -> Result<Permit> {
        if matches!(kind, Kind::Journal) {
            return self.admit_journal();
        }
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".to_owned()));
        }
        match kind {
            Kind::Writer => {
                // A nonblocking writer must not take a released slot ahead of queued writers.
                let blocked = admission.writers != 0
                    || (admission.waiters != 0
                        && (admission.queue.is_some()
                            || model::io::current() == model::io::Class::Background));
                if let Some(queue) = &mut admission.queue {
                    let class = model::io::current();
                    if blocked {
                        queue.deny(class);
                    } else {
                        queue.start(class);
                    }
                }
                if blocked {
                    return Err(Error::ResourceExhausted("raw writer is busy".to_owned()));
                }
                admission.writers = 1;
            }
            Kind::Journal | Kind::Collection | Kind::View => unreachable!("separate admission"),
        }
        Ok(Permit::new(self.inner.clone(), kind))
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Value>> {
        self.snapshot()?.get(key)
    }

    pub fn scan(&self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snapshot()?.scan(after, limit)
    }

    pub fn scan_prefix(&self, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snapshot()?.scan_prefix(prefix, after, limit)
    }

    pub fn scan_reverse(&self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snapshot()?.scan_reverse(before, limit)
    }

    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        self.snapshot()?.read_bytes(address, output)
    }

    pub fn read_bytes_batch(&self, requests: &mut [(Address, &mut [u8])]) -> Result<()> {
        self.snapshot()?.read_bytes_batch(requests)
    }

    pub fn read_physical_ranges_batch(&self, ranges: &[(Address, u32)]) -> Result<Vec<Vec<u8>>> {
        self.snapshot()?.read_physical_ranges_batch(ranges)
    }

    pub fn export(&self, after: Option<&[u8]>) -> Result<Export> {
        self.snapshot()?.export(after)
    }
}

pub(crate) fn fenced() -> Error {
    Error::OutcomeUnknown("raw store is fenced; reopen the Group before writing".to_owned())
}

pub(crate) fn lock_error() -> Error {
    Error::ResourceExhausted("raw store lock is poisoned".to_owned())
}

pub(crate) fn reserve_working(inner: &Inner) -> Result<crate::budget::Lease> {
    inner.reserve(
        crate::tree::WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES,
        Class::General,
    )
}
