//! Sharded EBR epoch locks and wait-free read-view registry for active snapshots.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

use crate::{Error, Result};

use super::{
    Inner,
    pins::{EPOCH_SLOT_COUNT, EpochSlot, PinHandle, SLOT_PENDING, SnapshotPin},
    read,
};

pub(super) const EPOCH_SHARDS: usize = 64;
pub(super) const READ_VIEW_SHARDS: usize = 16;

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
        let effective_limit = if crate::budget::io_budget_class() == crate::budget::Class::Control {
            max_read_views.saturating_add(64)
        } else {
            max_read_views
        };
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if !allow_closed && (cur & CLOSED_BITS) != 0 {
                return Err(Error::ResourceExhausted("raw store is draining".into()));
            }
            let count = cur & VIEW_COUNT_MASK;
            if count >= effective_limit {
                return Err(Error::ResourceExhausted(
                    "raw read-view limit reached".into(),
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
