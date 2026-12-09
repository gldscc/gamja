//! Fixed-table `ArcSwapOption`-backed bounded approval projection window with
//! upfront `MemoryLease` accounting, 128-bit occupancy bitmap, and seqlock readers.

use arc_swap::ArcSwapOption;
use model::{Error, Result};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for SlotWindow write serialization.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering, fence},
};
use volume::{
    Snapshot, Store,
    budget::MemoryLease,
    journal::{
        Record, SLOTS,
        approval::{Checkpoint, LaneCheckpoint, Payload},
    },
};

pub(crate) const LANES: usize = 2;
pub(crate) const WINDOW: usize = LANES * SLOTS as usize;

const _: () = assert!(SLOTS as usize <= u64::BITS as usize);

/// Entry stored inside a [`SlotWindow`], keyed by journal incarnation and sequence.
pub(crate) trait SlotEntry {
    fn incarnation(&self) -> [u8; 16];
    fn sequence(&self) -> u64;
}

/// Panic-safe RAII guard for the odd/even seqlock write window.
///
/// Advances `generation` to an odd value on entry with `AcqRel` ordering so no
/// subsequent slot or bitmap mutation can be reordered before readers observe
/// the odd generation. On normal drop, publishes the next even generation with
/// `Release` ordering. If unwinding from a panic, leaves `generation` odd so no
/// reader can observe a torn state before `write_lock` transitions to poisoned.
struct WriteSeqGuard<'a> {
    generation: &'a AtomicU64,
    next_even: u64,
}

impl<'a> WriteSeqGuard<'a> {
    fn enter(generation: &'a AtomicU64) -> Self {
        let prev = generation.fetch_add(1, Ordering::AcqRel);
        debug_assert_eq!(
            prev & 1,
            0,
            "SlotWindow generation must be even on write entry"
        );
        Self {
            generation,
            next_even: prev.wrapping_add(2),
        }
    }
}

impl Drop for WriteSeqGuard<'_> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.generation.store(self.next_even, Ordering::Release);
        }
    }
}

/// Bounded read projection window indexed by `(lane, sequence)` physical proof slot.
///
/// Allocates a single fixed `Box<[ArcSwapOption<T>]>` of length [`WINDOW`] once in
/// [`SlotWindow::new`] backed by a single [`MemoryLease`]. Mutations (`insert`, `retire`)
/// perform zero heap allocations and zero `store.reserve_memory` calls, updating slots
/// in place under `write_lock` + odd/even `generation` seqlock and dropping replaced or
/// retired `Arc<T>` entries strictly outside both the seqlock window and `write_lock`.
pub(crate) struct SlotWindow<T> {
    store: Arc<Store>,
    slots: Box<[ArcSwapOption<T>]>,
    _memory: MemoryLease,
    lane_mask: [AtomicU64; LANES],
    generation: AtomicU64,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for SlotWindow write serialization.
    write_lock: Mutex<()>,
    label: &'static str,
}

impl<T> SlotWindow<T> {
    /// Eagerly reserve and initialize the fixed projection slot window.
    pub(crate) fn new(store: Arc<Store>, label: &'static str) -> Result<Self> {
        let memory = store.reserve_memory(WINDOW * size_of::<ArcSwapOption<T>>())?;
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(WINDOW)
            .map_err(|_| Error::ResourceExhausted(format!("{label} allocation failed").into()))?;
        slots.resize_with(WINDOW, ArcSwapOption::empty);
        Ok(Self {
            store,
            slots: slots.into_boxed_slice(),
            _memory: memory,
            lane_mask: std::array::from_fn(|_| AtomicU64::new(0)),
            generation: AtomicU64::new(0),
            #[allow(clippy::disallowed_types)]
            // Deliberate fail-closed panic fence for SlotWindow write serialization.
            write_lock: Mutex::new(()),
            label,
        })
    }

    /// Validate that an incoming proof payload belongs to this window's `Store`.
    pub(crate) fn check_payload(&self, payload: &Payload<'_>) -> Result<()> {
        if !payload.belongs_to(&self.store) {
            return Err(Error::Corruption(
                format!("{} received proof from another Store", self.label).into(),
            ));
        }
        Ok(())
    }

    /// Install or replace the entry at the physical slot for `(payload.lane(), record.sequence())`.
    pub(crate) fn insert(
        &self,
        payload: &Payload<'_>,
        record: &Record,
        value: Arc<T>,
    ) -> Result<()> {
        self.check_payload(payload)?;
        let slot = slot_index(payload.lane(), record.sequence()).ok_or_else(|| {
            Error::Corruption(format!("{} lane is outside projection window", self.label).into())
        })?;
        let target = self.slots.get(slot).ok_or_else(|| {
            Error::Corruption(format!("{} lane is outside projection window", self.label).into())
        })?;
        let lane = lane_of(slot);
        let bit = 1u64 << (slot % SLOTS as usize);
        let replaced = {
            let _write = self.write_lock.lock().map_err(|_| self.poisoned())?;
            let _seq = WriteSeqGuard::enter(&self.generation);
            let prev = target.swap(Some(value));
            self.lane_mask[lane].fetch_or(bit, Ordering::Release);
            prev
        };
        drop(replaced);
        Ok(())
    }

    /// Retire all slots whose `(lane, incarnation, sequence)` are covered by `checkpoint`.
    pub(crate) fn retire(&self, checkpoint: &Checkpoint) -> Result<()>
    where
        T: SlotEntry,
    {
        if !checkpoint.belongs_to(&self.store) {
            return Err(Error::Conflict(
                format!("{} checkpoint belongs to another Store", self.label).into(),
            ));
        }
        if self.write_lock.is_poisoned() {
            return Err(self.poisoned());
        }
        if self.is_empty_acquire() {
            return Ok(());
        }
        let mut retired: [Option<Arc<T>>; WINDOW] = [const { None }; WINDOW];
        let mut retired_len = 0usize;
        {
            let _write = self.write_lock.lock().map_err(|_| self.poisoned())?;
            let mut to_clear = [0u64; LANES];
            for (lane, clear_mask) in to_clear.iter_mut().enumerate() {
                let mut mask = self.lane_mask[lane].load(Ordering::Relaxed);
                while mask != 0 {
                    let bit_idx = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    let slot = lane * SLOTS as usize + bit_idx;
                    let guard = self.slots[slot].load();
                    if let Some(item) = guard.as_ref()
                        && checkpoint.includes(lane, item.incarnation(), item.sequence())
                    {
                        *clear_mask |= 1u64 << bit_idx;
                    }
                }
            }
            if to_clear.iter().all(|&m| m == 0) {
                return Ok(());
            }
            let _seq = WriteSeqGuard::enter(&self.generation);
            for (lane, mut clear_mask) in to_clear.into_iter().enumerate() {
                if clear_mask == 0 {
                    continue;
                }
                self.lane_mask[lane].fetch_and(!clear_mask, Ordering::Release);
                while clear_mask != 0 {
                    let bit_idx = clear_mask.trailing_zeros() as usize;
                    clear_mask &= clear_mask - 1;
                    let slot = lane * SLOTS as usize + bit_idx;
                    if let Some(prev) = self.slots[slot].swap(None) {
                        retired[retired_len] = Some(prev);
                        retired_len += 1;
                    }
                }
            }
        }
        drop(retired);
        Ok(())
    }

    /// Return `true` if any occupied slot satisfies `predicate`, skipping slot loads when idle.
    pub(crate) fn any(&self, mut predicate: impl FnMut(&T) -> bool) -> Result<bool> {
        let ((), found) = self.capture_and_apply(
            || Ok(()),
            || false,
            |slots| Ok(slots.iter().flatten().any(|item| predicate(item))),
        )?;
        Ok(found)
    }

    /// Capture a consistent view of occupied slots via seqlock, returning `empty()` when idle.
    pub(crate) fn read_slots<R>(
        &self,
        empty: impl FnOnce() -> R,
        read: impl FnOnce(&[Option<Arc<T>>]) -> Result<R>,
    ) -> Result<R> {
        let ((), result) = self.capture_and_apply(|| Ok(()), empty, read)?;
        Ok(result)
    }

    /// Capture a `Store` snapshot linearized with a seqlock read over occupied slots.
    ///
    /// When `lane_mask` is all-zero, skips slot loads and returns `(store.snapshot()?, empty())`.
    pub(crate) fn snapshot_and_read<R>(
        &self,
        empty: impl FnOnce() -> R,
        read: impl FnOnce(&[Option<Arc<T>>]) -> Result<R>,
    ) -> Result<(Snapshot, R)> {
        self.capture_and_apply(|| self.store.snapshot(), empty, read)
    }

    fn capture_and_apply<S, R>(
        &self,
        mut take_state: impl FnMut() -> Result<S>,
        empty: impl FnOnce() -> R,
        read: impl FnOnce(&[Option<Arc<T>>]) -> Result<R>,
    ) -> Result<(S, R)> {
        loop {
            if self.write_lock.is_poisoned() {
                return Err(self.poisoned());
            }
            let g1 = self.generation.load(Ordering::Acquire);
            if g1 & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let masks: [u64; LANES] =
                std::array::from_fn(|lane| self.lane_mask[lane].load(Ordering::Acquire));
            let state = take_state()?;
            if masks.iter().all(|&mask| mask == 0) {
                fence(Ordering::Acquire);
                if self.generation.load(Ordering::Acquire) == g1 {
                    if self.write_lock.is_poisoned() {
                        return Err(self.poisoned());
                    }
                    return Ok((state, empty()));
                }
                continue;
            }
            let mut buf: [Option<Arc<T>>; WINDOW] = [const { None }; WINDOW];
            for (lane, mut mask) in masks.into_iter().enumerate() {
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    let slot = lane * SLOTS as usize + bit;
                    buf[slot] = self.slots[slot].load_full();
                }
            }
            fence(Ordering::Acquire);
            if self.generation.load(Ordering::Acquire) == g1 {
                if self.write_lock.is_poisoned() {
                    return Err(self.poisoned());
                }
                return Ok((state, read(&buf)?));
            }
        }
    }

    fn is_empty_acquire(&self) -> bool {
        self.lane_mask
            .iter()
            .all(|mask| mask.load(Ordering::Acquire) == 0)
    }

    #[cfg(test)]
    pub(crate) fn occupied_count(&self) -> usize {
        self.lane_mask
            .iter()
            .map(|mask| mask.load(Ordering::Acquire).count_ones() as usize)
            .sum()
    }

    fn poisoned(&self) -> Error {
        Error::OutcomeUnknown(format!("{} is fenced", self.label).into())
    }
}

pub(crate) const fn lane_of(slot: usize) -> usize {
    slot / SLOTS as usize
}

fn slot_index(lane: usize, sequence: u64) -> Option<usize> {
    if lane >= LANES {
        return None;
    }
    let seq_offset = sequence.checked_sub(1)? % SLOTS;
    Some(lane * SLOTS as usize + seq_offset as usize)
}

pub(crate) fn record_lane_reader(
    readers: &mut [Option<LaneCheckpoint>; LANES],
    lane: usize,
    reader: LaneCheckpoint,
    label: &str,
) -> Result<()> {
    let slot = readers.get_mut(lane).ok_or_else(|| {
        Error::Corruption(format!("{label} lane is outside projection window").into())
    })?;
    if slot.is_some_and(|existing| existing != reader) {
        return Err(Error::Corruption(
            format!("{label} lane checkpoint reader mismatch").into(),
        ));
    }
    *slot = Some(reader);
    Ok(())
}

pub(crate) fn resolve_lane_cuts(
    store: &Store,
    snapshot: &Snapshot,
    readers: [Option<LaneCheckpoint>; LANES],
) -> Result<[u64; LANES]> {
    let mut cuts = [0u64; LANES];
    for (cut, reader) in cuts.iter_mut().zip(readers) {
        if let Some(reader) = reader {
            *cut = reader.sequence(store, snapshot)?;
        }
    }
    Ok(cuts)
}

#[cfg(test)]
mod tests;
