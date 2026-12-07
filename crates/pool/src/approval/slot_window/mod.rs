//! Wait-free `ArcSwapOption`-backed bounded approval projection window with O(1) idle read fast-path.

use arc_swap::ArcSwapOption;
use model::{Error, Result};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for SlotWindow CoW serialization.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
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

/// Entry stored inside a [`SlotWindow`], keyed by journal incarnation and sequence.
pub(crate) trait SlotEntry {
    fn incarnation(&self) -> [u8; 16];
    fn sequence(&self) -> u64;
}

impl<T: SlotEntry> SlotEntry for Arc<T> {
    fn incarnation(&self) -> [u8; 16] {
        (**self).incarnation()
    }

    fn sequence(&self) -> u64 {
        (**self).sequence()
    }
}

struct AllocatedSlots<T> {
    slots: Vec<Option<T>>,
    _memory: Arc<MemoryLease>,
}

impl<T> AllocatedSlots<T> {
    fn new(store: &Store, label: &str) -> Result<Self> {
        let memory = Arc::new(store.reserve_memory(WINDOW * size_of::<Option<T>>())?);
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(WINDOW)
            .map_err(|_| Error::ResourceExhausted(format!("{label} allocation failed").into()))?;
        slots.resize_with(WINDOW, || None);
        Ok(Self {
            slots,
            _memory: memory,
        })
    }

    fn clone_cow(&self, label: &str) -> Result<Self>
    where
        T: Clone,
    {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(self.slots.len())
            .map_err(|_| Error::ResourceExhausted(format!("{label} allocation failed").into()))?;
        slots.extend(self.slots.iter().cloned());
        Ok(Self {
            slots,
            _memory: Arc::clone(&self._memory),
        })
    }
}

/// Bounded read projection window indexed by `(lane, sequence)` physical proof slot.
///
/// Read operations borrow the published snapshot via wait-free `ArcSwapOption::load()`
/// and bypass scanning whenever `occupied == 0`.
/// Mutations (`insert`, `retire`) serialize under `write_lock` with CoW swaps while
/// preserving exact slot-replacement and `store.snapshot()` linearization invariants.
pub(crate) struct SlotWindow<T> {
    store: Arc<Store>,
    occupied: AtomicUsize,
    inner: ArcSwapOption<AllocatedSlots<T>>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for SlotWindow CoW serialization.
    write_lock: Mutex<()>,
    label: &'static str,
}

impl<T> SlotWindow<T> {
    /// Eagerly reserve and initialize the full projection slot window.
    pub(crate) fn new(store: Arc<Store>, label: &'static str) -> Result<Self> {
        let allocated = AllocatedSlots::new(&store, label)?;
        Ok(Self {
            store,
            occupied: AtomicUsize::new(0),
            inner: ArcSwapOption::from_pointee(allocated),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for SlotWindow CoW serialization.
            write_lock: Mutex::new(()),
            label,
        })
    }

    /// Create a lazily allocated projection window that reserves zero bytes until first insert.
    #[cfg(test)]
    pub(crate) fn lazy(store: Arc<Store>, label: &'static str) -> Self {
        Self {
            store,
            occupied: AtomicUsize::new(0),
            inner: ArcSwapOption::empty(),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for SlotWindow CoW serialization.
            write_lock: Mutex::new(()),
            label,
        }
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
    pub(crate) fn insert(&self, payload: &Payload<'_>, record: &Record, value: T) -> Result<()>
    where
        T: Clone,
    {
        self.check_payload(payload)?;
        let slot = slot_index(payload.lane(), record.sequence()).ok_or_else(|| {
            Error::Corruption(format!("{} lane is outside projection window", self.label).into())
        })?;
        let _write = self.write_lock.lock().map_err(|_| self.poisoned())?;
        let current = self.inner.load();
        let mut next = match current.as_ref() {
            Some(table) => table.clone_cow(self.label)?,
            None => AllocatedSlots::new(&self.store, self.label)?,
        };
        drop(current);
        let target = next.slots.get_mut(slot).ok_or_else(|| {
            Error::Corruption(format!("{} lane is outside projection window", self.label).into())
        })?;
        let was_empty = target.is_none();
        *target = Some(value);
        let expected_occupied = self.occupied.load(Ordering::Relaxed) + usize::from(was_empty);
        debug_assert_eq!(expected_occupied, next.slots.iter().flatten().count());
        self.inner.store(Some(Arc::new(next)));
        if was_empty {
            self.occupied.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    /// Retire all slots whose `(lane, incarnation, sequence)` are covered by `checkpoint`.
    pub(crate) fn retire(&self, checkpoint: &Checkpoint) -> Result<()>
    where
        T: SlotEntry + Clone,
    {
        if !checkpoint.belongs_to(&self.store) {
            return Err(Error::Conflict(
                format!("{} checkpoint belongs to another Store", self.label).into(),
            ));
        }
        if self.occupied.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        let _write = self.write_lock.lock().map_err(|_| self.poisoned())?;
        let current = self.inner.load();
        let Some(table) = current.as_ref() else {
            return Ok(());
        };
        let has_match = table.slots.iter().enumerate().any(|(slot, entry)| {
            entry.as_ref().is_some_and(|item| {
                checkpoint.includes(lane_of(slot), item.incarnation(), item.sequence())
            })
        });
        if !has_match {
            return Ok(());
        }
        let mut next = table.clone_cow(self.label)?;
        drop(current);
        let mut removed = 0usize;
        for (slot, entry) in next.slots.iter_mut().enumerate() {
            if entry.as_ref().is_some_and(|item| {
                checkpoint.includes(lane_of(slot), item.incarnation(), item.sequence())
            }) {
                *entry = None;
                removed += 1;
            }
        }
        if removed > 0 {
            let expected_occupied = self.occupied.load(Ordering::Relaxed) - removed;
            debug_assert_eq!(expected_occupied, next.slots.iter().flatten().count());
            self.inner.store(Some(Arc::new(next)));
            self.occupied.fetch_sub(removed, Ordering::Release);
        }
        Ok(())
    }

    /// Return `true` if any occupied slot satisfies `predicate`, skipping loads when idle.
    pub(crate) fn any(&self, mut predicate: impl FnMut(&T) -> bool) -> Result<bool> {
        if self.occupied.load(Ordering::Acquire) == 0 {
            return Ok(false);
        }
        let guard = self.inner.load();
        let Some(table) = guard.as_ref() else {
            return Ok(false);
        };
        Ok(table.slots.iter().flatten().any(&mut predicate))
    }

    /// Read the slot array via wait-free `ArcSwapOption::load()`, returning `empty()` when idle.
    pub(crate) fn read_slots<R>(
        &self,
        empty: impl FnOnce() -> R,
        read: impl FnOnce(&[Option<T>]) -> Result<R>,
    ) -> Result<R> {
        if self.occupied.load(Ordering::Acquire) == 0 {
            return Ok(empty());
        }
        let guard = self.inner.load();
        match guard.as_ref() {
            Some(table) => read(&table.slots),
            None => Ok(empty()),
        }
    }

    /// Capture a `Store` snapshot linearized with a wait-free read over occupied slots.
    ///
    /// When `occupied == 0`, skips the `ArcSwapOption` load and `O(WINDOW)` scan and returns
    /// `(store.snapshot()?, empty())`.
    pub(crate) fn snapshot_and_read<R>(
        &self,
        empty: impl FnOnce() -> R,
        read: impl FnOnce(&[Option<T>]) -> Result<R>,
    ) -> Result<(Snapshot, R)> {
        if self.occupied.load(Ordering::Acquire) == 0 {
            let snapshot = self.store.snapshot()?;
            if self.occupied.load(Ordering::Acquire) == 0 {
                return Ok((snapshot, empty()));
            }
        }
        let (snapshot, guard) = loop {
            let before = self.inner.load();
            let snapshot = self.store.snapshot()?;
            let after = self.inner.load();
            let unchanged = match (before.as_ref(), after.as_ref()) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            };
            drop(after);
            if unchanged {
                break (snapshot, before);
            }
        };
        let result = match guard.as_ref() {
            Some(table) => read(&table.slots)?,
            None => empty(),
        };
        Ok((snapshot, result))
    }

    #[cfg(test)]
    pub(crate) fn occupied_count(&self) -> usize {
        self.occupied.load(Ordering::Acquire)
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
