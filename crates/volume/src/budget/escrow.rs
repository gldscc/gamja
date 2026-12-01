#![forbid(unsafe_code)]
//! Lock-free per-thread escrow sharding for `Class::General` budget reservations.
//!
//! Small reservations acquire/return bytes from cache-line padded per-slot atomics
//! to avoid contending on the global `used_bytes` atomic counter. Exited threads
//! leave idle chunks inside `State::escrow_slots`, which are drained on memory pressure
//! without leaking budget in dead thread-local storage.

use std::sync::atomic::{AtomicUsize, Ordering};

use model::CachePadded;

use super::{Class, State};

pub(super) const ESCROW_SHARDS: usize = 32;
const ESCROW_SHARD_MASK: usize = ESCROW_SHARDS - 1;
pub(super) const MIN_ESCROW_MEMORY_BYTES: usize = 4 * 1024 * 1024;
pub(super) const ESCROW_MAX_LEASE: usize = 64 * 1024;
pub(super) const ESCROW_SLOT_CAP: usize = 256 * 1024;

static NEXT_THREAD_SLOT: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static THREAD_ESCROW_SLOT: usize =
        NEXT_THREAD_SLOT.fetch_add(1, Ordering::Relaxed) & ESCROW_SHARD_MASK;
}

#[inline]
fn current_escrow_slot() -> usize {
    THREAD_ESCROW_SLOT.try_with(|&slot| slot).unwrap_or(0)
}

pub(super) fn escrow_chunk_bytes(memory_bytes: usize) -> usize {
    (memory_bytes / 64).clamp(ESCROW_MAX_LEASE, ESCROW_SLOT_CAP)
}

pub(super) fn new_escrow_slots() -> [CachePadded<AtomicUsize>; ESCROW_SHARDS] {
    std::array::from_fn(|_| CachePadded::new(AtomicUsize::new(0)))
}

impl State {
    #[inline]
    pub(super) fn escrow_eligible(&self, bytes: usize, class: Class) -> bool {
        self.escrow_enabled && class == Class::General && bytes <= ESCROW_MAX_LEASE
    }

    pub(super) fn try_reserve_escrow(&self, bytes: usize) -> bool {
        let slot_idx = current_escrow_slot();
        if self.try_take_from_escrow(slot_idx, bytes) {
            return true;
        }
        let chunk = self.escrow_chunk_bytes.max(bytes);
        if self.try_reserve_global_bytes(chunk, Class::General).is_ok() {
            self.deposit_escrow_remainder(slot_idx, chunk - bytes);
            return true;
        }
        false
    }

    fn try_take_from_escrow(&self, slot_idx: usize, bytes: usize) -> bool {
        let slot = &self.escrow_slots[slot_idx];
        let mut cur = slot.load(Ordering::Relaxed);
        loop {
            if cur < bytes {
                return false;
            }
            match slot.compare_exchange_weak(cur, cur - bytes, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }

    fn deposit_escrow_remainder(&self, slot_idx: usize, remainder: usize) {
        if remainder == 0 {
            return;
        }
        let slot = &self.escrow_slots[slot_idx];
        let mut cur = slot.load(Ordering::Relaxed);
        loop {
            let room = ESCROW_SLOT_CAP.saturating_sub(cur);
            let accept = remainder.min(room);
            if accept == 0 {
                self.release_global_bytes(remainder, Class::General);
                return;
            }
            match slot.compare_exchange_weak(cur, cur + accept, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => {
                    let spill = remainder - accept;
                    if spill > 0 {
                        self.release_global_bytes(spill, Class::General);
                    }
                    return;
                }
                Err(observed) => cur = observed,
            }
        }
    }

    pub(super) fn try_return_to_escrow(&self, bytes: usize) -> bool {
        let slot = &self.escrow_slots[current_escrow_slot()];
        let mut cur = slot.load(Ordering::Relaxed);
        loop {
            if cur > ESCROW_SLOT_CAP || bytes > ESCROW_SLOT_CAP - cur {
                return false;
            }
            match slot.compare_exchange_weak(cur, cur + bytes, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }

    pub(super) fn idle_escrow_bytes(&self) -> usize {
        if !self.escrow_enabled {
            return 0;
        }
        let mut idle = 0usize;
        for slot in &self.escrow_slots {
            idle = idle.saturating_add(slot.load(Ordering::Acquire));
        }
        idle
    }

    pub(super) fn drain_escrow_all(&self) -> usize {
        if !self.escrow_enabled {
            return 0;
        }
        let mut drained = 0usize;
        for slot in &self.escrow_slots {
            let idle = slot.swap(0, Ordering::AcqRel);
            if idle > 0 {
                drained = drained.saturating_add(idle);
            }
        }
        if drained > 0 {
            self.release_global_bytes(drained, Class::General);
        }
        drained
    }

    pub(super) fn snapshot_used_and_escrow(&self) -> (usize, usize) {
        if !self.escrow_enabled {
            return (self.used_bytes.load(Ordering::Acquire), 0);
        }
        for _ in 0..3 {
            let before = self.used_bytes.load(Ordering::Acquire);
            let idle = self.idle_escrow_bytes();
            let after = self.used_bytes.load(Ordering::Acquire);
            if before == after {
                return (after, idle);
            }
        }
        let global_used = self.used_bytes.load(Ordering::Acquire);
        let idle = self.idle_escrow_bytes();
        (global_used, idle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::{Budget, Limits, VIEW_BYTES};
    use std::sync::{Arc, Barrier};

    #[test]
    fn escrow_multithread_view_bytes_preserves_invariant_and_zero_leak() {
        let limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
        let budget = Budget::new(limits.clone()).unwrap();
        assert!(budget.state.escrow_enabled);
        assert_eq!(budget.state.escrow_chunk_bytes, 128 * 1024);

        let threads = 16usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let budget = budget.clone();
            let barrier = barrier.clone();
            let memory_bytes = limits.memory_bytes;
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let mut held = Vec::new();
                for iter in 0..400usize {
                    let size = match (tid + iter) % 4 {
                        0 => VIEW_BYTES,
                        1 => 2 * VIEW_BYTES,
                        2 => 3 * VIEW_BYTES,
                        _ => ESCROW_MAX_LEASE,
                    };
                    if let Ok(mut lease) = budget.reserve(size, Class::General) {
                        if iter % 8 == 0 {
                            let _ = lease.resize(size / 2);
                        } else if iter % 11 == 0 {
                            let _ = lease.resize(size + VIEW_BYTES);
                        }
                        held.push(lease);
                        if held.len() > 6 {
                            drop(held.remove(0));
                        }
                    }
                    let global_used = budget.state.used_bytes.load(Ordering::Acquire);
                    assert!(global_used <= memory_bytes);
                    let stats = budget.stats();
                    assert!(stats.used_bytes <= memory_bytes);
                    assert!(stats.peak_bytes >= stats.used_bytes);
                    assert!(stats.peak_bytes <= memory_bytes);
                }
                drop(held);
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        // Exited threads leave idle chunks in State::escrow_slots, never leaked in dead TLS.
        assert_eq!(budget.stats().used_bytes, 0);
        assert!(budget.state.idle_escrow_bytes() > 0);
        assert!(budget.state.used_bytes.load(Ordering::Acquire) <= limits.memory_bytes);

        // Cross-thread drop also preserves zero leak.
        let cross_lease = std::thread::spawn({
            let budget = budget.clone();
            move || budget.reserve(VIEW_BYTES, Class::General).unwrap()
        })
        .join()
        .unwrap();
        assert_eq!(budget.stats().used_bytes, VIEW_BYTES);
        drop(cross_lease);
        assert_eq!(budget.stats().used_bytes, 0);

        let full = budget.reserve(limits.memory_bytes, Class::General).unwrap();
        assert_eq!(budget.stats().used_bytes, limits.memory_bytes);
        drop(full);
        assert_eq!(budget.stats().used_bytes, 0);

        // Budgets below 4 MiB disable escrow for exact small-limit accounting.
        let small_limits = Limits::for_memory_budget(Limits::min_memory_bytes()).unwrap();
        let small_budget = Budget::new(small_limits).unwrap();
        assert!(!small_budget.state.escrow_enabled);
        let small_lease = small_budget.reserve(VIEW_BYTES, Class::General).unwrap();
        assert_eq!(small_budget.state.idle_escrow_bytes(), 0);
        assert_eq!(
            small_budget.state.used_bytes.load(Ordering::Acquire),
            VIEW_BYTES
        );
        drop(small_lease);
        assert_eq!(small_budget.stats().used_bytes, 0);
    }

    #[test]
    fn escrow_drain_all_recovers_budget_on_pressure_and_cache_full() {
        let limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
        let budget = Budget::new(limits.clone()).unwrap();

        // Populate multiple slots across distinct threads and let those threads exit.
        for _ in 0..8 {
            let budget = budget.clone();
            std::thread::spawn(move || {
                let lease = budget.reserve(VIEW_BYTES, Class::General).unwrap();
                drop(lease);
            })
            .join()
            .unwrap();
        }
        let idle_before = budget.state.idle_escrow_bytes();
        assert!(idle_before >= 128 * 1024);
        assert_eq!(budget.stats().used_bytes, 0);

        // Full-budget General reserve triggers drain_escrow_all without elastic cache reclaim.
        let full = budget.reserve(limits.memory_bytes, Class::General).unwrap();
        assert_eq!(budget.state.idle_escrow_bytes(), 0);
        assert_eq!(budget.stats().used_bytes, limits.memory_bytes);
        assert_eq!(budget.telemetry().elastic_reclaims_total, 0);
        drop(full);
        assert_eq!(budget.stats().used_bytes, 0);

        // Remaining headroom < escrow_chunk_bytes falls back to exact bytes allocation.
        let most = budget
            .reserve(limits.memory_bytes - VIEW_BYTES, Class::General)
            .unwrap();
        let exact = std::thread::spawn({
            let budget = budget.clone();
            move || budget.reserve(VIEW_BYTES, Class::General).unwrap()
        })
        .join()
        .unwrap();
        assert_eq!(budget.stats().used_bytes, limits.memory_bytes);
        assert!(budget.reserve(1, Class::General).is_err());
        assert!(budget.telemetry().memory_denials_total >= 1);
        drop((exact, most));
        assert_eq!(budget.stats().used_bytes, 0);

        // Class::Cache MemoryFull also drains idle General escrow before failing.
        std::thread::spawn({
            let budget = budget.clone();
            move || {
                let lease = budget.reserve(VIEW_BYTES, Class::General).unwrap();
                drop(lease);
            }
        })
        .join()
        .unwrap();
        let idle = budget.state.idle_escrow_bytes();
        assert!(idle > 0);
        let blocker = budget
            .reserve(limits.memory_bytes - idle, Class::General)
            .unwrap();
        assert_eq!(
            budget.state.used_bytes.load(Ordering::Acquire),
            limits.memory_bytes
        );
        let cache_lease = budget.reserve(4096, Class::Cache).unwrap();
        assert_eq!(budget.state.idle_escrow_bytes(), 0);
        assert!(budget.stats().used_bytes <= limits.memory_bytes);
        drop((cache_lease, blocker));
        assert_eq!(budget.stats().used_bytes, 0);
    }

    #[test]
    fn peak_bytes_guard_tracks_monotonic_maximum() {
        let limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
        let budget = Budget::new(limits.clone()).unwrap();

        let two_mib = budget.reserve(2 * 1024 * 1024, Class::General).unwrap();
        assert_eq!(budget.stats().peak_bytes, 2 * 1024 * 1024);
        drop(two_mib);
        assert_eq!(budget.stats().used_bytes, 0);
        assert_eq!(budget.stats().peak_bytes, 2 * 1024 * 1024);

        // Warm escrow and repeat non-peak reservations without advancing peak_bytes.
        let warm = budget.reserve(VIEW_BYTES, Class::General).unwrap();
        drop(warm);
        for _ in 0..100 {
            let view = budget.reserve(VIEW_BYTES, Class::General).unwrap();
            assert_eq!(budget.stats().used_bytes, VIEW_BYTES);
            drop(view);
        }
        let idle = budget.state.idle_escrow_bytes();
        assert_eq!(idle, 128 * 1024);
        let non_peak_large = budget.reserve(512 * 1024, Class::General).unwrap();
        drop(non_peak_large);
        assert_eq!(budget.stats().peak_bytes, 2 * 1024 * 1024);

        let three_mib = budget.reserve(3 * 1024 * 1024, Class::General).unwrap();
        assert_eq!(budget.stats().peak_bytes, 3 * 1024 * 1024 + idle);
        drop(three_mib);
        assert_eq!(budget.stats().used_bytes, 0);
        assert_eq!(budget.stats().peak_bytes, 3 * 1024 * 1024 + idle);

        assert_eq!(budget.state.drain_escrow_all(), idle);
        let four_mib = budget.reserve(4 * 1024 * 1024, Class::General).unwrap();
        assert_eq!(budget.stats().peak_bytes, 4 * 1024 * 1024);
        drop(four_mib);
        assert_eq!(budget.stats().used_bytes, 0);
    }
}
