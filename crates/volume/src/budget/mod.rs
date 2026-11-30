//! Requested-memory accounting, system-aware elastic budget sizing, and pressure reclaim.
//! Includes leased results and cache pages still pinned after eviction.
//! These counters are not an allocator or a process RSS limit.

mod system;

use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use model::{CachePadded, MutexExt};

use crate::{Error, PAGE_BYTES, Result};

pub use system::{MAX_AUTO_HOST_MEMORY_BYTES, MIN_AUTO_MEMORY_BYTES, SystemMemory};

pub(crate) const VIEW_BYTES: usize = 16 * 1024;
pub(crate) const BACKEND_WORKING_BYTES: usize = 16 * 1024;
const DEFAULT_MEMORY_BYTES: usize = 32 * 1024 * 1024;
const MAX_RECLAIM_ROUNDS: usize = 8;
const ESCROW_SHARDS: usize = 32;
const ESCROW_SHARD_MASK: usize = ESCROW_SHARDS - 1;
const MIN_ESCROW_MEMORY_BYTES: usize = 4 * 1024 * 1024;
const ESCROW_MAX_LEASE: usize = 64 * 1024;
const ESCROW_SLOT_CAP: usize = 256 * 1024;

static NEXT_THREAD_SLOT: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static THREAD_ESCROW_SLOT: usize =
        NEXT_THREAD_SLOT.fetch_add(1, Ordering::Relaxed) & ESCROW_SHARD_MASK;
}

#[inline]
#[forbid(unsafe_code)]
fn current_escrow_slot() -> usize {
    THREAD_ESCROW_SLOT.try_with(|&slot| slot).unwrap_or(0)
}

/// Reclaimable cache consumer registered with a `Budget` via a weak handle.
pub(crate) trait Reclaimer: Send + Sync {
    /// Evict unpinned entries to release at least `deficit_bytes` of `Class::Cache` leases.
    /// Implementors MUST drop evicted leases outside internal locks and return freed bytes.
    fn reclaim(&self, deficit_bytes: usize) -> usize;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub memory_bytes: usize,
    pub cache_bytes: usize,
    pub max_read_views: usize,
    pub max_write_waiters: usize,
    pub max_write_operations: usize,
    pub max_write_bytes: usize,
    pub max_result_bytes: usize,
    pub max_transfer_bytes: usize,
}

#[forbid(unsafe_code)]
impl Default for Limits {
    fn default() -> Self {
        Self::scaled_limits(DEFAULT_MEMORY_BYTES)
    }
}

#[forbid(unsafe_code)]
impl Limits {
    /// Minimum valid `memory_bytes` required by a raw transaction `Store`.
    pub const fn min_memory_bytes() -> usize {
        crate::tree::WORKING_BYTES
            + VIEW_BYTES
            + BACKEND_WORKING_BYTES
            + crate::tree::MAX_VALUE_BYTES
            + 128
    }

    fn scaled_limits(memory_bytes: usize) -> Self {
        let align_page = |bytes: usize| bytes - (bytes % PAGE_BYTES);

        // Allocate ~60% to the elastic S3-FIFO page cache (aligned to 4 KiB pages).
        let cache_bytes = align_page(((memory_bytes as u128 * 60) / 100) as usize);

        // Scale result ceiling (~50% of budget, clamped to [MAX_VALUE_BYTES + 128, 256 MiB]).
        let min_result = crate::tree::MAX_VALUE_BYTES + 128;
        let max_result_bytes = align_page(memory_bytes / 2)
            .clamp(min_result, 256 * 1024 * 1024)
            .min(memory_bytes);

        // Scale write batch bytes (~12.5% of budget, clamped to [1 MiB, 64 MiB]; 4 MiB at 32 MiB).
        let max_write_bytes = align_page(memory_bytes / 8).clamp(1024 * 1024, 64 * 1024 * 1024);

        // Scale transfer ceiling (~3.125% of budget, clamped to [256 KiB, 16 MiB]; 1 MiB at 32 MiB).
        let max_transfer_bytes = align_page(memory_bytes / 32).clamp(256 * 1024, 16 * 1024 * 1024);

        // Scale concurrency/operation bounds within `validate()` ceilings (16 / 16 / 512 at 32 MiB).
        let max_read_views = (memory_bytes / (2 * 1024 * 1024)).clamp(4, 1024);
        let max_write_waiters = (memory_bytes / (2 * 1024 * 1024)).clamp(4, 1024);
        let max_write_operations = (memory_bytes / (64 * 1024)).clamp(128, 8192);

        Self {
            memory_bytes,
            cache_bytes,
            max_read_views,
            max_write_waiters,
            max_write_operations,
            max_write_bytes,
            max_result_bytes,
            max_transfer_bytes,
        }
    }

    /// Derive proportionally scaled, validated `Limits` for any total `memory_bytes`
    /// at or above `Self::min_memory_bytes()`.
    pub fn for_memory_budget(memory_bytes: usize) -> Result<Self> {
        if memory_bytes < Self::min_memory_bytes() {
            return Err(Error::InvalidArgument(
                "memory budget below minimum raw transaction requirement",
            ));
        }
        let limits = Self::scaled_limits(memory_bytes);
        limits.validate()?;
        Ok(limits)
    }

    /// Probe the current system's container cgroup and host memory bounds.
    pub fn detect_system_memory() -> SystemMemory {
        system::detect_system_memory()
    }

    /// Derive validated `Limits` from an explicit `SystemMemory` snapshot.
    pub fn from_system_memory(memory: SystemMemory) -> Self {
        let budget = memory.auto_budget_bytes().max(Self::min_memory_bytes());
        Self::scaled_limits(budget)
    }

    /// Automatically size `Limits` for the current container or host memory environment.
    pub fn from_system() -> Self {
        Self::from_system_memory(Self::detect_system_memory())
    }

    pub fn write_limit(&self) -> WriteCost {
        WriteCost {
            operations: self.max_write_operations,
            bytes: self.max_write_bytes,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.memory_bytes < Self::min_memory_bytes()
            || self.cache_bytes > self.memory_bytes
            || self.max_read_views == 0
            || self.max_read_views > 1024
            || self.max_write_waiters > 1024
            || self.max_write_operations == 0
            || self.max_write_bytes == 0
            || self.max_result_bytes == 0
            || self.max_result_bytes > self.memory_bytes
            || self.max_transfer_bytes == 0
        {
            return Err(Error::InvalidArgument(
                "invalid raw transaction memory or batch limits",
            ));
        }
        Ok(())
    }
}

/// Logical operations and bytes charged by a raw write transaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteCost {
    pub operations: usize,
    pub bytes: usize,
}

#[forbid(unsafe_code)]
impl WriteCost {
    pub fn fits(self, limit: Self) -> bool {
        self.operations <= limit.operations && self.bytes <= limit.bytes
    }

    pub(crate) fn check(self, limit: Self) -> Result<()> {
        if self.operations > limit.operations {
            return Err(Error::ResourceExhausted(
                "raw write batch exceeds operation limit".into(),
            ));
        }
        if self.bytes > limit.bytes {
            return Err(Error::ResourceExhausted(
                "raw write batch exceeds byte limit".into(),
            ));
        }
        Ok(())
    }
}

#[forbid(unsafe_code)]
impl std::ops::Add for WriteCost {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self {
            operations: self.operations.saturating_add(other.operations),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub used_bytes: usize,
    pub peak_bytes: usize,
    pub cache_bytes: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BudgetTelemetry {
    pub budget_bytes: u64,
    pub used_bytes: u64,
    pub peak_bytes: u64,
    pub cache_bytes: u64,
    pub elastic_reclaims_total: u64,
    pub elastic_reclaimed_bytes_total: u64,
    pub memory_denials_total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    General,
    Cache,
}

#[derive(Clone)]
pub(crate) struct Budget {
    state: Arc<State>,
}

struct State {
    limits: Limits,
    escrow_enabled: bool,
    escrow_chunk_bytes: usize,
    used_bytes: CachePadded<AtomicUsize>,
    cache_bytes: CachePadded<AtomicUsize>,
    peak_bytes: CachePadded<AtomicUsize>,
    escrow_slots: [CachePadded<AtomicUsize>; ESCROW_SHARDS],
    reclaim_lock: Mutex<()>,
    reclaimers: Mutex<Vec<Weak<dyn Reclaimer>>>,
    elastic_reclaims_total: CachePadded<AtomicU64>,
    elastic_reclaimed_bytes_total: CachePadded<AtomicU64>,
    memory_denials_total: CachePadded<AtomicU64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReserveReject {
    Overflow,
    CacheFull,
    MemoryFull,
}

#[forbid(unsafe_code)]
impl State {
    #[inline]
    fn escrow_eligible(&self, bytes: usize, class: Class) -> bool {
        self.escrow_enabled && class == Class::General && bytes <= ESCROW_MAX_LEASE
    }

    #[inline]
    fn record_peak(&self, total: usize) {
        if total > self.peak_bytes.load(Ordering::Relaxed) {
            self.peak_bytes.fetch_max(total, Ordering::Relaxed);
        }
    }

    #[inline]
    fn release_global_bytes(&self, bytes: usize, class: Class) {
        let prev_used = self.used_bytes.fetch_sub(bytes, Ordering::AcqRel);
        debug_assert!(prev_used >= bytes, "used_bytes underflow");
        if class == Class::Cache {
            let prev_cache = self.cache_bytes.fetch_sub(bytes, Ordering::AcqRel);
            debug_assert!(prev_cache >= bytes, "cache_bytes underflow");
        }
    }

    fn try_reserve_cache_counter(&self, bytes: usize) -> bool {
        let mut current_cache = self.cache_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next_cache) = current_cache.checked_add(bytes) else {
                return false;
            };
            if next_cache > self.limits.cache_bytes {
                return false;
            }
            match self.cache_bytes.compare_exchange_weak(
                current_cache,
                next_cache,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => current_cache = observed,
            }
        }
    }

    fn try_reserve_global_bytes(
        &self,
        bytes: usize,
        class: Class,
    ) -> std::result::Result<(), ReserveReject> {
        if class == Class::Cache && !self.try_reserve_cache_counter(bytes) {
            return Err(ReserveReject::CacheFull);
        }

        let mut current_used = self.used_bytes.load(Ordering::Relaxed);
        loop {
            let reject = match current_used.checked_add(bytes) {
                Some(total) if total <= self.limits.memory_bytes => {
                    match self.used_bytes.compare_exchange_weak(
                        current_used,
                        total,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => {
                            self.record_peak(total);
                            return Ok(());
                        }
                        Err(observed) => {
                            current_used = observed;
                            continue;
                        }
                    }
                }
                Some(_) => ReserveReject::MemoryFull,
                None => ReserveReject::Overflow,
            };
            if class == Class::Cache {
                let prev = self.cache_bytes.fetch_sub(bytes, Ordering::AcqRel);
                debug_assert!(prev >= bytes, "cache_bytes underflow on rollback");
            }
            return Err(reject);
        }
    }

    fn try_reserve_escrow(&self, bytes: usize) -> bool {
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

    fn try_return_to_escrow(&self, bytes: usize) -> bool {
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

    fn idle_escrow_bytes(&self) -> usize {
        if !self.escrow_enabled {
            return 0;
        }
        let mut idle = 0usize;
        for slot in &self.escrow_slots {
            idle = idle.saturating_add(slot.load(Ordering::Acquire));
        }
        idle
    }

    fn drain_escrow_all(&self) -> usize {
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

    fn snapshot_used_and_escrow(&self) -> (usize, usize) {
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

#[forbid(unsafe_code)]
impl Budget {
    pub(crate) fn owns(&self, lease: &MemoryLease) -> bool {
        Arc::ptr_eq(&self.state, &lease.state)
    }

    pub fn new(limits: Limits) -> Result<Self> {
        limits.validate()?;
        let escrow_enabled = limits.memory_bytes >= MIN_ESCROW_MEMORY_BYTES;
        let escrow_chunk_bytes =
            (limits.memory_bytes / 64).clamp(ESCROW_MAX_LEASE, ESCROW_SLOT_CAP);
        Ok(Self {
            state: Arc::new(State {
                limits,
                escrow_enabled,
                escrow_chunk_bytes,
                used_bytes: CachePadded::new(AtomicUsize::new(0)),
                cache_bytes: CachePadded::new(AtomicUsize::new(0)),
                peak_bytes: CachePadded::new(AtomicUsize::new(0)),
                escrow_slots: std::array::from_fn(|_| CachePadded::new(AtomicUsize::new(0))),
                reclaim_lock: Mutex::new(()),
                reclaimers: Mutex::new(Vec::new()),
                elastic_reclaims_total: CachePadded::new(AtomicU64::new(0)),
                elastic_reclaimed_bytes_total: CachePadded::new(AtomicU64::new(0)),
                memory_denials_total: CachePadded::new(AtomicU64::new(0)),
            }),
        })
    }

    pub(crate) fn register_reclaimer(&self, reclaimer: Weak<dyn Reclaimer>) {
        let mut reclaimers = self.state.reclaimers.lock_or_recover();
        reclaimers.retain(|existing| existing.strong_count() > 0);
        reclaimers.push(reclaimer);
    }

    pub fn limits(&self) -> &Limits {
        &self.state.limits
    }

    pub fn stats(&self) -> Stats {
        let (global_used, idle_escrow) = self.state.snapshot_used_and_escrow();
        let used_bytes = global_used.saturating_sub(idle_escrow);
        let cache_bytes = self
            .state
            .cache_bytes
            .load(Ordering::Acquire)
            .min(used_bytes);
        let peak_bytes = self
            .state
            .peak_bytes
            .load(Ordering::Acquire)
            .max(used_bytes);
        Stats {
            used_bytes,
            peak_bytes,
            cache_bytes,
        }
    }

    pub fn telemetry(&self) -> BudgetTelemetry {
        let stats = self.stats();
        BudgetTelemetry {
            budget_bytes: self.state.limits.memory_bytes as u64,
            used_bytes: stats.used_bytes as u64,
            peak_bytes: stats.peak_bytes as u64,
            cache_bytes: stats.cache_bytes as u64,
            elastic_reclaims_total: self.state.elastic_reclaims_total.load(Ordering::Relaxed),
            elastic_reclaimed_bytes_total: self
                .state
                .elastic_reclaimed_bytes_total
                .load(Ordering::Relaxed),
            memory_denials_total: self.state.memory_denials_total.load(Ordering::Relaxed),
        }
    }

    pub fn reserve(&self, bytes: usize, class: Class) -> Result<Lease> {
        Self::reserve_in_state(&self.state, bytes, class)
    }

    fn reserve_in_state(state: &Arc<State>, bytes: usize, class: Class) -> Result<Lease> {
        if bytes == 0 || (state.escrow_eligible(bytes, class) && state.try_reserve_escrow(bytes)) {
            return Ok(Lease {
                state: state.clone(),
                bytes,
                class,
            });
        }
        match state.try_reserve_global_bytes(bytes, class) {
            Ok(()) => Ok(Lease {
                state: state.clone(),
                bytes,
                class,
            }),
            Err(reject) => match class {
                Class::Cache => {
                    if reject == ReserveReject::MemoryFull
                        && state.drain_escrow_all() > 0
                        && state.try_reserve_global_bytes(bytes, class).is_ok()
                    {
                        return Ok(Lease {
                            state: state.clone(),
                            bytes,
                            class,
                        });
                    }
                    Err(exhausted())
                }
                Class::General => match reject {
                    ReserveReject::Overflow => {
                        Self::record_denial_in_state(state, bytes, 0);
                        Err(exhausted())
                    }
                    ReserveReject::MemoryFull | ReserveReject::CacheFull => {
                        Self::reserve_slow_general_in_state(state, bytes)
                    }
                },
            },
        }
    }

    fn reserve_slow_general_in_state(state: &Arc<State>, bytes: usize) -> Result<Lease> {
        let _reclaim_guard = state.reclaim_lock.lock_or_recover();
        let mut round = 0usize;
        let mut reclaim_stalled = false;
        loop {
            state.drain_escrow_all();
            match state.try_reserve_global_bytes(bytes, Class::General) {
                Ok(()) => {
                    return Ok(Lease {
                        state: state.clone(),
                        bytes,
                        class: Class::General,
                    });
                }
                Err(ReserveReject::Overflow) => {
                    Self::record_denial_in_state(state, bytes, 0);
                    return Err(exhausted());
                }
                Err(ReserveReject::MemoryFull | ReserveReject::CacheFull) => {}
            }

            state.drain_escrow_all();
            let used = state.used_bytes.load(Ordering::Acquire);
            let cache = state.cache_bytes.load(Ordering::Acquire);
            let Some(total) = used.checked_add(bytes) else {
                Self::record_denial_in_state(state, bytes, 0);
                return Err(exhausted());
            };
            if total <= state.limits.memory_bytes {
                continue;
            }

            let non_cache_used = used.saturating_sub(cache);
            let can_reclaim = !reclaim_stalled
                && round < MAX_RECLAIM_ROUNDS
                && cache > 0
                && non_cache_used
                    .checked_add(bytes)
                    .is_some_and(|needed| needed <= state.limits.memory_bytes);

            if !can_reclaim {
                let available = state.limits.memory_bytes.saturating_sub(used);
                Self::record_denial_in_state(state, bytes, available);
                return Err(exhausted());
            }

            let deficit = total.saturating_sub(state.limits.memory_bytes);
            if Self::reclaim_cache_in_state(state, deficit) == 0 {
                reclaim_stalled = true;
            }
            round += 1;
        }
    }

    fn record_denial_in_state(state: &State, bytes: usize, available: usize) {
        state.memory_denials_total.fetch_add(1, Ordering::Relaxed);
        if model::io::trace::enabled()
            && let Some(trace) = model::io::trace::current()
        {
            trace.record_memory_denial(bytes, available);
        }
    }

    fn reclaim_cache_in_state(state: &State, deficit_bytes: usize) -> usize {
        let active: Vec<Arc<dyn Reclaimer>> = {
            let mut reclaimers = state.reclaimers.lock_or_recover();
            let mut live = Vec::with_capacity(reclaimers.len());
            reclaimers.retain(|weak| match weak.upgrade() {
                Some(reclaimer) => {
                    live.push(reclaimer);
                    true
                }
                None => false,
            });
            live
        };

        let mut freed = 0usize;
        for reclaimer in active {
            if freed >= deficit_bytes {
                break;
            }
            freed = freed.saturating_add(reclaimer.reclaim(deficit_bytes - freed));
        }
        if freed > 0 {
            state.elastic_reclaims_total.fetch_add(1, Ordering::Relaxed);
            state
                .elastic_reclaimed_bytes_total
                .fetch_add(freed as u64, Ordering::Relaxed);
        }
        freed
    }
}

pub struct MemoryLease {
    state: Arc<State>,
    bytes: usize,
    class: Class,
}
pub(crate) type Lease = MemoryLease;

#[forbid(unsafe_code)]
impl MemoryLease {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn resize(&mut self, new_bytes: usize) -> Result<()> {
        if new_bytes > self.bytes {
            let extra = Budget::reserve_in_state(&self.state, new_bytes - self.bytes, self.class)?;
            self.merge(extra);
        } else {
            let difference = self.bytes - new_bytes;
            self.release_bytes(difference);
            self.bytes = new_bytes;
        }
        Ok(())
    }

    pub(crate) fn merge(&mut self, mut other: Self) {
        assert!(
            Arc::ptr_eq(&self.state, &other.state) && self.class == other.class,
            "leases belong to different budgets"
        );
        self.bytes += other.bytes;
        other.bytes = 0;
    }

    fn release_bytes(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if self.state.escrow_eligible(bytes, self.class) && self.state.try_return_to_escrow(bytes) {
            return;
        }
        self.state.release_global_bytes(bytes, self.class);
    }
}

#[forbid(unsafe_code)]
impl Drop for MemoryLease {
    fn drop(&mut self) {
        self.release_bytes(self.bytes);
    }
}

#[forbid(unsafe_code)]
pub(crate) fn exhausted() -> Error {
    Error::ResourceExhausted("raw store memory budget exhausted".to_owned())
}

#[cfg(test)]
#[forbid(unsafe_code)]
mod tests;

#[cfg(test)]
#[forbid(unsafe_code)]
mod escrow_tests {
    use super::*;
    use std::sync::Barrier;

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
                            held.remove(0);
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
