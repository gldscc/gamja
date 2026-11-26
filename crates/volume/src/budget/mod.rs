//! Requested-memory accounting, system-aware elastic budget sizing, and pressure reclaim.
//! Includes leased results and cache pages still pinned after eviction.
//! These counters are not an allocator or a process RSS limit.

mod system;

use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use crate::{Error, PAGE_BYTES, Result};

pub use system::{MAX_AUTO_HOST_MEMORY_BYTES, MIN_AUTO_MEMORY_BYTES, SystemMemory};

pub(crate) const VIEW_BYTES: usize = 16 * 1024;
pub(crate) const BACKEND_WORKING_BYTES: usize = 16 * 1024;
const DEFAULT_MEMORY_BYTES: usize = 32 * 1024 * 1024;
const MAX_RECLAIM_ROUNDS: usize = 8;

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
        Self::for_memory_budget(DEFAULT_MEMORY_BYTES).expect("default 32 MiB budget is valid")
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

    /// Derive proportionally scaled, validated `Limits` for any total `memory_bytes`
    /// at or above `Self::min_memory_bytes()`.
    pub fn for_memory_budget(memory_bytes: usize) -> Result<Self> {
        if memory_bytes < Self::min_memory_bytes() {
            return Err(Error::InvalidArgument(
                "memory budget below minimum raw transaction requirement",
            ));
        }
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

        let limits = Self {
            memory_bytes,
            cache_bytes,
            max_read_views,
            max_write_waiters,
            max_write_operations,
            max_write_bytes,
            max_result_bytes,
            max_transfer_bytes,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Probe the current system's container cgroup and host memory bounds.
    pub fn detect_system_memory() -> SystemMemory {
        system::detect_system_memory()
    }

    /// Derive validated `Limits` from an explicit `SystemMemory` snapshot.
    pub fn from_system_memory(memory: SystemMemory) -> Self {
        let budget = memory.auto_budget_bytes();
        Self::for_memory_budget(budget).expect("auto_budget_bytes always meets min_memory_bytes")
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
    used_bytes: AtomicUsize,
    cache_bytes: AtomicUsize,
    peak_bytes: AtomicUsize,
    reclaim_lock: Mutex<()>,
    reclaimers: Mutex<Vec<Weak<dyn Reclaimer>>>,
    elastic_reclaims_total: AtomicU64,
    elastic_reclaimed_bytes_total: AtomicU64,
    memory_denials_total: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReserveReject {
    Overflow,
    CacheFull,
    MemoryFull,
}

#[forbid(unsafe_code)]
impl Budget {
    pub(crate) fn owns(&self, lease: &MemoryLease) -> bool {
        Arc::ptr_eq(&self.state, &lease.state)
    }

    pub fn new(limits: Limits) -> Result<Self> {
        limits.validate()?;
        Ok(Self {
            state: Arc::new(State {
                limits,
                used_bytes: AtomicUsize::new(0),
                cache_bytes: AtomicUsize::new(0),
                peak_bytes: AtomicUsize::new(0),
                reclaim_lock: Mutex::new(()),
                reclaimers: Mutex::new(Vec::new()),
                elastic_reclaims_total: AtomicU64::new(0),
                elastic_reclaimed_bytes_total: AtomicU64::new(0),
                memory_denials_total: AtomicU64::new(0),
            }),
        })
    }

    pub(crate) fn register_reclaimer(&self, reclaimer: Weak<dyn Reclaimer>) {
        let mut reclaimers = self
            .state
            .reclaimers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        reclaimers.retain(|existing| existing.strong_count() > 0);
        reclaimers.push(reclaimer);
    }

    pub fn limits(&self) -> &Limits {
        &self.state.limits
    }

    pub fn stats(&self) -> Stats {
        let used_bytes = self.state.used_bytes.load(Ordering::Acquire);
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
        match self.try_reserve_fast(bytes, class) {
            Ok(lease) => Ok(lease),
            Err(reject) => match class {
                Class::Cache => Err(exhausted()),
                Class::General => match reject {
                    ReserveReject::Overflow => {
                        self.record_denial(bytes, 0);
                        Err(exhausted())
                    }
                    ReserveReject::MemoryFull | ReserveReject::CacheFull => {
                        self.reserve_slow_general(bytes)
                    }
                },
            },
        }
    }

    fn try_reserve_fast(
        &self,
        bytes: usize,
        class: Class,
    ) -> std::result::Result<Lease, ReserveReject> {
        if bytes == 0 {
            return Ok(Lease {
                state: self.state.clone(),
                bytes: 0,
                class,
            });
        }
        if class == Class::Cache && !self.try_reserve_cache_counter(bytes) {
            return Err(ReserveReject::CacheFull);
        }

        let mut current_used = self.state.used_bytes.load(Ordering::Relaxed);
        loop {
            let Some(total) = current_used.checked_add(bytes) else {
                if class == Class::Cache {
                    let prev = self.state.cache_bytes.fetch_sub(bytes, Ordering::AcqRel);
                    debug_assert!(prev >= bytes, "cache_bytes underflow on rollback");
                }
                return Err(ReserveReject::Overflow);
            };
            if total > self.state.limits.memory_bytes {
                if class == Class::Cache {
                    let prev = self.state.cache_bytes.fetch_sub(bytes, Ordering::AcqRel);
                    debug_assert!(prev >= bytes, "cache_bytes underflow on rollback");
                }
                return Err(ReserveReject::MemoryFull);
            }
            match self.state.used_bytes.compare_exchange_weak(
                current_used,
                total,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.state.peak_bytes.fetch_max(total, Ordering::Relaxed);
                    return Ok(Lease {
                        state: self.state.clone(),
                        bytes,
                        class,
                    });
                }
                Err(observed) => current_used = observed,
            }
        }
    }

    fn try_reserve_cache_counter(&self, bytes: usize) -> bool {
        let mut current_cache = self.state.cache_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next_cache) = current_cache.checked_add(bytes) else {
                return false;
            };
            if next_cache > self.state.limits.cache_bytes {
                return false;
            }
            match self.state.cache_bytes.compare_exchange_weak(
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

    fn reserve_slow_general(&self, bytes: usize) -> Result<Lease> {
        let _reclaim_guard = self
            .state
            .reclaim_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut round = 0usize;
        let mut reclaim_stalled = false;
        loop {
            match self.try_reserve_fast(bytes, Class::General) {
                Ok(lease) => return Ok(lease),
                Err(ReserveReject::Overflow) => {
                    self.record_denial(bytes, 0);
                    return Err(exhausted());
                }
                Err(ReserveReject::MemoryFull | ReserveReject::CacheFull) => {}
            }

            let used = self.state.used_bytes.load(Ordering::Acquire);
            let cache = self.state.cache_bytes.load(Ordering::Acquire);
            let Some(total) = used.checked_add(bytes) else {
                self.record_denial(bytes, 0);
                return Err(exhausted());
            };
            if total <= self.state.limits.memory_bytes {
                continue;
            }

            let non_cache_used = used.saturating_sub(cache);
            let can_reclaim = !reclaim_stalled
                && round < MAX_RECLAIM_ROUNDS
                && cache > 0
                && non_cache_used
                    .checked_add(bytes)
                    .is_some_and(|needed| needed <= self.state.limits.memory_bytes);

            if !can_reclaim {
                let available = self.state.limits.memory_bytes.saturating_sub(used);
                self.record_denial(bytes, available);
                return Err(exhausted());
            }

            let deficit = total.saturating_sub(self.state.limits.memory_bytes);
            if self.reclaim_cache(deficit) == 0 {
                reclaim_stalled = true;
            }
            round += 1;
        }
    }

    fn record_denial(&self, bytes: usize, available: usize) {
        self.state
            .memory_denials_total
            .fetch_add(1, Ordering::Relaxed);
        if model::io::trace::enabled()
            && let Some(trace) = model::io::trace::current()
        {
            trace.record_memory_denial(bytes, available);
        }
    }

    fn reclaim_cache(&self, deficit_bytes: usize) -> usize {
        let active: Vec<Arc<dyn Reclaimer>> = {
            let mut reclaimers = self
                .state
                .reclaimers
                .lock()
                .unwrap_or_else(|error| error.into_inner());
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
            self.state
                .elastic_reclaims_total
                .fetch_add(1, Ordering::Relaxed);
            self.state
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
            let budget = Budget {
                state: self.state.clone(),
            };
            let extra = budget.reserve(new_bytes - self.bytes, self.class)?;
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
        let prev_used = self.state.used_bytes.fetch_sub(bytes, Ordering::AcqRel);
        debug_assert!(prev_used >= bytes, "used_bytes underflow");
        if self.class == Class::Cache {
            let prev_cache = self.state.cache_bytes.fetch_sub(bytes, Ordering::AcqRel);
            debug_assert!(prev_cache >= bytes, "cache_bytes underflow");
        }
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
mod tests {
    use super::*;

    #[test]
    fn elastic_reclaimer_frees_cache_for_general_and_prunes_dead_refs() {
        // 1. Lease accounting for pins, merge, resize, cache cap, and memory-budget scaling.
        {
            let budget = Budget::new(Limits::default()).unwrap();
            let page = Arc::new(budget.reserve(4096, Class::Cache).unwrap());
            let pinned = page.clone();
            drop(page);
            assert_eq!(budget.stats().used_bytes, 4096);
            drop(pinned);
            let mut first = budget.reserve(100, Class::General).unwrap();
            first.merge(budget.reserve(200, Class::General).unwrap());
            first.resize(120).unwrap();
            assert_eq!(budget.stats().used_bytes, 120);
            drop(first);
            assert!(
                budget
                    .reserve(budget.limits().cache_bytes + 1, Class::Cache)
                    .is_err()
            );
            assert_eq!(budget.stats().used_bytes, 0);

            assert!(Limits::for_memory_budget(Limits::min_memory_bytes() - 1).is_err());
            for mem in [
                Limits::min_memory_bytes(),
                MIN_AUTO_MEMORY_BYTES,
                32 * 1024 * 1024,
                1024 * 1024 * 1024,
                16 * 1024 * 1024 * 1024,
            ] {
                let limits = Limits::for_memory_budget(mem).unwrap();
                limits.validate().unwrap();
                assert_eq!(limits.memory_bytes, mem);
                assert_eq!(limits.cache_bytes % PAGE_BYTES, 0);
            }
            let floor = Limits::for_memory_budget(MIN_AUTO_MEMORY_BYTES).unwrap();
            assert_eq!(
                (floor.memory_bytes, floor.cache_bytes),
                (20 << 20, 12 << 20)
            );
            assert_eq!(
                Limits::default(),
                Limits::for_memory_budget(32 * 1024 * 1024).unwrap()
            );
        }

        // 2. Elastic reclaimer frees cache for General pressure and lazily prunes dead Weak refs.
        struct MockReclaimer {
            leases: Mutex<Vec<Lease>>,
        }
        impl Reclaimer for MockReclaimer {
            fn reclaim(&self, deficit_bytes: usize) -> usize {
                let mut evicted = Vec::new();
                let mut freed = 0usize;
                {
                    let mut guard = self.leases.lock().unwrap();
                    while freed < deficit_bytes {
                        let Some(lease) = guard.pop() else {
                            break;
                        };
                        freed += lease.bytes();
                        evicted.push(lease);
                    }
                }
                drop(evicted);
                freed
            }
        }

        let limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
        let budget = Budget::new(limits.clone()).unwrap();
        let reclaimer = Arc::new(MockReclaimer {
            leases: Mutex::new(Vec::new()),
        });
        budget.register_reclaimer(Arc::downgrade(&reclaimer) as Weak<dyn Reclaimer>);

        for _ in 0..64 {
            reclaimer
                .leases
                .lock()
                .unwrap()
                .push(budget.reserve(64 * 1024, Class::Cache).unwrap());
        }
        assert_eq!(budget.stats().cache_bytes, 4 * 1024 * 1024);

        let general = budget.reserve(6 * 1024 * 1024, Class::General).unwrap();
        assert_eq!(budget.stats().used_bytes, 8 * 1024 * 1024);
        assert_eq!(budget.stats().cache_bytes, 2 * 1024 * 1024);
        assert!(budget.stats().peak_bytes <= limits.memory_bytes);
        let telem = budget.telemetry();
        assert!(telem.elastic_reclaims_total >= 1);
        assert!(telem.elastic_reclaimed_bytes_total >= 2 * 1024 * 1024);
        drop(general);

        drop(reclaimer);
        let fill = budget.reserve(limits.memory_bytes, Class::General).unwrap();
        assert!(budget.reserve(1, Class::General).is_err());
        assert!(budget.telemetry().memory_denials_total >= 1);
        drop(fill);
        let dead = Arc::new(MockReclaimer {
            leases: Mutex::new(Vec::new()),
        });
        budget.register_reclaimer(Arc::downgrade(&dead) as Weak<dyn Reclaimer>);
        assert_eq!(budget.state.reclaimers.lock().unwrap().len(), 1);
    }

    #[test]
    fn atomic_budget_high_concurrency_stress_and_reclaim_recovery() {
        use std::sync::Barrier;

        struct PoolReclaimer {
            leases: Mutex<Vec<Lease>>,
        }
        impl Reclaimer for PoolReclaimer {
            fn reclaim(&self, deficit_bytes: usize) -> usize {
                let mut evicted = Vec::new();
                let mut freed = 0usize;
                {
                    let mut guard = self.leases.lock().unwrap();
                    while freed < deficit_bytes {
                        let Some(lease) = guard.pop() else {
                            break;
                        };
                        freed += lease.bytes();
                        evicted.push(lease);
                    }
                }
                drop(evicted);
                freed
            }
        }

        // 1. Exact concurrent peak_bytes at synchronized barrier across 16 threads.
        let limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
        let budget = Budget::new(limits.clone()).unwrap();
        let threads = 16usize;
        let per_thread = 128 * 1024usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for idx in 0..threads {
            let budget = budget.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                let class = if idx % 2 == 0 {
                    Class::General
                } else {
                    Class::Cache
                };
                let lease = budget.reserve(per_thread, class).unwrap();
                barrier.wait();
                let stats = budget.stats();
                assert!(stats.used_bytes <= limits.memory_bytes);
                assert!(stats.cache_bytes <= limits.cache_bytes);
                assert!(stats.peak_bytes >= stats.used_bytes);
                assert!(stats.peak_bytes <= limits.memory_bytes);
                barrier.wait();
                drop(lease);
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let peak_stats = budget.stats();
        assert_eq!(peak_stats.used_bytes, 0);
        assert_eq!(peak_stats.cache_bytes, 0);
        assert_eq!(peak_stats.peak_bytes, threads * per_thread);

        // 2. High-contention reserve/resize/drop storm mixing General, Cache, and oversized rejections.
        let storm_limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
        let storm_budget = Budget::new(storm_limits.clone()).unwrap();
        let storm_threads = 16usize;
        let storm_barrier = Arc::new(Barrier::new(storm_threads));
        let mut storm_handles = Vec::with_capacity(storm_threads);
        for tid in 0..storm_threads {
            let budget = storm_budget.clone();
            let barrier = storm_barrier.clone();
            let limits = storm_limits.clone();
            storm_handles.push(std::thread::spawn(move || {
                barrier.wait();
                let mut held = Vec::new();
                for iter in 0..400usize {
                    let size = 4096 * (1 + ((tid + iter) % 16));
                    let class = if (tid + iter) % 3 == 0 {
                        Class::Cache
                    } else {
                        Class::General
                    };
                    if let Ok(mut lease) = budget.reserve(size, class) {
                        if iter % 5 == 0 {
                            let _ = lease.resize(size / 2);
                        } else if iter % 7 == 0 {
                            let _ = lease.resize(size + 4096);
                        }
                        held.push(lease);
                        if held.len() > 8 {
                            held.remove(0);
                        }
                    }
                    if iter % 20 == 0 {
                        // Oversized cache request must fail without inflating used_bytes/denials.
                        assert!(
                            budget
                                .reserve(limits.cache_bytes + 1, Class::Cache)
                                .is_err()
                        );
                        let s = budget.stats();
                        assert!(s.used_bytes <= limits.memory_bytes);
                        assert!(s.cache_bytes <= limits.cache_bytes);
                        assert!(s.cache_bytes <= s.used_bytes);
                        assert!(s.peak_bytes <= limits.memory_bytes);
                    }
                }
                drop(held);
            }));
        }
        for handle in storm_handles {
            handle.join().unwrap();
        }
        let after_storm = storm_budget.stats();
        assert_eq!(after_storm.used_bytes, 0);
        assert_eq!(after_storm.cache_bytes, 0);
        assert!(after_storm.peak_bytes > 0);
        assert!(after_storm.peak_bytes <= storm_limits.memory_bytes);
        let denials_before = storm_budget.telemetry().memory_denials_total;
        assert!(
            storm_budget
                .reserve(storm_limits.cache_bytes + 1, Class::Cache)
                .is_err()
        );
        assert_eq!(
            storm_budget.telemetry().memory_denials_total,
            denials_before
        );
        let full_check = storm_budget
            .reserve(storm_limits.memory_bytes, Class::General)
            .unwrap();
        drop(full_check);
        assert_eq!(storm_budget.stats().used_bytes, 0);

        // 3. Concurrent Class::General overflow with elastic Reclaimer recovery under contention.
        let reclaim_limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
        let reclaim_budget = Budget::new(reclaim_limits.clone()).unwrap();
        let reclaimer = Arc::new(PoolReclaimer {
            leases: Mutex::new(Vec::new()),
        });
        reclaim_budget.register_reclaimer(Arc::downgrade(&reclaimer) as Weak<dyn Reclaimer>);
        {
            let mut guard = reclaimer.leases.lock().unwrap();
            let mut remaining = reclaim_limits.cache_bytes;
            while remaining > 0 {
                let chunk = remaining.min(64 * 1024);
                guard.push(reclaim_budget.reserve(chunk, Class::Cache).unwrap());
                remaining -= chunk;
            }
        }
        assert_eq!(
            reclaim_budget.stats().cache_bytes,
            reclaim_limits.cache_bytes
        );
        assert!(reclaim_budget.reserve(1, Class::Cache).is_err());

        let general_threads = 8usize;
        let general_chunk = 768 * 1024usize; // 8 * 768 KiB = 6 MiB > 4 MiB remaining free
        let general_barrier = Arc::new(Barrier::new(general_threads));
        let mut general_handles = Vec::with_capacity(general_threads);
        for _ in 0..general_threads {
            let budget = reclaim_budget.clone();
            let barrier = general_barrier.clone();
            let limits = reclaim_limits.clone();
            general_handles.push(std::thread::spawn(move || {
                barrier.wait();
                let lease = budget.reserve(general_chunk, Class::General).unwrap();
                let stats = budget.stats();
                assert!(stats.used_bytes <= limits.memory_bytes);
                assert!(stats.cache_bytes <= limits.cache_bytes);
                lease
            }));
        }
        let general_leases: Vec<Lease> = general_handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        let telem = reclaim_budget.telemetry();
        assert!(telem.elastic_reclaims_total >= 1);
        assert!(telem.elastic_reclaimed_bytes_total >= 2 * 1024 * 1024);
        assert!(telem.used_bytes <= reclaim_limits.memory_bytes as u64);
        assert!(telem.cache_bytes <= reclaim_limits.cache_bytes as u64);
        drop(general_leases);
        drop(reclaimer);
        assert_eq!(reclaim_budget.stats().used_bytes, 0);
        assert_eq!(reclaim_budget.stats().cache_bytes, 0);
    }
}
