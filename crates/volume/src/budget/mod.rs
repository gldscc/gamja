//! Requested-memory accounting, system-aware elastic budget sizing, and pressure reclaim.
//! Includes leased results and cache pages still pinned after eviction.
//! These counters are not an allocator or a process RSS limit.

mod system;

use std::sync::{Arc, Mutex, Weak};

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
    usage: Mutex<Stats>,
    reclaimers: Mutex<Vec<Weak<dyn Reclaimer>>>,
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
                usage: Mutex::new(Stats::default()),
                reclaimers: Mutex::new(Vec::new()),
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
        *self
            .state
            .usage
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub fn reserve(&self, bytes: usize, class: Class) -> Result<Lease> {
        let mut round = 0usize;
        let mut reclaim_stalled = false;
        loop {
            let deficit = {
                let mut usage = self
                    .state
                    .usage
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                let total = usage.used_bytes.checked_add(bytes).ok_or_else(exhausted)?;
                let cache = if class == Class::Cache {
                    usage.cache_bytes.checked_add(bytes).ok_or_else(exhausted)?
                } else {
                    usage.cache_bytes
                };
                if total <= self.state.limits.memory_bytes && cache <= self.state.limits.cache_bytes
                {
                    usage.used_bytes = total;
                    usage.cache_bytes = cache;
                    usage.peak_bytes = usage.peak_bytes.max(total);
                    return Ok(Lease {
                        state: self.state.clone(),
                        bytes,
                        class,
                    });
                }

                let non_cache_used = usage.used_bytes.saturating_sub(usage.cache_bytes);
                let can_reclaim = class == Class::General
                    && !reclaim_stalled
                    && round < MAX_RECLAIM_ROUNDS
                    && usage.cache_bytes > 0
                    && non_cache_used
                        .checked_add(bytes)
                        .is_some_and(|needed| needed <= self.state.limits.memory_bytes);

                if !can_reclaim {
                    let available = self
                        .state
                        .limits
                        .memory_bytes
                        .saturating_sub(usage.used_bytes);
                    drop(usage);
                    if class == Class::General
                        && model::io::trace::enabled()
                        && let Some(trace) = model::io::trace::current()
                    {
                        trace.record_memory_denial(bytes, available);
                    }
                    return Err(exhausted());
                }

                total.saturating_sub(self.state.limits.memory_bytes)
            };
            // `usage` lock is dropped before acquiring `reclaimers` or invoking cache reclaim.
            if self.reclaim_cache(deficit) == 0 {
                reclaim_stalled = true;
            }
            round += 1;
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
            let mut usage = self
                .state
                .usage
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            usage.used_bytes -= difference;
            if self.class == Class::Cache {
                usage.cache_bytes -= difference;
            }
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
}

#[forbid(unsafe_code)]
impl Drop for MemoryLease {
    fn drop(&mut self) {
        let mut usage = self
            .state
            .usage
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        usage.used_bytes -= self.bytes;
        if self.class == Class::Cache {
            usage.cache_bytes -= self.bytes;
        }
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
    fn leases_include_evicted_pins_and_merged_results() {
        let budget = Budget::new(Limits::default()).unwrap();
        let page = Arc::new(budget.reserve(4096, Class::Cache).unwrap());
        let pinned = page.clone();
        drop(page);
        assert_eq!(budget.stats().used_bytes, 4096);
        drop(pinned);
        assert_eq!(budget.stats().used_bytes, 0);
        let mut first = budget.reserve(100, Class::General).unwrap();
        first.merge(budget.reserve(200, Class::General).unwrap());
        assert_eq!(budget.stats().used_bytes, 300);
        first.resize(120).unwrap();
        assert_eq!(budget.stats().used_bytes, 120);
        drop(first);
        assert_eq!(budget.stats().used_bytes, 0);
        assert!(
            budget
                .reserve(budget.limits().cache_bytes + 1, Class::Cache)
                .is_err()
        );
        assert_eq!(budget.stats().used_bytes, 0);
    }

    #[test]
    fn for_memory_budget_scales_validly_from_minimum_to_multi_gib() {
        assert!(Limits::for_memory_budget(Limits::min_memory_bytes() - 1).is_err());

        for budget in [
            Limits::min_memory_bytes(),
            8 * 1024 * 1024,
            16 * 1024 * 1024,
            MIN_AUTO_MEMORY_BYTES,
            32 * 1024 * 1024,
            64 * 1024 * 1024,
            256 * 1024 * 1024,
            1024 * 1024 * 1024,
            2 * 1024 * 1024 * 1024,
            16 * 1024 * 1024 * 1024,
        ] {
            let limits = Limits::for_memory_budget(budget).unwrap();
            limits.validate().unwrap();
            assert_eq!(limits.memory_bytes, budget);
            assert_eq!(limits.cache_bytes % PAGE_BYTES, 0);
            assert!(limits.cache_bytes <= limits.memory_bytes);
            assert!(limits.max_result_bytes <= limits.memory_bytes);
        }

        // Verify exact 20 MiB auto-floor geometry (~12 MiB cache).
        let floor = Limits::for_memory_budget(MIN_AUTO_MEMORY_BYTES).unwrap();
        assert_eq!(floor.memory_bytes, 20 * 1024 * 1024);
        assert_eq!(floor.cache_bytes, 12 * 1024 * 1024);

        // Verify deterministic default matches 32 MiB proportional scaling.
        let default = Limits::default();
        assert_eq!(
            default,
            Limits::for_memory_budget(32 * 1024 * 1024).unwrap()
        );
        assert_eq!(default.max_write_operations, 512);
        assert_eq!(default.max_write_bytes, 4 * 1024 * 1024);
        assert_eq!(default.max_transfer_bytes, 1024 * 1024);
        assert_eq!(default.max_read_views, 16);
        assert_eq!(default.max_write_waiters, 16);
        assert_eq!(default.max_result_bytes, 16 * 1024 * 1024);
    }

    #[test]
    fn elastic_reclaimer_frees_cache_for_general_and_prunes_dead_refs() {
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
                // Drop leases strictly outside the reclaimer lock.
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

        // Fill cache with 4 MiB of 64 KiB leases.
        for _ in 0..64 {
            reclaimer
                .leases
                .lock()
                .unwrap()
                .push(budget.reserve(64 * 1024, Class::Cache).unwrap());
        }
        assert_eq!(budget.stats().cache_bytes, 4 * 1024 * 1024);

        // Request 6 MiB of General memory (exceeds remaining 4 MiB without reclaim).
        let general = budget.reserve(6 * 1024 * 1024, Class::General).unwrap();
        assert_eq!(budget.stats().used_bytes, 8 * 1024 * 1024);
        assert_eq!(budget.stats().cache_bytes, 2 * 1024 * 1024);
        assert!(budget.stats().peak_bytes <= limits.memory_bytes);
        drop(general);

        // Dropping the reclaimer allows lazy Weak pruning on the next reclaim attempt.
        drop(reclaimer);
        let fill = budget.reserve(limits.memory_bytes, Class::General).unwrap();
        assert!(budget.reserve(1, Class::General).is_err());
        drop(fill);
        let dead = Arc::new(MockReclaimer {
            leases: Mutex::new(Vec::new()),
        });
        budget.register_reclaimer(Arc::downgrade(&dead) as Weak<dyn Reclaimer>);
        assert_eq!(budget.state.reclaimers.lock().unwrap().len(), 1);
    }
}
