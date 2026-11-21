//! Requested-memory accounting, including leased results and cache pages still pinned after eviction.
//! These counters are not an allocator or a process RSS limit.

use std::sync::{Arc, Mutex};

use crate::{Error, Result};
pub(crate) const VIEW_BYTES: usize = 16 * 1024;
pub(crate) const BACKEND_WORKING_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone)]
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

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory_bytes: 32 * 1024 * 1024,
            cache_bytes: 2 * 1024 * 1024,
            max_read_views: 16,
            max_write_waiters: 16,
            max_write_operations: 512,
            max_write_bytes: 4 * 1024 * 1024,
            max_result_bytes: 16 * 1024 * 1024,
            max_transfer_bytes: 1024 * 1024,
        }
    }
}

impl Limits {
    pub fn write_limit(&self) -> WriteCost {
        WriteCost {
            operations: self.max_write_operations,
            bytes: self.max_write_bytes,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.memory_bytes
            < crate::tree::WORKING_BYTES
                + VIEW_BYTES
                + BACKEND_WORKING_BYTES
                + crate::tree::MAX_VALUE_BYTES
                + 128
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
}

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
            }),
        })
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
        if total > self.state.limits.memory_bytes || cache > self.state.limits.cache_bytes {
            let available = self.state.limits.memory_bytes - usage.used_bytes;
            drop(usage);
            if class == Class::General
                && model::io::trace::enabled()
                && let Some(trace) = model::io::trace::current()
            {
                trace.record_memory_denial(bytes, available);
            }
            return Err(exhausted());
        }
        usage.used_bytes = total;
        usage.cache_bytes = cache;
        usage.peak_bytes = usage.peak_bytes.max(total);
        Ok(Lease {
            state: self.state.clone(),
            bytes,
            class,
        })
    }
}

pub struct MemoryLease {
    state: Arc<State>,
    bytes: usize,
    class: Class,
}
pub(crate) type Lease = MemoryLease;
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
pub(crate) fn exhausted() -> Error {
    Error::ResourceExhausted("raw store memory budget exhausted".to_owned())
}

#[cfg(test)]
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
}
