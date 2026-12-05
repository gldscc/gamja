//! Constant-space Store-operation counters. Histogram buckets are nanosecond upper bounds.
use model::ShardedCounter;
use std::{
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
mod commit;
pub use commit::{CommitCounters, IoCounters, TimingCounters};
pub(crate) use commit::{CommitMetrics, Stage};
pub struct Metrics {
    pub(crate) commit: Arc<CommitMetrics>,
    reads: ShardedCounter,
    writes: ShardedCounter,
    read_bytes: ShardedCounter,
    write_bytes: ShardedCounter,
    errors: ShardedCounter,
    latency: [AtomicU64; 64],
}
impl Default for Metrics {
    fn default() -> Self {
        Self::with_commit(Arc::new(CommitMetrics::default()))
    }
}
#[derive(Clone, Debug)]
pub struct Counters {
    pub commit: CommitCounters,
    pub reads: u64,
    pub writes: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub errors: u64,
    pub latency: [u64; 64],
}
impl Metrics {
    pub(crate) fn with_commit(commit: Arc<CommitMetrics>) -> Self {
        Self {
            commit,
            reads: ShardedCounter::new(),
            writes: ShardedCounter::new(),
            read_bytes: ShardedCounter::new(),
            write_bytes: ShardedCounter::new(),
            errors: ShardedCounter::new(),
            latency: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
    pub(crate) fn observe(&self, write: bool, bytes: u64, elapsed: Duration, failed: bool) {
        self.observe_optional(write, bytes, Some(elapsed), failed);
    }

    pub(crate) fn observe_optional(
        &self,
        write: bool,
        bytes: u64,
        elapsed: Option<Duration>,
        failed: bool,
    ) {
        let (count, transfer) = if write {
            (&self.writes, &self.write_bytes)
        } else {
            (&self.reads, &self.read_bytes)
        };
        count.inc();
        transfer.add(bytes);
        if failed {
            self.errors.inc();
        }
        if let Some(elapsed) = elapsed {
            let nanos = elapsed.as_nanos().min(u64::MAX as u128) as u64;
            let bucket = (64 - nanos.saturating_sub(1).leading_zeros() as usize).min(63);
            self.latency[bucket].fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn counters(&self) -> Counters {
        Counters {
            commit: self.commit.counters(),
            reads: self.reads.get(),
            writes: self.writes.get(),
            read_bytes: self.read_bytes.get(),
            write_bytes: self.write_bytes.get(),
            errors: self.errors.get(),
            latency: std::array::from_fn(|i| self.latency[i].load(Ordering::Relaxed)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharded_metrics_aggregate_across_threads() {
        const THREADS: u64 = 16;
        const ITERS: u64 = 200;

        let metrics = Metrics::default();
        std::thread::scope(|scope| {
            for tid in 0..THREADS {
                let metrics = &metrics;
                scope.spawn(move || {
                    for i in 0..ITERS {
                        let is_write = (i + tid) % 2 == 0;
                        let failed = i % 10 == 0;
                        let bytes = if is_write { 4096 } else { 1024 };
                        metrics.observe(is_write, bytes, Duration::from_nanos(100 + i), failed);
                    }
                });
            }
        });

        let snap = metrics.counters();
        let expected_ops = THREADS * ITERS;
        assert_eq!(snap.reads + snap.writes, expected_ops);
        assert_eq!(snap.reads, expected_ops / 2);
        assert_eq!(snap.writes, expected_ops / 2);
        assert_eq!(snap.read_bytes, (expected_ops / 2) * 1024);
        assert_eq!(snap.write_bytes, (expected_ops / 2) * 4096);
        assert_eq!(snap.errors, THREADS * (ITERS / 10));
        assert_eq!(snap.latency.iter().sum::<u64>(), expected_ops);
    }
}
