//! Fixed cumulative commit diagnostics, not per-request traces or independent latency samples.
use crate::Result;
use model::AtomicPeak;
use model::histogram::latency_bucket_index;
use std::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimingCounters {
    pub count: u64,
    pub errors: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    /// ceil(log2(ns)) buckets: 0 includes 0..=1ns; 63 includes overflow above 2^62ns.
    pub histogram: [u64; 64],
}
impl Default for TimingCounters {
    fn default() -> Self {
        Self {
            count: 0,
            errors: 0,
            total_ns: 0,
            max_ns: 0,
            histogram: [0; 64],
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IoCounters {
    /// Group positional-write wrapper calls, not kernel syscall counts on short write/EINTR.
    pub write_calls: u64,
    pub write_requested_bytes: u64,
    /// Bytes from fully successful wrappers; partial progress on error is not known here.
    pub write_completed_bytes: u64,
    pub write_errors: u64,
    /// Actual sync_data/sync_all API calls; no invented flush-byte count.
    pub flush_calls: u64,
    pub flush_errors: u64,
    pub data_flush_calls: u64,
    pub all_flush_calls: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommitCounters {
    pub writer_admission: TimingCounters,
    pub group_mutex_wait: TimingCounters,
    pub overlay_apply: TimingCounters,
    pub pending_write: TimingCounters,
    pub payload_flush: TimingCounters,
    pub root_publish: TimingCounters,
    pub witness_a: TimingCounters,
    pub witness_b: TimingCounters,
    pub device_commit: TimingCounters,
    pub transaction_commit: TimingCounters,
    pub io: IoCounters,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Stage {
    WriterAdmission,
    GroupMutexWait,
    OverlayApply,
    PendingWrite,
    PayloadFlush,
    RootPublish,
    WitnessA,
    WitnessB,
    DeviceCommit,
    TransactionCommit,
}

struct Timing {
    count: AtomicU64,
    errors: AtomicU64,
    total_ns: AtomicU64,
    max_ns: AtomicPeak,
    histogram: [AtomicU64; 64],
}
impl Default for Timing {
    fn default() -> Self {
        Self {
            count: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            total_ns: AtomicU64::new(0),
            max_ns: AtomicPeak::new(0),
            histogram: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}
impl Timing {
    fn observe(&self, elapsed: Duration, failed: bool) {
        let ns = elapsed.as_nanos().min(u64::MAX as u128) as u64;
        let bucket = latency_bucket_index(ns);
        self.count.fetch_add(1, Relaxed);
        if failed {
            self.errors.fetch_add(1, Relaxed);
        }
        self.total_ns.fetch_add(ns, Relaxed);
        self.max_ns.observe(ns);
        self.histogram[bucket].fetch_add(1, Relaxed);
    }
    fn counters(&self) -> TimingCounters {
        TimingCounters {
            count: self.count.load(Relaxed),
            errors: self.errors.load(Relaxed),
            total_ns: self.total_ns.load(Relaxed),
            max_ns: self.max_ns.load(),
            histogram: std::array::from_fn(|i| self.histogram[i].load(Relaxed)),
        }
    }
}

#[derive(Default)]
pub(crate) struct CommitMetrics {
    stages: [Timing; 10],
    io: [AtomicU64; 8],
}
impl CommitMetrics {
    pub(crate) fn observe(&self, stage: Stage, elapsed: Duration, failed: bool) {
        self.stages[stage as usize].observe(elapsed, failed);
    }
    pub(crate) fn measure<T>(
        &self,
        stage: Stage,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let started = Instant::now();
        let result = operation();
        self.observe(stage, started.elapsed(), result.is_err());
        result
    }
    pub(crate) fn write(&self, bytes: usize, failed: bool) {
        self.io[0].fetch_add(1, Relaxed);
        self.io[1].fetch_add(bytes as u64, Relaxed);
        if failed {
            self.io[3].fetch_add(1, Relaxed);
        } else {
            self.io[2].fetch_add(bytes as u64, Relaxed);
        }
    }
    pub(crate) fn flush(&self, data_only: bool, failed: bool) {
        self.io[4].fetch_add(1, Relaxed);
        if failed {
            self.io[5].fetch_add(1, Relaxed);
        }
        self.io[if data_only { 6 } else { 7 }].fetch_add(1, Relaxed);
    }
    pub(crate) fn counters(&self) -> CommitCounters {
        CommitCounters {
            writer_admission: self.stages[0].counters(),
            group_mutex_wait: self.stages[1].counters(),
            overlay_apply: self.stages[2].counters(),
            pending_write: self.stages[3].counters(),
            payload_flush: self.stages[4].counters(),
            root_publish: self.stages[5].counters(),
            witness_a: self.stages[6].counters(),
            witness_b: self.stages[7].counters(),
            device_commit: self.stages[8].counters(),
            transaction_commit: self.stages[9].counters(),
            io: IoCounters {
                write_calls: self.io[0].load(Relaxed),
                write_requested_bytes: self.io[1].load(Relaxed),
                write_completed_bytes: self.io[2].load(Relaxed),
                write_errors: self.io[3].load(Relaxed),
                flush_calls: self.io[4].load(Relaxed),
                flush_errors: self.io[5].load(Relaxed),
                data_flush_calls: self.io[6].load(Relaxed),
                all_flush_calls: self.io[7].load(Relaxed),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_buckets_totals_and_io_do_not_invent_flush_bytes() {
        let metrics = CommitMetrics::default();
        for ns in [0, 1, 2, 3, u64::MAX] {
            metrics.observe(Stage::RootPublish, Duration::from_nanos(ns), ns == 3);
        }
        metrics.write(4096, false);
        metrics.write(777, true);
        metrics.flush(true, false);
        metrics.flush(false, true);
        let counters = metrics.counters();
        assert_eq!(counters.root_publish.count, 5);
        assert_eq!(counters.root_publish.errors, 1);
        assert_eq!(counters.root_publish.total_ns, 5); // Explicit wrapping cumulative counters.
        assert_eq!(counters.root_publish.max_ns, u64::MAX);
        assert_eq!(counters.root_publish.histogram[0], 2);
        assert_eq!(counters.root_publish.histogram[1], 1);
        assert_eq!(counters.root_publish.histogram[2], 1);
        assert_eq!(counters.root_publish.histogram[63], 1);
        assert_eq!(counters.io.write_calls, 2);
        assert_eq!(counters.io.write_requested_bytes, 4873);
        assert_eq!(counters.io.write_completed_bytes, 4096);
        assert_eq!(counters.io.write_errors, 1);
        assert_eq!(counters.io.flush_calls, 2);
        assert_eq!(counters.io.data_flush_calls, 1);
        assert_eq!(counters.io.all_flush_calls, 1);
        assert_eq!(counters.io.flush_errors, 1);
        assert_eq!(std::mem::size_of::<CommitMetrics>(), 5504);
    }

    #[test]
    fn atomic_peak_max_ns_concurrent_observations() {
        const THREADS: u64 = 16;
        const ITERS: u64 = 1_000;

        let metrics = CommitMetrics::default();
        std::thread::scope(|scope| {
            for tid in 0..THREADS {
                let metrics = &metrics;
                scope.spawn(move || {
                    for step in 0..ITERS {
                        let ns = if step % 25 == 0 {
                            (tid + 1) * 10_000 + step
                        } else {
                            step % 500
                        };
                        metrics.observe(Stage::PayloadFlush, Duration::from_nanos(ns), false);
                    }
                });
            }
        });

        let counters = metrics.counters();
        assert_eq!(counters.payload_flush.count, THREADS * ITERS);
        assert_eq!(
            counters.payload_flush.max_ns,
            THREADS * 10_000 + (ITERS - 25)
        );
    }
}
