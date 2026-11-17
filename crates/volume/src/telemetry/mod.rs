//! Constant-space Store-operation counters. Histogram buckets are nanosecond upper bounds.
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
    reads: AtomicU64,
    writes: AtomicU64,
    read_bytes: AtomicU64,
    write_bytes: AtomicU64,
    errors: AtomicU64,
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
            reads: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            read_bytes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            latency: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
    pub(crate) fn observe(&self, write: bool, bytes: u64, elapsed: Duration, failed: bool) {
        let (count, transfer) = if write {
            (&self.writes, &self.write_bytes)
        } else {
            (&self.reads, &self.read_bytes)
        };
        count.fetch_add(1, Ordering::Relaxed);
        transfer.fetch_add(bytes, Ordering::Relaxed);
        if failed {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
        let nanos = elapsed.as_nanos().min(u64::MAX as u128) as u64;
        let bucket = (64 - nanos.saturating_sub(1).leading_zeros() as usize).min(63);
        self.latency[bucket].fetch_add(1, Ordering::Relaxed);
    }
    pub fn counters(&self) -> Counters {
        Counters {
            commit: self.commit.counters(),
            reads: self.reads.load(Ordering::Relaxed),
            writes: self.writes.load(Ordering::Relaxed),
            read_bytes: self.read_bytes.load(Ordering::Relaxed),
            write_bytes: self.write_bytes.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            latency: std::array::from_fn(|i| self.latency[i].load(Ordering::Relaxed)),
        }
    }
}
