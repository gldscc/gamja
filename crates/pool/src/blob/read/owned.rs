//! Two bounded chunk loans share one read reservation and snapshot until the final frame clone.
use super::*;
use bytes::Bytes;
use model::CachePadded;
use parking_lot::{Condvar, Mutex};
use std::sync::{Arc, atomic::AtomicUsize};

const LOANS: usize = 2;
const MAX: usize = model::cdc::MAX_BYTES;
const LOAN_BYTES: usize = LOANS * MAX;
const _: () = assert!(LOAN_BYTES + MAX <= READ_BYTES);

pub(super) struct Scope {
    available_credits: CachePadded<AtomicUsize>,
    waiters: CachePadded<AtomicUsize>,
    wait_lock: CachePadded<Mutex<()>>,
    available: Condvar,
    memory: MemoryLease,
    snapshot: Snapshot,
    counters: Arc<FrameCounters>,
}
impl Scope {
    pub fn new(memory: MemoryLease, snapshot: Snapshot, counters: Arc<FrameCounters>) -> Arc<Self> {
        debug_assert!(memory.bytes() >= LOAN_BYTES + MAX);
        Arc::new(Self {
            available_credits: CachePadded::new(AtomicUsize::new(LOANS)),
            waiters: CachePadded::new(AtomicUsize::new(0)),
            wait_lock: CachePadded::new(Mutex::new(())),
            available: Condvar::new(),
            memory,
            snapshot,
            counters,
        })
    }
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }
    pub fn prefetch_bytes(&self) -> usize {
        // Prior batches may still have two retained chunk owners when the next batch is fetched.
        self.memory.bytes() - LOAN_BYTES
    }
    pub fn reserve_prefetch_overflow(
        &self,
        first_extent_bytes: usize,
    ) -> Result<Option<MemoryLease>> {
        // Only a cold delta base can make a single extent exceed the frame prefetch budget.
        // Hold the supplemental lease through decoding. The result fits in the regular scope.
        first_extent_bytes
            .checked_sub(self.prefetch_bytes())
            .filter(|&bytes| bytes > 0)
            .map(|bytes| self.snapshot.reserve_memory(bytes))
            .transpose()
    }
    pub fn acquire(self: &Arc<Self>) -> Loan {
        loop {
            let current = self.available_credits.load(Ordering::Acquire);
            if current > 0 {
                if self
                    .available_credits
                    .compare_exchange_weak(
                        current,
                        current - 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    break;
                }
                continue;
            }
            let mut wait_guard = self.wait_lock.lock();
            self.waiters.fetch_add(1, Ordering::SeqCst);
            if self.available_credits.load(Ordering::SeqCst) == 0 {
                self.available.wait(&mut wait_guard);
            }
            self.waiters.fetch_sub(1, Ordering::SeqCst);
        }
        let live = self.counters.live.fetch_add(1, Ordering::Relaxed) + 1;
        self.counters.peak.observe(live as u64);
        Loan {
            scope: self.clone(),
        }
    }
}
pub(super) struct Producer(pub Arc<Scope>);
impl Drop for Producer {
    fn drop(&mut self) {
        let _ = &self.0;
    }
}
pub(super) struct Loan {
    scope: Arc<Scope>,
}
impl Drop for Loan {
    fn drop(&mut self) {
        self.scope.counters.live.fetch_sub(1, Ordering::Relaxed);
        self.scope.available_credits.fetch_add(1, Ordering::SeqCst);
        if self.scope.waiters.load(Ordering::SeqCst) > 0 {
            let _wait = self.scope.wait_lock.lock();
            self.scope.available.notify_one();
        }
    }
}
struct TrackedSlabChunk {
    bytes: Bytes,
    _loan: Loan,
}

impl AsRef<[u8]> for TrackedSlabChunk {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

pub(super) fn wrap_slab(bytes: Bytes, loan: Loan) -> Bytes {
    Bytes::from_owner(TrackedSlabChunk { bytes, _loan: loan })
}
