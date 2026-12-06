//! Two bounded chunk loans share one read reservation and snapshot until the final frame clone.
use super::*;
use bytes::Bytes;
use model::CachePadded;
use parking_lot::{Condvar, Mutex};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU16, AtomicUsize},
};

const LOANS: usize = 2;
const FREE_SHARDS: usize = 16;
const FREE_SHARD_MASK: usize = FREE_SHARDS - 1;
const MAX: usize = model::cdc::MAX_BYTES;
const _: () = assert!((LOANS + 1) * MAX < READ_BYTES);

static NEXT_FREE_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static FREE_SHARD: usize = NEXT_FREE_SHARD.fetch_add(1, Ordering::Relaxed) & FREE_SHARD_MASK;
}

#[inline]
fn current_free_shard() -> usize {
    FREE_SHARD.try_with(|&idx| idx).unwrap_or(0)
}

pub(super) struct Scope {
    free_shards: [CachePadded<Mutex<Vec<Vec<u8>>>>; FREE_SHARDS],
    free_mask: CachePadded<AtomicU16>,
    available_credits: CachePadded<AtomicUsize>,
    waiters: CachePadded<AtomicUsize>,
    closed: CachePadded<AtomicBool>,
    wait_lock: CachePadded<Mutex<()>>,
    available: Condvar,
    _memory: MemoryLease,
    snapshot: Snapshot,
    counters: Arc<FrameCounters>,
}
impl Scope {
    pub fn new(memory: MemoryLease, snapshot: Snapshot, counters: Arc<FrameCounters>) -> Arc<Self> {
        Arc::new(Self {
            free_shards: std::array::from_fn(|_| CachePadded::new(Mutex::new(Vec::new()))),
            free_mask: CachePadded::new(AtomicU16::new(0)),
            available_credits: CachePadded::new(AtomicUsize::new(LOANS)),
            waiters: CachePadded::new(AtomicUsize::new(0)),
            closed: CachePadded::new(AtomicBool::new(false)),
            wait_lock: CachePadded::new(Mutex::new(())),
            available: Condvar::new(),
            _memory: memory,
            snapshot,
            counters,
        })
    }
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }
    fn pop_free_buffer(&self) -> Option<Vec<u8>> {
        let start = current_free_shard();
        loop {
            let mask = self.free_mask.load(Ordering::Acquire);
            if mask == 0 {
                return None;
            }
            let offset = mask.rotate_right(start as u32).trailing_zeros() as usize;
            let idx = (start + offset) & FREE_SHARD_MASK;
            let mut shard = self.free_shards[idx].lock();
            if let Some(bytes) = shard.pop() {
                if shard.is_empty() {
                    self.free_mask.fetch_and(!(1u16 << idx), Ordering::AcqRel);
                }
                return Some(bytes);
            }
            self.free_mask.fetch_and(!(1u16 << idx), Ordering::AcqRel);
        }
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
        let bytes = self.pop_free_buffer().unwrap_or_default();
        let live = self.counters.live.fetch_add(1, Ordering::Relaxed) + 1;
        self.counters.peak.observe(live as u64);
        Loan {
            bytes,
            scope: self.clone(),
        }
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        for (idx, shard) in self.free_shards.iter().enumerate() {
            let mut guard = shard.lock();
            guard.clear();
            self.free_mask.fetch_and(!(1u16 << idx), Ordering::Release);
        }
    }
}
pub(super) struct Producer(pub Arc<Scope>);
impl Drop for Producer {
    fn drop(&mut self) {
        self.0.close();
    }
}
pub(super) struct Loan {
    bytes: Vec<u8>,
    scope: Arc<Scope>,
}
impl AsRef<[u8]> for Loan {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
impl Drop for Loan {
    fn drop(&mut self) {
        let bytes = std::mem::take(&mut self.bytes);
        if !self.scope.closed.load(Ordering::Acquire) {
            let idx = current_free_shard();
            let mut shard = self.scope.free_shards[idx].lock();
            if !self.scope.closed.load(Ordering::Acquire) {
                shard.push(bytes);
                self.scope
                    .free_mask
                    .fetch_or(1u16 << idx, Ordering::Release);
            } else {
                drop(shard);
                drop(bytes);
            }
        } else {
            drop(bytes);
        }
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
