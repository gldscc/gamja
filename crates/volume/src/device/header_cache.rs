//! 16-shard, cache-line-padded segment header proof cache for concurrent readers.

use model::CachePadded;
use parking_lot::RwLock;

/// Number of cache-line-padded shards in [`SegmentHeaderCache`].
pub(super) const HEADER_CACHE_SHARDS: usize = 16;

/// Verified `(segment, generation)` proofs retained per shard (`16 * 16 = 256` total).
pub(super) const HEADER_CACHE_SLOTS_PER_SHARD: usize = 16;

#[derive(Clone, Copy)]
struct HeaderShard {
    entries: [(u64, u64); HEADER_CACHE_SLOTS_PER_SHARD],
    next: usize,
}

impl Default for HeaderShard {
    fn default() -> Self {
        Self {
            entries: [(0, 0); HEADER_CACHE_SLOTS_PER_SHARD],
            next: 0,
        }
    }
}

impl HeaderShard {
    #[inline]
    fn contains(&self, segment: u64, generation: u64) -> bool {
        if generation == 0 {
            return false;
        }
        self.entries
            .iter()
            .any(|&(entry_seg, entry_gen)| entry_gen == generation && entry_seg == segment)
    }

    fn insert(&mut self, segment: u64, generation: u64) {
        if generation == 0 {
            return;
        }
        // Reuse overwrites a segment header: never retain its previous generation proof.
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|&&mut (entry_seg, entry_gen)| entry_gen != 0 && entry_seg == segment)
        {
            slot.1 = generation;
            return;
        }
        self.entries[self.next] = (segment, generation);
        self.next = (self.next + 1) % HEADER_CACHE_SLOTS_PER_SHARD;
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Bounded 256-entry, 16-shard cache of verified `(segment, generation)` header proofs.
///
/// Stores zero page bytes and keeps its inline footprint pointer-sized so `ReadDevice` stays
/// within [`crate::budget::VIEW_BYTES`]. Lookups acquire only a shared shard `read()` lock.
pub(in crate::device) struct SegmentHeaderCache {
    shards: Box<[CachePadded<RwLock<HeaderShard>>; HEADER_CACHE_SHARDS]>,
}

impl Default for SegmentHeaderCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SegmentHeaderCache {
    /// Creates an empty 16-shard segment header proof cache.
    pub(in crate::device) fn new() -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| {
                CachePadded::new(RwLock::new(HeaderShard::default()))
            })),
        }
    }

    #[inline]
    fn shard_index(segment: u64) -> usize {
        // Bijective over any aligned 16-segment run while dispersing strided multiples of 16.
        let mixed = segment ^ (segment >> 4) ^ (segment >> 8);
        (mixed as usize) & (HEADER_CACHE_SHARDS - 1)
    }

    /// Returns `true` when `(segment, generation)` has a verified header proof cached.
    ///
    /// Acquires only a shared `read()` lock on the target shard.
    #[inline]
    pub(in crate::device) fn contains(&self, segment: u64, generation: u64) -> bool {
        if generation == 0 {
            return false;
        }
        self.shards[Self::shard_index(segment)]
            .read()
            .contains(segment, generation)
    }

    /// Records a verified `(segment, generation)` proof, overwriting any stale proof for
    /// `segment` and evicting in ring order if the shard is full.
    pub(in crate::device) fn insert(&self, segment: u64, generation: u64) {
        if generation == 0 {
            return;
        }
        self.shards[Self::shard_index(segment)]
            .write()
            .insert(segment, generation);
    }

    /// Resets all 16 shards (called on device restore or replacement transition).
    pub(in crate::device) fn clear(&self) {
        for shard in self.shards.iter() {
            shard.write().clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    };

    #[test]
    fn cache_layout_and_zero_generation_rejected() {
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<HeaderShard>>>(),
            model::CACHE_LINE_ALIGN
        );
        assert_eq!(
            std::mem::size_of::<SegmentHeaderCache>(),
            std::mem::size_of::<usize>()
        );
        let cache = SegmentHeaderCache::new();
        cache.insert(0, 0);
        cache.insert(7, 0);
        assert!(!cache.contains(0, 0));
        assert!(!cache.contains(7, 0));
    }

    #[test]
    fn multi_segment_warm_cache_has_zero_misses() {
        let cache = SegmentHeaderCache::new();
        for seg in 0..200u64 {
            cache.insert(seg, seg + 1);
        }

        let mut misses_128 = 0usize;
        for _ in 0..16 {
            for seg in 0..128u64 {
                if !cache.contains(seg, seg + 1) {
                    misses_128 += 1;
                }
            }
        }
        assert_eq!(misses_128, 0, "128 segments must hit with zero evictions");

        let mut misses_200 = 0usize;
        for _ in 0..8 {
            for seg in 0..200u64 {
                if !cache.contains(seg, seg + 1) {
                    misses_200 += 1;
                }
            }
        }
        assert_eq!(
            misses_200, 0,
            "200 sequential segments must fit in 256 slots"
        );
    }

    #[test]
    fn segment_reuse_invalidates_prior_generation_proof() {
        let cache = SegmentHeaderCache::new();
        cache.insert(5, 1);
        cache.insert(6, 1);
        assert!(cache.contains(5, 1));
        assert!(cache.contains(6, 1));

        cache.insert(5, 2);
        assert!(!cache.contains(5, 1));
        assert!(cache.contains(5, 2));
        assert!(cache.contains(6, 1));

        cache.insert(5, 3);
        assert!(!cache.contains(5, 2));
        assert!(cache.contains(5, 3));
        assert!(cache.contains(6, 1));
    }

    #[test]
    fn shard_ring_eviction_and_clear() {
        let cache = SegmentHeaderCache::new();
        let same_shard: Vec<u64> = (0u64..)
            .filter(|&seg| SegmentHeaderCache::shard_index(seg) == 0)
            .take(HEADER_CACHE_SLOTS_PER_SHARD + 1)
            .collect();

        for &seg in &same_shard[..HEADER_CACHE_SLOTS_PER_SHARD] {
            cache.insert(seg, 10 + seg);
        }
        for &seg in &same_shard[..HEADER_CACHE_SLOTS_PER_SHARD] {
            assert!(cache.contains(seg, 10 + seg));
        }

        // Inserting the 17th segment into shard 0 evicts the oldest entry (same_shard[0]).
        let newest = same_shard[HEADER_CACHE_SLOTS_PER_SHARD];
        cache.insert(newest, 10 + newest);
        assert!(!cache.contains(same_shard[0], 10 + same_shard[0]));
        assert!(cache.contains(newest, 10 + newest));
        for &seg in &same_shard[1..HEADER_CACHE_SLOTS_PER_SHARD] {
            assert!(cache.contains(seg, 10 + seg));
        }

        cache.clear();
        for &seg in &same_shard[1..] {
            assert!(!cache.contains(seg, 10 + seg));
        }
    }

    #[test]
    fn concurrent_readers_writers_and_clear_stress() {
        let cache = Arc::new(SegmentHeaderCache::new());
        for seg in 0..128u64 {
            cache.insert(seg, 1);
        }

        // Phase 1: 16 concurrent reader threads share read locks with 0 misses.
        let barrier = Arc::new(Barrier::new(16));
        let mut readers = Vec::with_capacity(16);
        for _ in 0..16 {
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&barrier);
            readers.push(std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..200 {
                    for seg in 0..128u64 {
                        assert!(cache.contains(seg, 1));
                        assert!(!cache.contains(seg, 2));
                        assert!(!cache.contains(seg, 0));
                    }
                }
            }));
        }
        for handle in readers {
            handle.join().unwrap();
        }

        // Phase 2: concurrent readers, writers updating generations, and periodic clears.
        let stop = Arc::new(AtomicBool::new(false));
        let phase2_barrier = Arc::new(Barrier::new(21));
        let mut workers = Vec::with_capacity(21);

        for writer_id in 0..4u64 {
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&phase2_barrier);
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                for round in 2..=300u64 {
                    for offset in 0..32u64 {
                        let seg = writer_id * 32 + offset;
                        cache.insert(seg, round);
                    }
                }
            }));
        }

        for _ in 0..16 {
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&phase2_barrier);
            let stop = Arc::clone(&stop);
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                while !stop.load(Ordering::Relaxed) {
                    for seg in 0..128u64 {
                        assert!(!cache.contains(seg, 0));
                        assert!(!cache.contains(seg, 9_999));
                        let _ = cache.contains(seg, 300);
                    }
                }
            }));
        }

        {
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&phase2_barrier);
            let stop = Arc::clone(&stop);
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..25 {
                    cache.clear();
                    std::thread::yield_now();
                }
                stop.store(true, Ordering::Release);
            }));
        }

        // First 4 are writers, wait for writers + clearer, then ensure readers finish.
        let clearer = workers.pop().unwrap();
        let reader_handles: Vec<_> = workers.drain(4..).collect();
        for writer in workers {
            writer.join().unwrap();
        }
        clearer.join().unwrap();
        stop.store(true, Ordering::Release);
        for reader in reader_handles {
            reader.join().unwrap();
        }

        // Final invariant check after quiescence: re-insert latest generation and verify old proofs fail.
        for seg in 0..128u64 {
            cache.insert(seg, 301);
        }
        for seg in 0..128u64 {
            assert!(!cache.contains(seg, 1));
            assert!(!cache.contains(seg, 300));
            assert!(cache.contains(seg, 301));
        }
    }
}
