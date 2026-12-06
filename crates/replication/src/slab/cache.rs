//! Sharded bounded `S3-FIFO` slab read cache backed by `volume::Store` memory budget leases
//! with scan-resistant `bypass_cache` support for compaction reads.
#![forbid(unsafe_code)]

use bytes::Bytes;
use contracts::slab::ContentId;
use model::CachePadded;
use parking_lot::RwLock;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
};
use volume::{Store, budget::MemoryLease};

const CACHE_SHARDS: usize = 16;
const CACHE_SHARD_MASK: usize = CACHE_SHARDS - 1;

struct CacheEntry {
    data: Bytes,
    freq: AtomicU8,
    bytes_len: usize,
    _lease: Option<MemoryLease>,
}

#[inline]
fn bump_freq(freq: &AtomicU8) {
    let _ = freq.try_update(Ordering::Relaxed, Ordering::Relaxed, |f| {
        (f < 3).then_some(f + 1)
    });
}

/// Telemetry snapshot for [`SlabS3FifoCache`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlabCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub promotions: u64,
    pub bypassed: u64,
    pub small_entries: usize,
    pub main_entries: usize,
    pub ghost_entries: usize,
    pub used_bytes: usize,
    pub max_bytes: usize,
}

#[derive(Default)]
struct S3FifoShard {
    ghost_cap_entries: usize,
    small_bytes: usize,
    main_bytes: usize,
    small: VecDeque<ContentId>,
    main: VecDeque<ContentId>,
    ghost: VecDeque<ContentId>,
    ghost_set: HashSet<ContentId>,
    entries: HashMap<ContentId, (CacheEntry, QueueKind)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueueKind {
    Small,
    Main,
}

struct SharedCounters {
    max_bytes: usize,
    small_cap_bytes: usize,
    total_used: CachePadded<AtomicUsize>,
    total_small: CachePadded<AtomicUsize>,
    hits: CachePadded<AtomicU64>,
    misses: CachePadded<AtomicU64>,
    promotions: CachePadded<AtomicU64>,
    bypassed: CachePadded<AtomicU64>,
}

/// Scan-resistant 16-shard bounded `S3-FIFO` read cache (`Small` + `Main` + `Ghost`) enforcing
/// strict byte limits and optional `volume::Store::reserve_memory` leases.
pub struct SlabS3FifoCache {
    volume_store: Option<Arc<Store>>,
    counters: SharedCounters,
    shards: [CachePadded<RwLock<S3FifoShard>>; CACHE_SHARDS],
}

#[inline]
fn shard_index(content_id: ContentId) -> usize {
    (content_id.0[0] as usize) & CACHE_SHARD_MASK
}

impl SlabS3FifoCache {
    pub fn new(max_bytes: usize, volume_store: Option<Arc<Store>>) -> Self {
        let small_cap_bytes = if max_bytes == 0 {
            0
        } else {
            (max_bytes / 10).max(max_bytes.min(64 * 1024))
        };
        let ghost_cap_entries = ((max_bytes / 4096) / CACHE_SHARDS).clamp(4, 512);
        Self {
            volume_store,
            counters: SharedCounters {
                max_bytes,
                small_cap_bytes,
                total_used: CachePadded::new(AtomicUsize::new(0)),
                total_small: CachePadded::new(AtomicUsize::new(0)),
                hits: CachePadded::new(AtomicU64::new(0)),
                misses: CachePadded::new(AtomicU64::new(0)),
                promotions: CachePadded::new(AtomicU64::new(0)),
                bypassed: CachePadded::new(AtomicU64::new(0)),
            },
            shards: std::array::from_fn(|_| {
                CachePadded::new(RwLock::new(S3FifoShard {
                    ghost_cap_entries,
                    ..S3FifoShard::default()
                }))
            }),
        }
    }

    pub fn stats(&self) -> SlabCacheStats {
        let mut small_entries = 0usize;
        let mut main_entries = 0usize;
        let mut ghost_entries = 0usize;
        let mut used_bytes = 0usize;
        for shard in &self.shards {
            let g = shard.read();
            small_entries += g.small.len();
            main_entries += g.main.len();
            ghost_entries += g.ghost.len();
            used_bytes = used_bytes.saturating_add(g.small_bytes.saturating_add(g.main_bytes));
        }
        SlabCacheStats {
            hits: self.counters.hits.load(Ordering::Relaxed),
            misses: self.counters.misses.load(Ordering::Relaxed),
            promotions: self.counters.promotions.load(Ordering::Relaxed),
            bypassed: self.counters.bypassed.load(Ordering::Relaxed),
            small_entries,
            main_entries,
            ghost_entries,
            used_bytes,
            max_bytes: self.counters.max_bytes,
        }
    }

    /// Record a non-cache-polluting scan/compaction bypass read.
    pub fn record_bypass(&self) {
        self.counters.bypassed.fetch_add(1, Ordering::Relaxed);
    }

    /// Look up `content_id` in `S3-FIFO`, bumping frequency up to `3` on hit.
    pub fn get(&self, content_id: ContentId) -> Option<Bytes> {
        if self.counters.max_bytes == 0 {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let idx = shard_index(content_id);
        let g = self.shards[idx].read();
        if let Some((entry, _)) = g.entries.get(&content_id) {
            bump_freq(&entry.freq);
            let out = entry.data.clone();
            drop(g);
            self.counters.hits.fetch_add(1, Ordering::Relaxed);
            return Some(out);
        }
        drop(g);
        self.counters.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Admit `data` into `S3-FIFO` (`Main` on `Ghost` hit, otherwise `Small`), evicting
    /// within `max_bytes` and `volume::Store` memory budget.
    pub fn insert(&self, content_id: ContentId, data: Bytes) {
        let len = data.len();
        if len == 0 || self.counters.max_bytes == 0 || len > self.counters.max_bytes {
            return;
        }
        let primary = shard_index(content_id);
        {
            let g = self.shards[primary].read();
            if let Some((existing, _)) = g.entries.get(&content_id) {
                bump_freq(&existing.freq);
                return;
            }
        }

        while self
            .counters
            .total_used
            .load(Ordering::Acquire)
            .saturating_add(len)
            > self.counters.max_bytes
        {
            if !self.evict_one_across_shards(primary) {
                break;
            }
        }

        let lease = if let Some(store) = &self.volume_store {
            loop {
                match store.reserve_memory(len) {
                    Ok(lease) => break Some(lease),
                    Err(_) => {
                        if !self.evict_one_across_shards(primary) {
                            return;
                        }
                    }
                }
            }
        } else {
            None
        };

        let mut g = self.shards[primary].write();
        if let Some((existing, _)) = g.entries.get(&content_id) {
            bump_freq(&existing.freq);
            return;
        }
        let entry = CacheEntry {
            data,
            freq: AtomicU8::new(0),
            bytes_len: len,
            _lease: lease,
        };
        let in_ghost = g.ghost_set.remove(&content_id);
        if in_ghost && let Some(pos) = g.ghost.iter().position(|k| *k == content_id) {
            g.ghost.remove(pos);
        }
        let target_main = in_ghost || len > self.counters.small_cap_bytes;
        if target_main {
            if in_ghost {
                self.counters.promotions.fetch_add(1, Ordering::Relaxed);
            }
            g.main_bytes = g.main_bytes.saturating_add(len);
            g.main.push_back(content_id);
            g.entries.insert(content_id, (entry, QueueKind::Main));
            self.counters.total_used.fetch_add(len, Ordering::AcqRel);
        } else {
            g.small_bytes = g.small_bytes.saturating_add(len);
            g.small.push_back(content_id);
            g.entries.insert(content_id, (entry, QueueKind::Small));
            self.counters.total_small.fetch_add(len, Ordering::AcqRel);
            self.counters.total_used.fetch_add(len, Ordering::AcqRel);
            drop(g);
            while self.counters.total_small.load(Ordering::Acquire) > self.counters.small_cap_bytes
            {
                if !self.evict_small_across_shards(primary) {
                    break;
                }
            }
        }
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            let mut g = shard.write();
            g.small.clear();
            g.main.clear();
            g.ghost.clear();
            g.ghost_set.clear();
            g.entries.clear();
            g.small_bytes = 0;
            g.main_bytes = 0;
        }
        self.counters.total_used.store(0, Ordering::Release);
        self.counters.total_small.store(0, Ordering::Release);
    }

    fn evict_one_across_shards(&self, start: usize) -> bool {
        let small_over =
            self.counters.total_small.load(Ordering::Acquire) > self.counters.small_cap_bytes;
        for offset in 1..=CACHE_SHARDS {
            let idx = (start + offset) & CACHE_SHARD_MASK;
            let mut g = self.shards[idx].write();
            if (small_over || g.main.is_empty()) && Self::evict_small(&mut g, &self.counters, false)
            {
                return true;
            }
            if Self::evict_main(&mut g, &self.counters) {
                return true;
            }
        }
        false
    }

    fn evict_small_across_shards(&self, start: usize) -> bool {
        for offset in 1..=CACHE_SHARDS {
            let idx = (start + offset) & CACHE_SHARD_MASK;
            let mut g = self.shards[idx].write();
            if Self::evict_small(&mut g, &self.counters, true) {
                return true;
            }
        }
        false
    }

    fn evict_small(
        g: &mut S3FifoShard,
        counters: &SharedCounters,
        stop_on_promotion: bool,
    ) -> bool {
        while let Some(key) = g.small.pop_front() {
            let (promote, bytes_len) = match g.entries.get_mut(&key) {
                Some((entry, kind)) if *kind == QueueKind::Small => {
                    let freq = entry.freq.get_mut();
                    let promote = *freq > 0;
                    if promote {
                        *freq = 0;
                        *kind = QueueKind::Main;
                    }
                    (promote, entry.bytes_len)
                }
                _ => continue,
            };
            g.small_bytes = g.small_bytes.saturating_sub(bytes_len);
            counters.total_small.fetch_sub(bytes_len, Ordering::AcqRel);
            if promote {
                g.main_bytes = g.main_bytes.saturating_add(bytes_len);
                g.main.push_back(key);
                counters.promotions.fetch_add(1, Ordering::Relaxed);
                let main_cap = counters.max_bytes.saturating_sub(counters.small_cap_bytes);
                if g.main_bytes > main_cap {
                    let _ = Self::evict_main(g, counters);
                }
                if stop_on_promotion {
                    return true;
                }
            } else {
                let _ = g.entries.remove(&key);
                counters.total_used.fetch_sub(bytes_len, Ordering::AcqRel);
                Self::push_ghost(g, key);
                return true;
            }
        }
        false
    }

    fn evict_main(g: &mut S3FifoShard, counters: &SharedCounters) -> bool {
        let max_spins = g.main.len().saturating_mul(4).max(1);
        for _ in 0..max_spins {
            let Some(key) = g.main.pop_front() else {
                return false;
            };
            let Some((entry, kind)) = g.entries.get_mut(&key) else {
                continue;
            };
            if *kind != QueueKind::Main {
                continue;
            }
            let freq = entry.freq.get_mut();
            if *freq > 0 {
                *freq -= 1;
                g.main.push_back(key);
            } else {
                let bytes_len = entry.bytes_len;
                let _ = g.entries.remove(&key);
                g.main_bytes = g.main_bytes.saturating_sub(bytes_len);
                counters.total_used.fetch_sub(bytes_len, Ordering::AcqRel);
                return true;
            }
        }
        false
    }

    fn push_ghost(g: &mut S3FifoShard, key: ContentId) {
        if g.ghost_set.contains(&key) {
            return;
        }
        while g.ghost.len() >= g.ghost_cap_entries
            && let Some(old) = g.ghost.pop_front()
        {
            g.ghost_set.remove(&old);
        }
        g.ghost.push_back(key);
        g.ghost_set.insert(key);
    }
}
