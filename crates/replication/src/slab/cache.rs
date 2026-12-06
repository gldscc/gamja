//! Bounded `S3-FIFO` slab read cache backed by `volume::Store` memory budget leases
//! with scan-resistant `bypass_cache` support for compaction reads.
#![forbid(unsafe_code)]

use bytes::Bytes;
use contracts::slab::ContentId;
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
};
use volume::{Store, budget::MemoryLease};

struct CacheEntry {
    data: Bytes,
    freq: u8,
    bytes_len: usize,
    _lease: Option<MemoryLease>,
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
struct S3FifoInner {
    max_bytes: usize,
    small_cap_bytes: usize,
    ghost_cap_entries: usize,
    small_bytes: usize,
    main_bytes: usize,
    small: VecDeque<ContentId>,
    main: VecDeque<ContentId>,
    ghost: VecDeque<ContentId>,
    ghost_set: HashSet<ContentId>,
    entries: HashMap<ContentId, (CacheEntry, QueueKind)>,
    hits: u64,
    misses: u64,
    promotions: u64,
    bypassed: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueueKind {
    Small,
    Main,
}

/// Scan-resistant bounded `S3-FIFO` read cache (`Small` + `Main` + `Ghost`) enforcing
/// strict byte limits and optional `volume::Store::reserve_memory` leases.
pub struct SlabS3FifoCache {
    volume_store: Option<Arc<Store>>,
    inner: Mutex<S3FifoInner>,
}

impl SlabS3FifoCache {
    pub fn new(max_bytes: usize, volume_store: Option<Arc<Store>>) -> Self {
        let small_cap_bytes = if max_bytes == 0 {
            0
        } else {
            (max_bytes / 10).max(max_bytes.min(64 * 1024))
        };
        let ghost_cap_entries = (max_bytes / 4096).clamp(16, 8192);
        Self {
            volume_store,
            inner: Mutex::new(S3FifoInner {
                max_bytes,
                small_cap_bytes,
                ghost_cap_entries,
                ..S3FifoInner::default()
            }),
        }
    }

    pub fn stats(&self) -> SlabCacheStats {
        let g = self.inner.lock();
        SlabCacheStats {
            hits: g.hits,
            misses: g.misses,
            promotions: g.promotions,
            bypassed: g.bypassed,
            small_entries: g.small.len(),
            main_entries: g.main.len(),
            ghost_entries: g.ghost.len(),
            used_bytes: g.small_bytes.saturating_add(g.main_bytes),
            max_bytes: g.max_bytes,
        }
    }

    /// Record a non-cache-polluting scan/compaction bypass read.
    pub fn record_bypass(&self) {
        let mut g = self.inner.lock();
        g.bypassed = g.bypassed.saturating_add(1);
    }

    /// Look up `content_id` in `S3-FIFO`, bumping frequency up to `3` on hit.
    pub fn get(&self, content_id: ContentId) -> Option<Bytes> {
        let mut g = self.inner.lock();
        if let Some((entry, _)) = g.entries.get_mut(&content_id) {
            entry.freq = entry.freq.saturating_add(1).min(3);
            let out = entry.data.clone();
            g.hits = g.hits.saturating_add(1);
            return Some(out);
        }
        g.misses = g.misses.saturating_add(1);
        None
    }

    /// Admit `data` into `S3-FIFO` (`Main` on `Ghost` hit, otherwise `Small`), evicting
    /// within `max_bytes` and `volume::Store` memory budget.
    pub fn insert(&self, content_id: ContentId, data: Bytes) {
        let len = data.len();
        if len == 0 {
            return;
        }
        let mut g = self.inner.lock();
        if g.max_bytes == 0 || len > g.max_bytes {
            return;
        }
        if let Some((existing, _)) = g.entries.get_mut(&content_id) {
            existing.freq = existing.freq.saturating_add(1).min(3);
            return;
        }

        while g
            .small_bytes
            .saturating_add(g.main_bytes)
            .saturating_add(len)
            > g.max_bytes
        {
            if !Self::evict_one(&mut g) {
                break;
            }
        }

        let lease = if let Some(store) = &self.volume_store {
            loop {
                match store.reserve_memory(len) {
                    Ok(lease) => break Some(lease),
                    Err(_) => {
                        if !Self::evict_one(&mut g) {
                            return;
                        }
                    }
                }
            }
        } else {
            None
        };

        let entry = CacheEntry {
            data,
            freq: 0,
            bytes_len: len,
            _lease: lease,
        };

        let in_ghost = g.ghost_set.remove(&content_id);
        let target_main = in_ghost || len > g.small_cap_bytes;
        if target_main {
            if in_ghost {
                g.promotions = g.promotions.saturating_add(1);
            }
            g.main_bytes = g.main_bytes.saturating_add(len);
            g.main.push_back(content_id);
            g.entries.insert(content_id, (entry, QueueKind::Main));
        } else {
            g.small_bytes = g.small_bytes.saturating_add(len);
            g.small.push_back(content_id);
            g.entries.insert(content_id, (entry, QueueKind::Small));
            while g.small_bytes > g.small_cap_bytes {
                if !Self::evict_small(&mut g) {
                    break;
                }
            }
        }
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock();
        g.small.clear();
        g.main.clear();
        g.ghost.clear();
        g.ghost_set.clear();
        g.entries.clear();
        g.small_bytes = 0;
        g.main_bytes = 0;
    }

    fn evict_one(g: &mut S3FifoInner) -> bool {
        if (g.small_bytes > g.small_cap_bytes || g.main.is_empty()) && Self::evict_small(g) {
            return true;
        }
        Self::evict_main(g)
    }

    fn evict_small(g: &mut S3FifoInner) -> bool {
        while let Some(key) = g.small.pop_front() {
            let Some((mut entry, kind)) = g.entries.remove(&key) else {
                continue;
            };
            if kind != QueueKind::Small {
                g.entries.insert(key, (entry, kind));
                continue;
            }
            g.small_bytes = g.small_bytes.saturating_sub(entry.bytes_len);
            if entry.freq > 0 {
                entry.freq = 0;
                g.main_bytes = g.main_bytes.saturating_add(entry.bytes_len);
                g.main.push_back(key);
                g.entries.insert(key, (entry, QueueKind::Main));
                g.promotions = g.promotions.saturating_add(1);
                if g.main_bytes > g.max_bytes.saturating_sub(g.small_cap_bytes) {
                    let _ = Self::evict_main(g);
                }
            } else {
                Self::push_ghost(g, key);
                return true;
            }
        }
        false
    }

    fn evict_main(g: &mut S3FifoInner) -> bool {
        let max_spins = g.main.len().saturating_mul(4).max(1);
        for _ in 0..max_spins {
            let Some(key) = g.main.pop_front() else {
                return false;
            };
            let Some((mut entry, kind)) = g.entries.remove(&key) else {
                continue;
            };
            if kind != QueueKind::Main {
                g.entries.insert(key, (entry, kind));
                continue;
            }
            if entry.freq > 0 {
                entry.freq -= 1;
                g.main.push_back(key);
                g.entries.insert(key, (entry, QueueKind::Main));
            } else {
                g.main_bytes = g.main_bytes.saturating_sub(entry.bytes_len);
                return true;
            }
        }
        false
    }

    fn push_ghost(g: &mut S3FifoInner, key: ContentId) {
        if g.ghost_set.contains(&key) {
            return;
        }
        if g.ghost.len() >= g.ghost_cap_entries
            && let Some(old) = g.ghost.pop_front()
        {
            g.ghost_set.remove(&old);
        }
        g.ghost.push_back(key);
        g.ghost_set.insert(key);
    }
}
