use contracts::table::TableId;
use model::CachePadded;
use parking_lot::RwLock;
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};
use vector::{
    sparse::PostingList as SparsePostingList,
    spfresh::{PostingList, PostingListId},
};

pub(crate) const DEFAULT_COLD_CACHE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) type ColdCacheKey = (TableId, u32, PostingListId, u64);

struct S3CacheEntry<V> {
    value: V,
    bytes: usize,
    freq: AtomicU8,
    in_main: bool,
}

struct S3FifoState<V> {
    max_bytes: usize,
    small_bytes: usize,
    main_bytes: usize,
    ghost_bytes: usize,
    entries: HashMap<ColdCacheKey, S3CacheEntry<V>>,
    small_queue: VecDeque<ColdCacheKey>,
    main_queue: VecDeque<ColdCacheKey>,
    ghost_queue: VecDeque<(ColdCacheKey, usize)>,
    ghost_set: HashSet<ColdCacheKey>,
}

impl<V: Clone> S3FifoState<V> {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            small_bytes: 0,
            main_bytes: 0,
            ghost_bytes: 0,
            entries: HashMap::new(),
            small_queue: VecDeque::new(),
            main_queue: VecDeque::new(),
            ghost_queue: VecDeque::new(),
            ghost_set: HashSet::new(),
        }
    }

    fn total_bytes(&self) -> usize {
        self.small_bytes + self.main_bytes
    }

    fn small_cap(&self) -> usize {
        (self.max_bytes / 10).max(1)
    }

    fn get(&self, key: &ColdCacheKey) -> Option<V> {
        let entry = self.entries.get(key)?;
        // Saturate at 3 without dirtying the cache line once hot.
        let _ = entry
            .freq
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |f| {
                (f < 3).then_some(f + 1)
            });
        Some(entry.value.clone())
    }

    fn insert(&mut self, key: ColdCacheKey, value: V, bytes: usize) {
        if self.max_bytes == 0 || bytes > self.max_bytes {
            return;
        }
        if let Some(existing) = self.entries.get_mut(&key) {
            let freq = existing.freq.get_mut();
            *freq = freq.saturating_add(1).min(3);
            existing.value = value;
            return;
        }
        while self.total_bytes().saturating_add(bytes) > self.max_bytes {
            if !self.evict_one() {
                break;
            }
        }
        if self.ghost_set.remove(&key) {
            self.main_bytes = self.main_bytes.saturating_add(bytes);
            self.main_queue.push_back(key);
            self.entries.insert(
                key,
                S3CacheEntry {
                    value,
                    bytes,
                    freq: AtomicU8::new(0),
                    in_main: true,
                },
            );
        } else {
            self.small_bytes = self.small_bytes.saturating_add(bytes);
            self.small_queue.push_back(key);
            self.entries.insert(
                key,
                S3CacheEntry {
                    value,
                    bytes,
                    freq: AtomicU8::new(0),
                    in_main: false,
                },
            );
        }
    }

    fn evict_one(&mut self) -> bool {
        let main_cap = self.max_bytes.saturating_sub(self.small_cap());
        if self.small_bytes > self.small_cap() || self.main_queue.is_empty() {
            while let Some(k) = self.small_queue.pop_front() {
                let Some(entry) = self.entries.get_mut(&k) else {
                    continue;
                };
                if entry.in_main {
                    continue;
                }
                if *entry.freq.get_mut() > 0 {
                    *entry.freq.get_mut() = 0;
                    entry.in_main = true;
                    let b = entry.bytes;
                    self.small_bytes = self.small_bytes.saturating_sub(b);
                    self.main_bytes = self.main_bytes.saturating_add(b);
                    self.main_queue.push_back(k);
                    if self.main_bytes > main_cap {
                        return self.evict_from_main();
                    }
                    continue;
                }
                if let Some(removed) = self.entries.remove(&k) {
                    self.small_bytes = self.small_bytes.saturating_sub(removed.bytes);
                    self.push_ghost(k, removed.bytes);
                    return true;
                }
            }
        }
        self.evict_from_main()
    }

    fn evict_from_main(&mut self) -> bool {
        while let Some(k) = self.main_queue.pop_front() {
            let Some(entry) = self.entries.get_mut(&k) else {
                continue;
            };
            let freq = entry.freq.get_mut();
            if *freq > 0 {
                *freq -= 1;
                self.main_queue.push_back(k);
                continue;
            }
            if let Some(removed) = self.entries.remove(&k) {
                self.main_bytes = self.main_bytes.saturating_sub(removed.bytes);
                return true;
            }
        }
        false
    }

    fn push_ghost(&mut self, key: ColdCacheKey, bytes: usize) {
        if self.ghost_set.insert(key) {
            self.ghost_bytes = self.ghost_bytes.saturating_add(bytes);
            self.ghost_queue.push_back((key, bytes));
            while self.ghost_bytes > self.max_bytes {
                if let Some((old_k, old_b)) = self.ghost_queue.pop_front() {
                    self.ghost_set.remove(&old_k);
                    self.ghost_bytes = self.ghost_bytes.saturating_sub(old_b);
                } else {
                    break;
                }
            }
        }
    }

    fn invalidate_matching(&mut self, pred: impl Fn(TableId, u32) -> bool) {
        let Self {
            small_bytes,
            main_bytes,
            ghost_bytes,
            entries,
            small_queue,
            main_queue,
            ghost_queue,
            ghost_set,
            ..
        } = self;
        entries.retain(|&(tid, vid, _, _), e| {
            let keep = !pred(tid, vid);
            if !keep {
                if e.in_main {
                    *main_bytes = main_bytes.saturating_sub(e.bytes);
                } else {
                    *small_bytes = small_bytes.saturating_sub(e.bytes);
                }
            }
            keep
        });
        small_queue.retain(|&(tid, vid, _, _)| !pred(tid, vid));
        main_queue.retain(|&(tid, vid, _, _)| !pred(tid, vid));
        ghost_set.retain(|&(tid, vid, _, _)| !pred(tid, vid));
        ghost_queue.retain(|&((tid, vid, _, _), b)| {
            let keep = !pred(tid, vid);
            if !keep {
                *ghost_bytes = ghost_bytes.saturating_sub(b);
            }
            keep
        });
    }

    fn invalidate_index(&mut self, table_id: TableId, idx_id: u32) {
        self.invalidate_matching(|tid, vid| tid == table_id && vid == idx_id);
    }
}

const COLD_CACHE_SHARDS: usize = 16;
const MIN_BYTES_PER_COLD_SHARD: usize = 4096;

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn cold_shard_index(key: &ColdCacheKey, mask: usize) -> usize {
    if mask == 0 {
        return 0;
    }
    let prefix = mix64(key.0.0) ^ mix64(u64::from(key.1)) ^ mix64(key.3);
    let lid = key.2 ^ (key.2 >> 8) ^ (key.2 >> 16);
    ((prefix as usize) ^ (lid as usize)) & mask
}

struct ShardedS3Fifo<V> {
    shards: [CachePadded<RwLock<S3FifoState<V>>>; COLD_CACHE_SHARDS],
    shard_mask: usize,
}

impl<V: Clone> ShardedS3Fifo<V> {
    fn new(max_bytes: usize) -> Self {
        let use_multi = max_bytes >= COLD_CACHE_SHARDS * MIN_BYTES_PER_COLD_SHARD;
        let shard_mask = if use_multi { COLD_CACHE_SHARDS - 1 } else { 0 };
        let shards = if use_multi {
            let base = max_bytes / COLD_CACHE_SHARDS;
            let rem = max_bytes % COLD_CACHE_SHARDS;
            std::array::from_fn(|idx| {
                CachePadded::new(RwLock::new(S3FifoState::new(base + usize::from(idx < rem))))
            })
        } else {
            std::array::from_fn(|idx| {
                let budget = if idx == 0 { max_bytes } else { 0 };
                CachePadded::new(RwLock::new(S3FifoState::new(budget)))
            })
        };
        Self { shards, shard_mask }
    }

    #[inline]
    fn shard(&self, key: &ColdCacheKey) -> &RwLock<S3FifoState<V>> {
        &self.shards[cold_shard_index(key, self.shard_mask)]
    }

    fn get(&self, key: &ColdCacheKey) -> Option<V> {
        self.shard(key).read().get(key)
    }

    fn insert(&self, key: ColdCacheKey, value: V, approx_bytes: usize) {
        self.shard(&key).write().insert(key, value, approx_bytes);
    }

    fn invalidate_index(&self, table_id: TableId, idx_id: u32) {
        for idx in 0..=self.shard_mask {
            self.shards[idx].write().invalidate_index(table_id, idx_id);
        }
    }

    fn invalidate_table(&self, table_id: TableId) {
        for idx in 0..=self.shard_mask {
            self.shards[idx]
                .write()
                .invalidate_matching(|tid, _| tid == table_id);
        }
    }

    fn cached_bytes(&self) -> usize {
        (0..=self.shard_mask)
            .map(|idx| self.shards[idx].read().total_bytes())
            .sum()
    }

    fn cached_count(&self) -> usize {
        (0..=self.shard_mask)
            .map(|idx| self.shards[idx].read().entries.len())
            .sum()
    }
}

/// Bounded 16-shard S3-FIFO (Small FIFO + Main FIFO + Ghost queue) cache for Cold Tier 2 posting lists.
pub struct ColdPostingCache {
    state: ShardedS3Fifo<Arc<PostingList>>,
}

impl ColdPostingCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            state: ShardedS3Fifo::new(max_bytes),
        }
    }

    pub fn get(&self, key: &ColdCacheKey) -> Option<Arc<PostingList>> {
        self.state.get(key)
    }

    pub fn insert(&self, key: ColdCacheKey, list: Arc<PostingList>, approx_bytes: usize) {
        self.state.insert(key, list, approx_bytes);
    }

    pub fn invalidate_index(&self, table_id: TableId, vidx_id: u32) {
        self.state.invalidate_index(table_id, vidx_id);
    }

    pub fn invalidate_table(&self, table_id: TableId) {
        self.state.invalidate_table(table_id);
    }

    pub fn cached_bytes(&self) -> usize {
        self.state.cached_bytes()
    }

    pub fn cached_count(&self) -> usize {
        self.state.cached_count()
    }
}

pub(crate) type CachedSparseBucket = Arc<BTreeMap<u32, Arc<SparsePostingList>>>;

/// Bounded 16-shard S3-FIFO cache for Cold Tier 2 sharded sparse posting buckets.
pub(crate) struct ColdSparseCache {
    state: ShardedS3Fifo<CachedSparseBucket>,
}

impl ColdSparseCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            state: ShardedS3Fifo::new(max_bytes),
        }
    }

    pub fn get(&self, key: &ColdCacheKey) -> Option<CachedSparseBucket> {
        self.state.get(key)
    }

    pub fn insert(&self, key: ColdCacheKey, bucket: CachedSparseBucket, approx_bytes: usize) {
        self.state.insert(key, bucket, approx_bytes);
    }

    pub fn invalidate_index(&self, table_id: TableId, sidx_id: u32) {
        self.state.invalidate_index(table_id, sidx_id);
    }

    pub fn invalidate_table(&self, table_id: TableId) {
        self.state.invalidate_table(table_id);
    }
}

pub(crate) fn approx_posting_list_mem_bytes(list: &PostingList) -> usize {
    std::mem::size_of::<PostingList>()
        + list.centroid.len() * 4
        + list.record_ids.len() * 24
        + list
            .packed_fastscan
            .iter()
            .map(|b| vector::FastScanBlock32::block_bytes(b.padded_dim()))
            .sum::<usize>()
        + list.rabitq4_metas.len()
        + list.std_codes.len()
        + list.std_metas.len()
}

pub(crate) fn approx_sparse_bucket_mem_bytes(bucket: &BTreeMap<u32, SparsePostingList>) -> usize {
    bucket
        .values()
        .map(|l| {
            std::mem::size_of::<SparsePostingList>()
                + l.blocks
                    .iter()
                    .map(|b| std::mem::size_of_val(b) + b.doc_ids.len() * 12)
                    .sum::<usize>()
        })
        .sum::<usize>()
        .max(64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    fn dummy_pl(id: PostingListId) -> Arc<PostingList> {
        let cfg = vector::spfresh::SpfreshConfig::new(
            1,
            vector::DistanceMetric::L2,
            vector::QuantizerKind::Int8Scalar,
        );
        Arc::new(PostingList::new(&cfg, id, 1, vec![id as f32]))
    }

    fn dummy_sb(term_id: u32) -> CachedSparseBucket {
        Arc::new(BTreeMap::from([(
            term_id,
            Arc::new(SparsePostingList {
                blocks: Vec::new(),
                doc_freq: 1,
            }),
        )]))
    }

    #[test]
    fn s3fifo_promotion_ghost_invalidation_and_sharded_budgets() {
        let tid = TableId(1);
        let cache = ColdPostingCache::new(100);
        let (k1, k2, k3, k4) = (
            (tid, 10, 1, 1),
            (tid, 10, 2, 1),
            (tid, 10, 3, 1),
            (tid, 10, 4, 1),
        );
        let (v1, v2) = (dummy_pl(1), dummy_pl(2));
        cache.insert(k1, Arc::clone(&v1), 10);
        cache.insert(k2, Arc::clone(&v2), 10);
        assert!(Arc::ptr_eq(&cache.get(&k1).unwrap(), &v1));
        cache.insert(k3, dummy_pl(3), 85);
        assert!(
            cache.cached_bytes() == 95
                && cache.cached_count() == 2
                && cache.get(&k1).is_some()
                && cache.get(&k2).is_none()
                && cache.get(&k3).is_some()
        );
        assert!(cache.get(&k1).is_some());
        cache.insert(k2, Arc::clone(&v2), 10);
        cache.insert(k4, dummy_pl(4), 20);
        assert!(cache.get(&k2).is_some() && cache.cached_bytes() <= 100);

        // Concurrent RwLock promotion + invalidation.
        let pc = ColdPostingCache::new(100);
        let sc = ColdSparseCache::new(100);
        for (id, sz) in [(1, 10), (3, 10), (2, 10)] {
            pc.insert((tid, 1, id, 1), dummy_pl(id), sz);
        }
        for id in [1, 2] {
            sc.insert((tid, 2, id, 1), dummy_sb(id), 10);
        }
        let bar = Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                let (p, sp, b) = (&pc, &sc, &bar);
                s.spawn(move || {
                    b.wait();
                    for _ in 0..8 {
                        assert!(
                            p.get(&(tid, 1, 1, 1)).is_some()
                                && p.get(&(tid, 1, 2, 1)).is_some()
                                && sp.get(&(tid, 2, 1, 1)).is_some()
                        );
                    }
                });
            }
        });
        pc.insert((tid, 1, 4, 1), dummy_pl(4), 80);
        assert!(
            pc.get(&(tid, 1, 1, 1)).is_some()
                && pc.get(&(tid, 1, 2, 1)).is_some()
                && pc.get(&(tid, 1, 3, 1)).is_none()
        );
        sc.insert((tid, 2, 3, 1), dummy_sb(3), 90);
        assert!(sc.get(&(tid, 2, 1, 1)).is_some() && sc.get(&(tid, 2, 2, 1)).is_none());

        // 16-shard byte budgets + index/table invalidation.
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<S3FifoState<Arc<PostingList>>>>>(),
            model::CACHE_LINE_ALIGN
        );
        let budget = COLD_CACHE_SHARDS * MIN_BYTES_PER_COLD_SHARD;
        let (sp_c, ss_c) = (ColdPostingCache::new(budget), ColdSparseCache::new(budget));
        assert_eq!(
            (sp_c.state.shard_mask, ss_c.state.shard_mask),
            (COLD_CACHE_SHARDS - 1, COLD_CACHE_SHARDS - 1)
        );
        for lid in 0..64u32 {
            sp_c.insert((TableId(9), 1, lid, 1), dummy_pl(lid), 1536);
            ss_c.insert((TableId(9), 2, lid, 1), dummy_sb(lid), 1536);
        }
        assert!(sp_c.cached_bytes() <= budget && ss_c.state.cached_bytes() <= budget);
        assert!(sp_c.state.shards.iter().all(|sh| {
            let g = sh.read();
            g.total_bytes() <= MIN_BYTES_PER_COLD_SHARD && !g.entries.is_empty()
        }));
        sp_c.invalidate_index(TableId(9), 1);
        ss_c.invalidate_table(TableId(9));
        assert_eq!(
            (
                sp_c.cached_bytes(),
                sp_c.cached_count(),
                ss_c.state.cached_bytes()
            ),
            (0, 0, 0)
        );
    }
}
