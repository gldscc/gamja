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

    fn dummy_posting_list(id: PostingListId) -> Arc<PostingList> {
        let cfg = vector::spfresh::SpfreshConfig::new(
            1,
            vector::DistanceMetric::L2,
            vector::QuantizerKind::Int8Scalar,
        );
        Arc::new(PostingList::new(&cfg, id, 1, vec![id as f32]))
    }

    fn dummy_sparse_bucket(term_id: u32) -> CachedSparseBucket {
        Arc::new(BTreeMap::from([(
            term_id,
            Arc::new(SparsePostingList {
                blocks: Vec::new(),
                doc_freq: 1,
            }),
        )]))
    }

    #[test]
    fn s3fifo_promotes_hot_small_entries_to_main_and_reuses_ghost_queue() {
        let cache = ColdPostingCache::new(100);
        let tid = TableId(1);
        let k1: ColdCacheKey = (tid, 10, 1, 1);
        let k2: ColdCacheKey = (tid, 10, 2, 1);
        let k3: ColdCacheKey = (tid, 10, 3, 1);
        let k4: ColdCacheKey = (tid, 10, 4, 1);

        // small_cap = 10; inserting k1 (10B) + k2 (10B) leaves small_bytes = 20 > 10.
        let v1 = dummy_posting_list(1);
        let v2 = dummy_posting_list(2);
        cache.insert(k1, Arc::clone(&v1), 10);
        cache.insert(k2, Arc::clone(&v2), 10);

        // Touch k1 once so freq = 1; leave k2 untouched (freq = 0).
        let got1 = cache.get(&k1).expect("k1 present");
        assert!(Arc::ptr_eq(&got1, &v1));

        // Insert k3 (85B): forces eviction (20 + 85 > 100).
        // k1 promotes to main (freq reset to 0), k2 is evicted to ghost.
        cache.insert(k3, dummy_posting_list(3), 85);
        assert_eq!(cache.cached_bytes(), 95);
        assert_eq!(cache.cached_count(), 2);
        assert!(cache.get(&k1).is_some());
        assert!(cache.get(&k2).is_none());
        assert!(cache.get(&k3).is_some());

        // Boost k1 freq in main to 2, then insert k2 (ghost hit -> goes directly into main)
        // followed by k4 (20B) which sweeps main: k1 survives (freq 2 -> 1 -> 0) while cold
        // main/small entries are evicted as needed.
        assert!(cache.get(&k1).is_some());
        cache.insert(k2, Arc::clone(&v2), 10);
        assert!(cache.get(&k2).is_some());
        cache.insert(k4, dummy_posting_list(4), 20);
        assert!(cache.cached_bytes() <= 100);
    }

    #[test]
    fn cold_caches_invalidate_index_and_table_reclaim_bytes() {
        let posting_cache = ColdPostingCache::new(1024);
        let sparse_cache = ColdSparseCache::new(1024);
        let t1 = TableId(11);
        let t2 = TableId(22);

        let p11 = (t1, 1, 10, 1);
        let p12 = (t1, 2, 10, 1);
        let p21 = (t2, 1, 10, 1);
        posting_cache.insert(p11, dummy_posting_list(10), 100);
        posting_cache.insert(p12, dummy_posting_list(10), 150);
        posting_cache.insert(p21, dummy_posting_list(10), 200);
        assert_eq!(posting_cache.cached_bytes(), 450);
        assert_eq!(posting_cache.cached_count(), 3);

        posting_cache.invalidate_index(t1, 1);
        assert!(posting_cache.get(&p11).is_none());
        assert!(posting_cache.get(&p12).is_some());
        assert!(posting_cache.get(&p21).is_some());
        assert_eq!(posting_cache.cached_bytes(), 350);

        posting_cache.invalidate_table(t1);
        assert!(posting_cache.get(&p12).is_none());
        assert!(posting_cache.get(&p21).is_some());
        assert_eq!(posting_cache.cached_bytes(), 200);
        assert_eq!(posting_cache.cached_count(), 1);

        let s11 = (t1, 1, 1, 1);
        let s12 = (t1, 2, 1, 1);
        let s21 = (t2, 1, 1, 1);
        sparse_cache.insert(s11, dummy_sparse_bucket(1), 64);
        sparse_cache.insert(s12, dummy_sparse_bucket(2), 64);
        sparse_cache.insert(s21, dummy_sparse_bucket(3), 64);
        sparse_cache.invalidate_index(t1, 1);
        assert!(sparse_cache.get(&s11).is_none());
        assert!(sparse_cache.get(&s12).is_some());
        sparse_cache.invalidate_table(t1);
        assert!(sparse_cache.get(&s12).is_none());
        assert!(sparse_cache.get(&s21).is_some());
    }

    #[test]
    fn cold_caches_concurrent_reads_promote_and_preserve_s3fifo_under_rwlock() {
        let posting_cache = Arc::new(ColdPostingCache::new(100));
        let sparse_cache = Arc::new(ColdSparseCache::new(100));
        let tid = TableId(7);

        let p_hot1: ColdCacheKey = (tid, 1, 1, 1);
        let p_hot2: ColdCacheKey = (tid, 1, 2, 1);
        let p_cold: ColdCacheKey = (tid, 1, 3, 1);
        posting_cache.insert(p_hot1, dummy_posting_list(1), 10);
        posting_cache.insert(p_cold, dummy_posting_list(3), 10);
        posting_cache.insert(p_hot2, dummy_posting_list(2), 10);

        let s_hot: ColdCacheKey = (tid, 2, 1, 1);
        let s_cold: ColdCacheKey = (tid, 2, 2, 1);
        sparse_cache.insert(s_hot, dummy_sparse_bucket(1), 10);
        sparse_cache.insert(s_cold, dummy_sparse_bucket(2), 10);

        // Concurrent readers hit shared RwLock::read() and saturate AtomicU8 freq <= 3.
        let barrier = Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                let p_ref = &posting_cache;
                let s_ref = &sparse_cache;
                let bar_ref = &barrier;
                s.spawn(move || {
                    bar_ref.wait();
                    for _ in 0..8 {
                        assert!(p_ref.get(&p_hot1).is_some());
                        assert!(p_ref.get(&p_hot2).is_some());
                        assert!(s_ref.get(&s_hot).is_some());
                    }
                });
            }
        });

        // Evict small queue via large cold insert: hot entries promote to main, cold entries evict.
        posting_cache.insert((tid, 1, 4, 1), dummy_posting_list(4), 80);
        assert!(posting_cache.get(&p_hot1).is_some());
        assert!(posting_cache.get(&p_hot2).is_some());
        assert!(posting_cache.get(&p_cold).is_none());

        sparse_cache.insert((tid, 2, 3, 1), dummy_sparse_bucket(3), 90);
        assert!(sparse_cache.get(&s_hot).is_some());
        assert!(sparse_cache.get(&s_cold).is_none());
    }

    #[test]
    fn sharded_cold_caches_distribute_16_ways_and_enforce_byte_budgets() {
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<S3FifoState<Arc<PostingList>>>>>(),
            model::CACHE_LINE_ALIGN
        );
        let budget = COLD_CACHE_SHARDS * MIN_BYTES_PER_COLD_SHARD;
        let posting_cache = Arc::new(ColdPostingCache::new(budget));
        let sparse_cache = Arc::new(ColdSparseCache::new(budget));
        assert_eq!(posting_cache.state.shard_mask, COLD_CACHE_SHARDS - 1);
        assert_eq!(sparse_cache.state.shard_mask, COLD_CACHE_SHARDS - 1);

        let tid = TableId(9);
        for lid in 0..64u32 {
            let p_key: ColdCacheKey = (tid, 1, lid, 1);
            posting_cache.insert(p_key, dummy_posting_list(lid), 1536);
            let s_key: ColdCacheKey = (tid, 2, lid, 1);
            sparse_cache.insert(s_key, dummy_sparse_bucket(lid), 1536);
        }

        assert!(posting_cache.cached_bytes() <= budget);
        assert!(sparse_cache.state.cached_bytes() <= budget);
        for shard in &posting_cache.state.shards {
            let guard = shard.read();
            assert!(guard.total_bytes() <= MIN_BYTES_PER_COLD_SHARD);
            assert!(!guard.entries.is_empty());
        }

        let barrier = Barrier::new(8);
        std::thread::scope(|s| {
            for t in 0..8u32 {
                let p_ref = &posting_cache;
                let s_ref = &sparse_cache;
                let bar = &barrier;
                s.spawn(move || {
                    bar.wait();
                    for lid in (t * 8)..(t * 8 + 32) {
                        let _ = p_ref.get(&(tid, 1, lid % 64, 1));
                        p_ref.insert((tid, 1, 1000 + lid, 1), dummy_posting_list(lid), 1024);
                        let _ = s_ref.get(&(tid, 2, lid % 64, 1));
                        s_ref.insert((tid, 2, 1000 + lid, 1), dummy_sparse_bucket(lid), 1024);
                    }
                });
            }
        });

        assert!(posting_cache.cached_bytes() <= budget);
        assert!(sparse_cache.state.cached_bytes() <= budget);
        posting_cache.invalidate_index(tid, 1);
        assert_eq!(posting_cache.cached_bytes(), 0);
        assert_eq!(posting_cache.cached_count(), 0);
        sparse_cache.invalidate_table(tid);
        assert_eq!(sparse_cache.state.cached_bytes(), 0);
    }
}
