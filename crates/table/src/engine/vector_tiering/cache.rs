use contracts::table::TableId;
use model::ShardedWeightedClockCache;
use std::{collections::BTreeMap, sync::Arc};
use vector::{
    sparse::PostingList as SparsePostingList,
    spfresh::{PostingList, PostingListId},
};

pub(crate) const DEFAULT_COLD_CACHE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) type ColdCacheKey = (TableId, u32, PostingListId, u64);

const COLD_CACHE_SHARDS: usize = 16;
const MIN_BYTES_PER_COLD_SHARD: usize = 4096;

struct ColdCache<V> {
    inner: ShardedWeightedClockCache<ColdCacheKey, V>,
}

impl<V: Clone> ColdCache<V> {
    fn new(max_bytes: usize) -> Self {
        Self {
            inner: ShardedWeightedClockCache::with_shards_and_min(
                max_bytes,
                COLD_CACHE_SHARDS,
                MIN_BYTES_PER_COLD_SHARD,
            ),
        }
    }

    fn get(&self, key: &ColdCacheKey) -> Option<V> {
        self.inner.get(key)
    }

    fn insert(&self, key: ColdCacheKey, value: V, approx_bytes: usize) {
        self.inner.insert(key, value, approx_bytes);
    }

    fn invalidate_index(&self, table_id: TableId, idx_id: u32) {
        self.inner
            .retain(|&(tid, vid, _, _), _| !(tid == table_id && vid == idx_id));
    }

    fn invalidate_table(&self, table_id: TableId) {
        self.inner.retain(|&(tid, _, _, _), _| tid != table_id);
    }
}

/// Bounded 16-shard byte-budgeted CLOCK cache for Cold Tier 2 posting lists.
pub struct ColdPostingCache {
    state: ColdCache<Arc<PostingList>>,
}

impl ColdPostingCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            state: ColdCache::new(max_bytes),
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
        self.state.inner.used_bytes()
    }

    pub fn cached_count(&self) -> usize {
        self.state.inner.len()
    }
}

pub(crate) type CachedSparseBucket = Arc<BTreeMap<u32, Arc<SparsePostingList>>>;

/// Bounded 16-shard byte-budgeted CLOCK cache for Cold Tier 2 sharded sparse posting buckets.
pub(crate) struct ColdSparseCache {
    state: ColdCache<CachedSparseBucket>,
}

impl ColdSparseCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            state: ColdCache::new(max_bytes),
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
    fn weighted_clock_eviction_invalidation_and_sharded_budgets() {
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
        let budget = COLD_CACHE_SHARDS * MIN_BYTES_PER_COLD_SHARD;
        let (sp_c, ss_c) = (ColdPostingCache::new(budget), ColdSparseCache::new(budget));
        assert_eq!(
            (
                sp_c.state.inner.shard_count(),
                ss_c.state.inner.shard_count()
            ),
            (COLD_CACHE_SHARDS, COLD_CACHE_SHARDS)
        );
        for lid in 0..256u32 {
            sp_c.insert((TableId(9), 1, lid, 1), dummy_pl(lid), 1536);
            ss_c.insert((TableId(9), 2, lid, 1), dummy_sb(lid), 1536);
        }
        assert!(sp_c.cached_bytes() <= budget && ss_c.state.inner.used_bytes() <= budget);
        for idx in 0..COLD_CACHE_SHARDS {
            assert!(sp_c.state.inner.shard_used_bytes(idx).unwrap() <= MIN_BYTES_PER_COLD_SHARD);
            assert!(sp_c.state.inner.shard_len(idx).unwrap() > 0);
        }
        sp_c.invalidate_index(TableId(9), 1);
        ss_c.invalidate_table(TableId(9));
        assert_eq!(
            (
                sp_c.cached_bytes(),
                sp_c.cached_count(),
                ss_c.state.inner.used_bytes()
            ),
            (0, 0, 0)
        );
    }
}
