//! Snapshot-version-checked in-memory caches for Payload, Sparse, and Multi-Vector indexes.

use crate::{
    engine::{
        CowMap, TableEngine,
        codec::corrupt,
        hybrid_codec::{
            ColdSparseManifest, SparseDocRecord, SparseIndexMeta, decode_mv_doc_tokens,
            decode_payload_doc, decode_sparse_bucket, to_bm25_params, to_mv_compression,
        },
        sparse_tiering::load_cold_sparse_manifest_snap,
        store_io::scan_snapshot_prefix,
        write_tx::{load_extent_snap, try_load_extent_snap},
    },
    keys,
};
use contracts::table::{
    MultiVectorIndexSpec, SparseIndexSpec, SparseMetric, TableId, TableKey, TableSchema,
};
use model::{CachePadded, ClockCache, Result};
use parking_lot::RwLock;
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use vector::{
    Bm25Params, MultiVectorIndex, PayloadIndex, PayloadValue,
    sparse::{PostingList, wand::DocLenTable},
};
use volume::Snapshot;

/// Maximum number of decoded hot sparse buckets retained per [`CachedSparseIndex`].
/// Bounds resident posting-list memory on large BM25 corpora via CLOCK (Second-Chance) eviction.
pub(crate) const MAX_HOT_SPARSE_BUCKETS: usize = 16;
const HOT_SPARSE_SHARDS: usize = 16;

pub(crate) struct CachedPayloadIndex {
    pub version: u64,
    pub index: PayloadIndex,
    pub doc_to_key: HashMap<u32, TableKey>,
    pub key_to_doc: HashMap<Vec<u8>, u32>,
}

pub(crate) type HotSparseBucket = Arc<BTreeMap<u32, Arc<PostingList>>>;

#[inline]
fn hot_sparse_shard_index(bucket_id: u32, mask: usize) -> usize {
    let mixed = bucket_id ^ (bucket_id >> 8) ^ (bucket_id >> 16);
    (mixed as usize) & mask
}

pub(crate) struct HotSparseBuckets {
    max_buckets: usize,
    shard_mask: usize,
    shards: [CachePadded<RwLock<ClockCache<u32, HotSparseBucket>>>; HOT_SPARSE_SHARDS],
}

impl HotSparseBuckets {
    pub(crate) fn new() -> Self {
        Self::with_capacity(MAX_HOT_SPARSE_BUCKETS)
    }

    pub(crate) fn with_capacity(max_buckets: usize) -> Self {
        let use_multi = max_buckets >= HOT_SPARSE_SHARDS;
        let shard_mask = if use_multi { HOT_SPARSE_SHARDS - 1 } else { 0 };
        let shards = if max_buckets == 0 {
            std::array::from_fn(|_| CachePadded::new(RwLock::new(ClockCache::new(1))))
        } else if use_multi {
            let base = max_buckets / HOT_SPARSE_SHARDS;
            let rem = max_buckets % HOT_SPARSE_SHARDS;
            std::array::from_fn(|idx| {
                CachePadded::new(RwLock::new(ClockCache::new(base + usize::from(idx < rem))))
            })
        } else {
            std::array::from_fn(|idx| {
                let cap = if idx == 0 { max_buckets } else { 1 };
                CachePadded::new(RwLock::new(ClockCache::new(cap)))
            })
        };
        Self {
            max_buckets,
            shard_mask,
            shards,
        }
    }

    #[inline]
    fn shard(&self, bucket_id: u32) -> &RwLock<ClockCache<u32, HotSparseBucket>> {
        &self.shards[hot_sparse_shard_index(bucket_id, self.shard_mask)]
    }

    pub(crate) fn get(&self, bucket_id: u32) -> Option<HotSparseBucket> {
        if self.max_buckets == 0 {
            return None;
        }
        self.shard(bucket_id).read().get(&bucket_id).cloned()
    }

    pub(crate) fn insert_if_absent(
        &self,
        bucket_id: u32,
        bucket: HotSparseBucket,
    ) -> HotSparseBucket {
        if self.max_buckets == 0 {
            return bucket;
        }
        let mut cache = self.shard(bucket_id).write();
        if let Some(existing) = cache.get(&bucket_id) {
            return Arc::clone(existing);
        }
        cache.insert(bucket_id, Arc::clone(&bucket));
        bucket
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        if self.max_buckets == 0 {
            return 0;
        }
        (0..=self.shard_mask)
            .map(|idx| self.shards[idx].read().len())
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn contains_bucket(&self, bucket_id: u32) -> bool {
        if self.max_buckets == 0 {
            return false;
        }
        self.shard(bucket_id).read().get(&bucket_id).is_some()
    }
}

pub(crate) struct CachedSparseIndex {
    pub version: u64,
    pub metric: SparseMetric,
    pub params: Bm25Params,
    pub total_doc_len: u64,
    pub doc_count: u64,
    pub doc_lens: DocLenTable,
    pub cold_manifest: Option<Arc<ColdSparseManifest>>,
    hot_buckets: HotSparseBuckets,
}

impl CachedSparseIndex {
    pub fn avg_doc_len(&self) -> f32 {
        if self.doc_count == 0 {
            return 1.0;
        }
        (self.total_doc_len as f64 / self.doc_count as f64).max(1.0) as f32
    }

    pub fn get_or_load_posting_list(
        &self,
        engine: &TableEngine,
        snap: &Snapshot,
        table_id: TableId,
        sidx_id: u32,
        term_id: u32,
    ) -> Result<Option<Arc<PostingList>>> {
        let bucket_id = keys::sparse_bucket_id(term_id);
        if let Some(bucket) = self.hot_buckets.get(bucket_id) {
            return Ok(bucket.get(&term_id).cloned());
        }

        let ext_key = keys::sparse_extent_key(table_id, sidx_id, bucket_id)?;
        if let Some((_ext, bytes)) = try_load_extent_snap(snap, &ext_key)? {
            let decoded = decode_sparse_bucket(&bytes)?;
            let wrapped: BTreeMap<u32, Arc<PostingList>> = decoded
                .into_iter()
                .map(|(tid, list)| (tid, Arc::new(list)))
                .collect();
            let entry = self
                .hot_buckets
                .insert_if_absent(bucket_id, Arc::new(wrapped));
            return Ok(entry.get(&term_id).cloned());
        }

        if let Some(cm) = &self.cold_manifest
            && cm.buckets.contains_key(&bucket_id)
        {
            let cached_bucket = engine.load_cold_sparse_bucket(table_id, sidx_id, cm, bucket_id)?;
            return Ok(cached_bucket.get(&term_id).cloned());
        }

        Ok(None)
    }
}

pub(crate) struct CachedMultiVectorIndex {
    pub version: u64,
    pub index: MultiVectorIndex,
}

pub(crate) type PayloadIndexCache = Arc<CowMap<TableId, Arc<CachedPayloadIndex>>>;
pub(crate) type SparseIndexCache = Arc<CowMap<(TableId, u32), Arc<CachedSparseIndex>>>;
pub(crate) type MultiVectorIndexCache = Arc<CowMap<(TableId, u32), Arc<CachedMultiVectorIndex>>>;

impl TableEngine {
    pub(crate) fn get_or_open_payload_index(
        &self,
        snap: &Snapshot,
        schema: &TableSchema,
    ) -> Result<Arc<CachedPayloadIndex>> {
        let ver_key = keys::payload_ver_key(schema.id)?;
        let disk_ver = match snap.get(&ver_key)? {
            Some(raw) if raw.len() == 8 => model::binary::read_u64_be(&raw)?,
            Some(_) => return Err(corrupt("invalid payload_ver length")),
            None => 0,
        };
        if let Some(cached) = self.payload_indexes.load().get(&schema.id)
            && cached.version == disk_ver
        {
            return Ok(Arc::clone(cached));
        }

        let mut index = PayloadIndex::new();
        for spec in &schema.payload_indexes {
            let ftype = match spec.field_type {
                contracts::table::PayloadFieldType::Keyword => vector::PayloadFieldType::Keyword,
                contracts::table::PayloadFieldType::Numeric => vector::PayloadFieldType::Numeric,
                contracts::table::PayloadFieldType::Bool => vector::PayloadFieldType::Bool,
                contracts::table::PayloadFieldType::TagSet => vector::PayloadFieldType::TagSet,
            };
            index.define_field(&spec.attribute, ftype)?;
        }

        let mut doc_to_key = HashMap::new();
        let mut key_to_doc = HashMap::new();
        let dkey_prefix = keys::doc_key_prefix(schema.id)?;
        scan_snapshot_prefix(snap, &dkey_prefix, None, true, |k, v| {
            let doc_id = keys::decode_doc_key_id(schema.id, k)?;
            let table_key = keys::decode_composite_table_key(v)?;
            doc_to_key.insert(doc_id, table_key);
            key_to_doc.insert(v.to_vec(), doc_id);
            Ok(true)
        })?;

        let pdoc_prefix = keys::payload_doc_prefix(schema.id)?;
        scan_snapshot_prefix(snap, &pdoc_prefix, None, true, |k, v| {
            let doc_id = keys::decode_payload_doc_id(schema.id, k)?;
            let attrs = decode_payload_doc(v)?;
            let refs: Vec<(&str, PayloadValue)> = attrs
                .iter()
                .map(|(name, val)| (name.as_str(), val.clone()))
                .collect();
            index.upsert_doc(doc_id, &refs)?;
            Ok(true)
        })?;

        let opened = Arc::new(CachedPayloadIndex {
            version: disk_ver,
            index,
            doc_to_key,
            key_to_doc,
        });
        Ok(self
            .payload_indexes
            .insert_unless(schema.id, opened, |existing| existing.version == disk_ver))
    }

    pub(crate) fn get_or_open_sparse_index(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        spec: &SparseIndexSpec,
    ) -> Result<Arc<CachedSparseIndex>> {
        let sidx_id = keys::deterministic_index_id(&spec.name);
        let meta_key = keys::sparse_meta_key(table_id, sidx_id)?;
        let meta = match snap.get(&meta_key)? {
            Some(raw) => SparseIndexMeta::decode(&raw)?,
            None => SparseIndexMeta::default(),
        };
        if let Some(cached) = self.sparse_indexes.load().get(&(table_id, sidx_id))
            && cached.version == meta.version
        {
            return Ok(Arc::clone(cached));
        }

        let params = to_bm25_params(spec.metric)?;
        let cold_manifest = load_cold_sparse_manifest_snap(snap, table_id, sidx_id)?.map(Arc::new);
        let mut doc_lens = DocLenTable::new();
        let sdoc_prefix = keys::sparse_doc_prefix(table_id, sidx_id)?;
        scan_snapshot_prefix(snap, &sdoc_prefix, None, true, |k, v| {
            let doc_id = keys::decode_sparse_doc_id(table_id, sidx_id, k)?;
            let rec = SparseDocRecord::decode(v)?;
            doc_lens.insert(u64::from(doc_id), rec.doc_len.max(1));
            Ok(true)
        })?;

        let opened = Arc::new(CachedSparseIndex {
            version: meta.version,
            metric: spec.metric,
            params,
            total_doc_len: meta.total_doc_len,
            doc_count: meta.doc_count,
            doc_lens,
            cold_manifest,
            hot_buckets: HotSparseBuckets::new(),
        });
        Ok(self
            .sparse_indexes
            .insert_unless((table_id, sidx_id), opened, |existing| {
                existing.version == meta.version
            }))
    }

    pub(crate) fn get_or_open_multivec_index(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        spec: &MultiVectorIndexSpec,
    ) -> Result<Arc<CachedMultiVectorIndex>> {
        let mv_id = keys::deterministic_index_id(&spec.name);
        let ver_key = keys::mv_ver_key(table_id, mv_id)?;
        let disk_ver = match snap.get(&ver_key)? {
            Some(raw) if raw.len() == 8 => model::binary::read_u64_be(&raw)?,
            Some(_) => return Err(corrupt("invalid mv_ver length")),
            None => 0,
        };
        if let Some(cached) = self.multivec_indexes.load().get(&(table_id, mv_id))
            && cached.version == disk_ver
        {
            return Ok(Arc::clone(cached));
        }

        let metric = crate::engine::codec::to_vector_metric(spec.metric);
        let compression = to_mv_compression(spec.compression);
        let mut index =
            MultiVectorIndex::with_metric(spec.dimensions as usize, compression, metric)?;
        let prefix = keys::mv_extent_index_prefix(table_id, mv_id)?;
        scan_snapshot_prefix(snap, &prefix, None, true, |k, _v| {
            let doc_id = keys::decode_mv_extent_doc_id(table_id, mv_id, k)?;
            let (_ext, bytes) = load_extent_snap(snap, k)?;
            let tokens = decode_mv_doc_tokens(&bytes)?;
            index.upsert_doc_vecs(u64::from(doc_id), &tokens)?;
            Ok(true)
        })?;

        let opened = Arc::new(CachedMultiVectorIndex {
            version: disk_ver,
            index,
        });
        Ok(self
            .multivec_indexes
            .insert_unless((table_id, mv_id), opened, |existing| {
                existing.version == disk_ver
            }))
    }
}

pub(crate) fn resolve_doc_key_from_snap(
    snap: &Snapshot,
    table_id: TableId,
    doc_id: u32,
) -> Result<Option<TableKey>> {
    let k = keys::doc_key_by_id(table_id, doc_id)?;
    let Some(raw) = snap.get(&k)? else {
        return Ok(None);
    };
    keys::decode_composite_table_key(&raw).map(Some)
}

pub(crate) fn resolve_doc_id_from_snap(
    snap: &Snapshot,
    table_id: TableId,
    key: &TableKey,
) -> Result<Option<u32>> {
    let comp = key.encode_composite_key()?;
    let k = keys::doc_map_key(table_id, &comp)?;
    let Some(raw) = snap.get(&k)? else {
        return Ok(None);
    };
    if raw.len() != 4 {
        return Err(corrupt("invalid doc_map length"));
    }
    Ok(Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        hybrid_codec::{ColdSparseExtent, encode_sparse_bucket},
        vector_tiering::ColdVectorTierPort,
    };
    use contracts::{
        replication::{
            ErasureScheme, ReplicaGroupId, ReplicaId, SegmentId, ShardDigest, ShardPlacement,
            StripeManifest, StripeState,
        },
        table::SparseMetric,
    };
    use std::{
        io::Write,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use vector::sparse::PostingBlock;
    use volume::{Limits, Store, device::Group, extent::ExtentRef};

    fn sample_posting_list(doc_id: u64, weight: f32) -> PostingList {
        PostingList {
            blocks: vec![PostingBlock {
                max_doc_id: doc_id,
                block_max_score: weight,
                built_avg_dl: 10.0,
                max_tf: weight,
                min_doc_len: 10,
                doc_ids: vec![doc_id],
                weights: vec![weight],
            }],
            doc_freq: 1,
        }
    }

    fn open_temp_store(name: &str) -> Result<(tempfile::TempDir, Arc<Store>)> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join(name);
        let store = Arc::new(Store::new(
            Group::create_image(&img, 32 << 20)?,
            Limits::default(),
        )?);
        Ok((dir, store))
    }

    fn test_cached_sparse_index(
        cold_manifest: Option<Arc<ColdSparseManifest>>,
    ) -> CachedSparseIndex {
        CachedSparseIndex {
            version: 1,
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            params: Bm25Params::default(),
            total_doc_len: 10,
            doc_count: 1,
            doc_lens: DocLenTable::from_iter([(7, 10)]),
            cold_manifest,
            hot_buckets: HotSparseBuckets::new(),
        }
    }

    struct MockColdSparseTier {
        segment: Vec<u8>,
        reads: AtomicUsize,
    }

    impl ColdVectorTierPort for MockColdSparseTier {
        fn scheme(&self) -> ErasureScheme {
            ErasureScheme::RS_2_1
        }

        fn seal_segment(&self, _segment_id: SegmentId, _bytes: &[u8]) -> Result<StripeManifest> {
            unreachable!("seal_segment not used in cold read test")
        }

        fn read_range_direct(
            &self,
            _manifest: &StripeManifest,
            offset: u64,
            length: u64,
            expected_digest: Option<[u8; 32]>,
            output: &mut dyn Write,
        ) -> Result<u64> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let start = offset as usize;
            let end = start + (length as usize);
            let slice = &self.segment[start..end];
            if let Some(expected) = expected_digest {
                assert_eq!(*blake3::hash(slice).as_bytes(), expected);
            }
            output.write_all(slice)?;
            Ok(length)
        }
    }

    #[test]
    fn hot_sparse_buckets_enforces_capacity_and_clock_eviction() {
        let disabled = HotSparseBuckets::with_capacity(0);
        let b_zero = Arc::new(BTreeMap::from([(0, Arc::new(sample_posting_list(1, 1.0)))]));
        let inserted = disabled.insert_if_absent(0, Arc::clone(&b_zero));
        assert!(Arc::ptr_eq(&inserted, &b_zero));
        assert_eq!(disabled.len(), 0);
        assert!(disabled.get(0).is_none());

        let small = HotSparseBuckets::with_capacity(2);
        let b0 = Arc::new(BTreeMap::from([(0, Arc::new(sample_posting_list(1, 1.0)))]));
        let b1 = Arc::new(BTreeMap::from([(1, Arc::new(sample_posting_list(2, 2.0)))]));
        let b1_dup = Arc::new(BTreeMap::from([(1, Arc::new(sample_posting_list(9, 9.0)))]));
        let b2 = Arc::new(BTreeMap::from([(2, Arc::new(sample_posting_list(3, 3.0)))]));

        small.insert_if_absent(0, Arc::clone(&b0));
        small.insert_if_absent(1, Arc::clone(&b1));
        let existing = small.insert_if_absent(1, b1_dup);
        assert!(Arc::ptr_eq(&existing, &b1));
        assert_eq!(small.len(), 2);

        small.insert_if_absent(2, Arc::clone(&b2));
        assert_eq!(small.len(), 2);
        assert!(!small.contains_bucket(0));
        assert!(small.contains_bucket(1));
        assert!(small.contains_bucket(2));

        // Second-chance CLOCK eviction: accessing bucket 0 under read() keeps it alive
        // when bucket 2 arrives, evicting unreferenced bucket 1 instead.
        let clock = HotSparseBuckets::with_capacity(2);
        clock.insert_if_absent(0, Arc::clone(&b0));
        clock.insert_if_absent(1, Arc::clone(&b1));
        let hit0 = clock.get(0).expect("hot bucket 0");
        assert!(Arc::ptr_eq(&hit0, &b0));
        clock.insert_if_absent(2, Arc::clone(&b2));
        assert_eq!(clock.len(), 2);
        assert!(clock.contains_bucket(0));
        assert!(!clock.contains_bucket(1));
        assert!(clock.contains_bucket(2));

        let bounded = HotSparseBuckets::new();
        let total = MAX_HOT_SPARSE_BUCKETS + 5;
        for bucket_id in 0..total as u32 {
            let bucket = Arc::new(BTreeMap::from([(
                bucket_id,
                Arc::new(sample_posting_list(u64::from(bucket_id) + 1, 1.0)),
            )]));
            bounded.insert_if_absent(bucket_id, bucket);
        }
        assert_eq!(bounded.len(), MAX_HOT_SPARSE_BUCKETS);
        for evicted in 0..5u32 {
            assert!(!bounded.contains_bucket(evicted));
        }
        for retained in 5..total as u32 {
            assert!(bounded.contains_bucket(retained));
        }
    }

    #[test]
    fn hot_sparse_buckets_concurrent_reads_pin_hot_entries() {
        let buckets = HotSparseBuckets::with_capacity(4);
        for id in 0..4u32 {
            let bucket = Arc::new(BTreeMap::from([(
                id,
                Arc::new(sample_posting_list(u64::from(id) + 1, 1.0)),
            )]));
            buckets.insert_if_absent(id, bucket);
        }

        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|s| {
            for _ in 0..4 {
                let buckets_ref = &buckets;
                let bar_ref = &barrier;
                s.spawn(move || {
                    bar_ref.wait();
                    assert!(buckets_ref.get(0).is_some());
                    assert!(buckets_ref.get(2).is_some());
                });
            }
        });

        for id in [10u32, 11] {
            let bucket = Arc::new(BTreeMap::from([(
                id,
                Arc::new(sample_posting_list(u64::from(id) + 1, 1.0)),
            )]));
            buckets.insert_if_absent(id, bucket);
        }
        assert_eq!(buckets.len(), 4);
        assert!(buckets.contains_bucket(0));
        assert!(buckets.contains_bucket(2));
        assert!(!buckets.contains_bucket(1));
        assert!(!buckets.contains_bucket(3));
    }

    #[test]
    fn open_sparse_index_builds_dense_doc_len_table() -> Result<()> {
        let (_dir, store) = open_temp_store("hybrid-doclen-table.img")?;
        let table_id = TableId(19);
        let spec = SparseIndexSpec {
            name: "bm25_body".into(),
            attribute: "body".into(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: contracts::table::SparseTokenizerMode::UnicodeWordCjk2Gram,
        };
        let sidx_id = keys::deterministic_index_id(&spec.name);

        store.transaction_wait(Duration::from_secs(5), |tx| {
            let meta = SparseIndexMeta {
                version: 3,
                total_doc_len: 42,
                doc_count: 3,
            };
            tx.put(&keys::sparse_meta_key(table_id, sidx_id)?, &meta.encode())?;
            for (doc_id, len) in [(0u32, 12u32), (1, 18), (2, 12)] {
                let rec = SparseDocRecord {
                    doc_len: len,
                    term_ids: vec![1],
                };
                tx.put(
                    &keys::sparse_doc_key(table_id, sidx_id, doc_id)?,
                    &rec.encode()?,
                )?;
            }
            Ok(())
        })?;

        let engine = TableEngine::new(store.clone());
        let snap = store.snapshot()?;
        let cached = engine.get_or_open_sparse_index(&snap, table_id, &spec)?;
        assert_eq!(cached.doc_count, 3);
        assert_eq!(cached.doc_lens.len(), 3);
        assert_eq!(cached.doc_lens.get(0), Some(12));
        assert_eq!(cached.doc_lens.get(1), Some(18));
        assert_eq!(cached.doc_lens.get(2), Some(12));
        assert_eq!(cached.doc_lens.sparse_len(), 0);
        assert_eq!(cached.doc_lens.dense_slice(), &[12, 18, 12]);
        Ok(())
    }

    #[test]
    fn try_load_extent_snap_and_sparse_hot_load_single_lookup() -> Result<()> {
        let (_dir, store) = open_temp_store("hybrid-hot-single.img")?;
        let table_id = TableId(11);
        let sidx_id = 42;
        let term_id = 5u32;
        let bucket_id = keys::sparse_bucket_id(term_id);
        let present_key = keys::sparse_extent_key(table_id, sidx_id, bucket_id)?;
        let missing_key = keys::sparse_extent_key(table_id, sidx_id, bucket_id + 1)?;
        let encoded_bucket =
            encode_sparse_bucket(&BTreeMap::from([(term_id, sample_posting_list(7, 1.5))]))?;

        store.transaction_wait(Duration::from_secs(5), |tx| {
            let addr = tx.append_bytes(&encoded_bucket)?;
            let ext = ExtentRef {
                address: addr,
                byte_len: encoded_bucket.len() as u32,
                flags: 0,
            };
            tx.put(&present_key, &ext.encode())?;
            Ok(())
        })?;

        let snap = store.snapshot()?;
        assert!(try_load_extent_snap(&snap, &missing_key)?.is_none());
        let (_ext, loaded_bytes) =
            try_load_extent_snap(&snap, &present_key)?.expect("present extent");
        assert_eq!(loaded_bytes, encoded_bucket);

        let engine = TableEngine::new(store.clone());
        let cached = test_cached_sparse_index(None);
        assert!(
            cached
                .get_or_load_posting_list(&engine, &snap, table_id, sidx_id, term_id + 1)?
                .is_none()
        );
        let first = cached
            .get_or_load_posting_list(&engine, &snap, table_id, sidx_id, term_id)?
            .expect("hot posting list");
        let second = cached
            .get_or_load_posting_list(&engine, &snap, table_id, sidx_id, term_id)?
            .expect("cached hot posting list");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.doc_freq, 1);
        Ok(())
    }

    #[test]
    fn cold_sparse_cache_hit_reuses_arc_posting_list_zero_copy() -> Result<()> {
        let (_dir, store) = open_temp_store("hybrid-cold-zero-copy.img")?;
        let table_id = TableId(12);
        let sidx_id = 77;
        let term_id = 7u32;
        let bucket_id = keys::sparse_bucket_id(term_id);
        let segment =
            encode_sparse_bucket(&BTreeMap::from([(term_id, sample_posting_list(7, 2.5))]))?;
        let digest = *blake3::hash(&segment).as_bytes();
        let shard_bytes = segment.len().div_ceil(2) as u64;
        let shards = (0..3u8)
            .map(|i| ShardPlacement {
                shard_index: i,
                replica: ReplicaId([i + 1; 16]),
                node: format!("node-{i:02}"),
                digest: ShardDigest::from_bytes(&[i + 1]),
            })
            .collect();
        let segment_id = SegmentId([5u8; 16]);
        let cold_manifest = Arc::new(ColdSparseManifest {
            segment_id,
            stripe_manifest: StripeManifest {
                version: StripeManifest::VERSION,
                segment: segment_id,
                group: ReplicaGroupId([9u8; 16]),
                manifest_epoch: 1,
                scheme: ErasureScheme::RS_2_1,
                segment_bytes: segment.len() as u64,
                shard_bytes,
                segment_digest: ShardDigest::from_bytes(&segment),
                shards,
                state: StripeState::Sealed,
                hot_local_released: true,
            },
            buckets: BTreeMap::from([(
                bucket_id,
                ColdSparseExtent {
                    offset: 0,
                    byte_len: segment.len() as u32,
                    digest,
                },
            )]),
        });

        let tier = Arc::new(MockColdSparseTier {
            segment,
            reads: AtomicUsize::new(0),
        });
        let engine = TableEngine::new(store.clone()).with_cold_tier(tier.clone());
        let cached = test_cached_sparse_index(Some(cold_manifest));
        let snap = store.snapshot()?;

        let first = cached
            .get_or_load_posting_list(&engine, &snap, table_id, sidx_id, term_id)?
            .expect("cold miss loads posting list");
        let second = cached
            .get_or_load_posting_list(&engine, &snap, table_id, sidx_id, term_id)?
            .expect("cold hit returns cached posting list");

        assert_eq!(tier.reads.load(Ordering::Relaxed), 1);
        assert!(Arc::ptr_eq(&first, &second));
        let perf = engine.vector_perf_metrics();
        assert_eq!(perf.cold_cache_misses_total, 1);
        assert_eq!(perf.cold_cache_hits_total, 1);
        Ok(())
    }

    #[test]
    fn hot_sparse_buckets_shard_across_16_padded_shards_and_bound_capacity() {
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<ClockCache<u32, HotSparseBucket>>>>(),
            model::CACHE_LINE_ALIGN
        );
        let sharded = HotSparseBuckets::with_capacity(64);
        assert_eq!(sharded.shard_mask, HOT_SPARSE_SHARDS - 1);

        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            for t in 0..8u32 {
                let cache = &sharded;
                let bar = &barrier;
                s.spawn(move || {
                    bar.wait();
                    for step in 0..64u32 {
                        let id = t * 64 + step;
                        let bucket = Arc::new(BTreeMap::from([(
                            id,
                            Arc::new(sample_posting_list(u64::from(id) + 1, 1.0)),
                        )]));
                        let inserted = cache.insert_if_absent(id, bucket);
                        assert!(inserted.contains_key(&id));
                        if let Some(hit) = cache.get(id) {
                            assert!(hit.contains_key(&id));
                        }
                    }
                });
            }
        });

        assert_eq!(sharded.len(), 64);
        for shard in &sharded.shards {
            assert_eq!(shard.read().len(), 4);
        }
    }
}
