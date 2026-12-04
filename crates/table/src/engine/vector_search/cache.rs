//! `CachedSpfreshIndex` lifecycle, generation validation, hot posting prefetch, and list selection.

use super::{
    list_cache::{CachedPostingEntry, MAX_CACHED_LISTS, ShardedBoundedListMap},
    record_maps::{PkPostingIndex, RecordToDocMap, RecordToKeyMap, scan_spfresh_record_maps},
};
use crate::{
    engine::{
        store_io,
        vector_tiering::{AtomicVectorPerfMetrics, ColdVectorManifest, load_cold_manifest_snap},
    },
    keys,
};
use contracts::table::TableId;
use model::Result;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use vector::{
    Error as VecError,
    spfresh::{CentroidDirectory, MicroBatchFusion, PostingList, PostingListId},
};
use volume::{Address, Snapshot, extent::ExtentRef};

/// Lock-free per-`(table_id, vidx_id)` generation counter for `CachedSpfreshIndex` validation.
#[derive(Debug)]
pub(crate) struct SpfreshIndexGeneration {
    pub(crate) epoch: AtomicU64,
    pub(crate) min_store_gen: AtomicU64,
}

impl Default for SpfreshIndexGeneration {
    fn default() -> Self {
        Self {
            epoch: AtomicU64::new(1),
            min_store_gen: AtomicU64::new(0),
        }
    }
}

impl SpfreshIndexGeneration {
    #[inline]
    pub(crate) fn bump(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    pub(crate) fn bump_at(&self, store_gen: u64) {
        self.min_store_gen.fetch_max(store_gen, Ordering::AcqRel);
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }
}

/// Cached SPFresh `CentroidDirectory`, lazy codes-only `PostingList` cache, optional
/// `ColdVectorManifest`, `pk_ord -> (lists, vec_ids)` index, dense `record_id` maps,
/// and per-index `MicroBatchFusion` GEMM coalescer.
pub(crate) struct CachedSpfreshIndex {
    pub(super) gen_state: Arc<SpfreshIndexGeneration>,
    pub(super) cached_gen: u64,
    pub(super) store_generation: u64,
    pub(crate) directory: Arc<CentroidDirectory>,
    pub(super) cold_manifest: Option<Arc<ColdVectorManifest>>,
    lists: ShardedBoundedListMap,
    pub(super) pk_index: HashMap<Vec<u8>, PkPostingIndex>,
    pub(super) record_to_doc: RecordToDocMap,
    pub(super) record_to_key: RecordToKeyMap,
    pub(crate) microbatch: Arc<MicroBatchFusion>,
    vector_perf: Arc<AtomicVectorPerfMetrics>,
}

impl Drop for CachedSpfreshIndex {
    fn drop(&mut self) {
        self.vector_perf.retire_microbatch(self.microbatch.stats());
    }
}

impl CachedSpfreshIndex {
    pub(super) fn open(
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
        gen_state: Arc<SpfreshIndexGeneration>,
        cached_gen: u64,
        store_generation: u64,
        vector_perf: Arc<AtomicVectorPerfMetrics>,
    ) -> Result<Option<Self>> {
        let Some(directory) = store_io::load_centroid_directory(snap, table_id, vidx_id)? else {
            return Ok(None);
        };
        let cold_manifest = load_cold_manifest_snap(snap, table_id, vidx_id)?.map(Arc::new);
        let maps = scan_spfresh_record_maps(snap, table_id, vidx_id)?;
        let initial_cap = nlist_hint(&maps.pk_index);

        Ok(Some(Self {
            gen_state,
            cached_gen,
            store_generation,
            directory: Arc::new(directory),
            cold_manifest,
            lists: ShardedBoundedListMap::with_capacity(MAX_CACHED_LISTS, initial_cap),
            pk_index: maps.pk_index,
            record_to_doc: maps.record_to_doc,
            record_to_key: maps.record_to_key,
            microbatch: Arc::new(MicroBatchFusion::default()),
            vector_perf,
        }))
    }

    #[inline]
    pub(super) fn is_valid_for(&self, snap_gen: u64) -> bool {
        self.gen_state.epoch.load(Ordering::Acquire) == self.cached_gen
            && self.store_generation <= snap_gen
    }

    fn collect_missing_hot_lists(&self, list_ids: &[PostingListId]) -> Vec<PostingListId> {
        let mut missing: Vec<PostingListId> = Vec::new();
        let mut seen: HashSet<PostingListId> = HashSet::with_capacity(list_ids.len());
        for &list_id in list_ids {
            if !seen.insert(list_id) {
                continue;
            }
            if self.lists.shard(list_id).read().get(&list_id).is_some() {
                continue;
            }
            if self
                .cold_manifest
                .as_ref()
                .is_some_and(|m| m.lists.contains_key(&list_id))
            {
                continue;
            }
            missing.push(list_id);
        }
        missing
    }

    /// Prefetches all uncached hot `PostingList` extents in a single `read_physical_ranges_batch` call.
    pub(crate) fn prefetch_hot_entries(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
        list_ids: &[PostingListId],
    ) -> Result<()> {
        if list_ids.is_empty() {
            return Ok(());
        }
        let missing = self.collect_missing_hot_lists(list_ids);
        if missing.is_empty() {
            return Ok(());
        }

        struct PendingListMeta {
            list_id: PostingListId,
            raw_base_addr: Option<Address>,
            raw_byte_len: u32,
        }
        let mut meta = Vec::with_capacity(missing.len());
        let mut ranges: Vec<(Address, u32)> = Vec::with_capacity(missing.len());
        for list_id in missing {
            let list_key = keys::vec_list_extent_key(table_id, vidx_id, list_id)?;
            let Some(raw_list_ref) = snap.get(&list_key)? else {
                continue;
            };
            let list_ext = ExtentRef::decode(&raw_list_ref)?;
            let raw_key = keys::vec_raw_extent_key(table_id, vidx_id, list_id)?;
            let (raw_base_addr, raw_byte_len) = match snap.get(&raw_key)? {
                Some(raw_ref) => {
                    let ext = ExtentRef::decode(&raw_ref)?;
                    (Some(ext.address), ext.byte_len)
                }
                None => (None, 0),
            };
            ranges.push((list_ext.address, list_ext.byte_len));
            meta.push(PendingListMeta {
                list_id,
                raw_base_addr,
                raw_byte_len,
            });
        }
        if ranges.is_empty() {
            return Ok(());
        }

        let payloads = snap.read_physical_ranges_batch(&ranges)?;
        let mut entries = Vec::with_capacity(meta.len());
        for (info, bytes) in meta.into_iter().zip(payloads) {
            let mut list = PostingList::decode(&bytes)?;
            list.raw_vecs.clear();
            list.raw_vecs.shrink_to_fit();
            entries.push((
                info.list_id,
                CachedPostingEntry {
                    list: Arc::new(list),
                    raw_base_addr: info.raw_base_addr,
                    raw_byte_len: info.raw_byte_len,
                },
            ));
        }

        self.lists.insert_missing_batch(entries);
        Ok(())
    }

    pub(super) fn get_or_load_hot_entry(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
        list_id: PostingListId,
    ) -> Result<CachedPostingEntry> {
        if let Some(cached) = self.lists.get(list_id) {
            return Ok(cached);
        }
        let loaded = store_io::load_posting_list_codes_only(snap, table_id, vidx_id, list_id)?;
        let entry = CachedPostingEntry {
            list: Arc::new(loaded.list),
            raw_base_addr: loaded.raw_base_addr,
            raw_byte_len: loaded.raw_byte_len,
        };
        Ok(self.lists.get_or_insert(list_id, entry))
    }

    #[cfg(test)]
    pub(crate) fn cached_list_count(&self) -> usize {
        self.lists.len()
    }

    #[cfg(test)]
    pub(crate) fn cached_raw_vecs_bytes(&self) -> usize {
        self.lists.raw_vecs_bytes()
    }
}

pub(super) fn select_target_list_ids(
    dir: &CentroidDirectory,
    query: &[f32],
    nprobe: usize,
    candidate_lists: Option<&[PostingListId]>,
) -> Result<Vec<PostingListId>> {
    if nprobe == 0 || dir.entries.is_empty() || query.len() != dir.config.dim {
        return Ok(Vec::new());
    }
    let mut dists: Vec<(f32, PostingListId)> = Vec::with_capacity(nprobe.min(dir.entries.len()));
    match candidate_lists {
        None => dir.top_nprobe(query, nprobe, &mut dists),
        Some(lists) => {
            if lists.is_empty() {
                return Ok(Vec::new());
            }
            let mut seen = HashSet::with_capacity(lists.len());
            for &list_id in lists {
                if !seen.insert(list_id) {
                    continue;
                }
                let entry = dir.entry(list_id).ok_or(VecError::InvalidArgument(
                    "candidate posting list id not found in directory".into(),
                ))?;
                let d = dir.config.metric.distance(query, &entry.centroid);
                dists.push((d, list_id));
            }
            let probe = nprobe.min(dists.len());
            if probe < dists.len() {
                dists.select_nth_unstable_by(probe - 1, |a, b| {
                    a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
                });
                dists.truncate(probe);
            }
        }
    }
    Ok(dists.into_iter().map(|(_, lid)| lid).collect())
}

fn nlist_hint(pk_index: &HashMap<Vec<u8>, PkPostingIndex>) -> usize {
    pk_index
        .values()
        .map(|entry| entry.lists.len())
        .max()
        .unwrap_or(0)
}

pub(crate) struct LoadedSearchList {
    pub(crate) list: Arc<PostingList>,
    pub(crate) raw_base_addr: Option<Address>,
    pub(crate) raw_byte_len: u32,
    pub(crate) is_cold: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            codec::SpfreshMapEntry,
            vector_search::{
                list_cache::{BoundedListMap, LIST_CACHE_SHARDS},
                record_maps::DENSE_RECORD_TO_DOC_LIMIT,
            },
            vector_tiering::ColdListExtent,
        },
        test_support::{dummy_stripe_manifest, temp_store, tkey},
    };
    use contracts::replication::SegmentId;
    use model::CachePadded;
    use parking_lot::RwLock;
    use std::{collections::BTreeMap, time::Duration};
    use vector::{DistanceMetric, QuantizerKind, spfresh::SpfreshConfig};

    fn test_cfg() -> SpfreshConfig {
        SpfreshConfig::new(4, DistanceMetric::Cosine, QuantizerKind::RaBitQ4)
    }
    fn mk_entry(cfg: &SpfreshConfig, lid: PostingListId) -> CachedPostingEntry {
        CachedPostingEntry {
            list: Arc::new(PostingList::new(cfg, lid, 1, vec![0.0; cfg.dim])),
            raw_base_addr: None,
            raw_byte_len: 0,
        }
    }
    fn mk_idx(max: usize, cold: &[PostingListId]) -> Result<CachedSpfreshIndex> {
        let cold_manifest = (!cold.is_empty()).then(|| {
            let seg = SegmentId([3u8; 16]);
            let lists = cold
                .iter()
                .map(|&l| {
                    (
                        l,
                        ColdListExtent {
                            offset: 0,
                            byte_len: 1,
                            digest: [0; 32],
                            raw_offset: 0,
                            raw_byte_len: 0,
                            raw_digest: [0; 32],
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>();
            Arc::new(ColdVectorManifest {
                segment_id: seg,
                stripe_manifest: dummy_stripe_manifest(seg, 1, 1, &[1]),
                lists,
            })
        });
        Ok(CachedSpfreshIndex {
            gen_state: Arc::default(),
            cached_gen: 1,
            store_generation: 0,
            directory: Arc::new(CentroidDirectory::new(test_cfg())?),
            cold_manifest,
            lists: ShardedBoundedListMap::with_capacity(max, 0),
            pk_index: HashMap::new(),
            record_to_doc: RecordToDocMap::from_pairs(&[]),
            record_to_key: RecordToKeyMap::from_pairs(vec![]),
            microbatch: Arc::default(),
            vector_perf: Arc::default(),
        })
    }

    #[test]
    fn record_to_doc_prefetch_clock_sharding_and_doc_map_join() -> Result<()> {
        let sparse_id = (DENSE_RECORD_TO_DOC_LIMIT as u64) + 77;
        let rmap = RecordToDocMap::from_pairs(&[(0, 10), (5, 42), (sparse_id, 999)]);
        for (k, v) in [
            (0, Some(10)),
            (1, None),
            (5, Some(42)),
            (sparse_id, Some(999)),
            (sparse_id + 1, None),
        ] {
            assert_eq!(rmap.get(k), v);
        }

        let (cfg, cached) = (test_cfg(), mk_idx(8, &[4])?);
        cached
            .lists
            .shard(2)
            .write()
            .insert_missing(2, mk_entry(&cfg, 2));
        assert_eq!(
            cached.collect_missing_hot_lists(&[5, 2, 5, 3, 4, 3, 1, 5]),
            vec![5, 3, 1]
        );

        let (_dir, store) = temp_store("spfresh-cache.img", 32 << 20)?;
        let (tid, vidx) = (TableId(31), 7);
        let dir_bytes = CentroidDirectory::new(cfg.clone())?.encode()?;
        store.transaction_wait(Duration::from_secs(5), |tx| {
            for lid in 0..4u32 {
                let bytes = PostingList::new(&cfg, lid, 1, vec![1.0, 0.0, 0.0, 0.0]).encode()?;
                let address = tx.append_bytes(&bytes)?;
                tx.put(
                    &keys::vec_list_extent_key(tid, vidx, lid)?,
                    &ExtentRef {
                        address,
                        byte_len: bytes.len() as u32,
                        flags: 0,
                    }
                    .encode(),
                )?;
            }
            tx.put(&keys::spfresh_dir_key(tid, vidx)?, &dir_bytes)?;
            tx.put(&keys::doc_seq_key(tid)?, &1000u32.to_be_bytes())
        })?;
        let snap = store.snapshot()?;
        cached.prefetch_hot_entries(&snap, tid, vidx, &[1, 1, 3, 1, 2, 4])?;
        assert!(
            cached.cached_list_count() == 3
                && cached.lists.get(1).is_some()
                && cached.lists.get(4).is_none()
        );

        // Bounded CLOCK eviction pins hot lists under read lock + 16-shard alignment & clear.
        let bounded = mk_idx(3, &[])?;
        {
            let mut m = bounded.lists.shard(10).write();
            for id in [10, 20, 30] {
                m.insert_missing(id, mk_entry(&cfg, id));
            }
        }
        assert!(bounded.lists.get(10).is_some());
        {
            let mut m = bounded.lists.shard(40).write();
            m.insert_missing(40, mk_entry(&cfg, 40));
            assert!(m.contains_key(&10) && !m.contains_key(&20));
            m.insert_missing(50, mk_entry(&cfg, 50));
            assert!(m.contains_key(&10) && !m.contains_key(&30));
        }
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<BoundedListMap>>>(),
            model::CACHE_LINE_ALIGN
        );
        let sh = mk_idx(MAX_CACHED_LISTS, &[])?;
        sh.lists.insert_missing_batch(
            (0..(MAX_CACHED_LISTS + 64) as u32)
                .map(|l| (l, mk_entry(&cfg, l)))
                .collect(),
        );
        assert!(
            sh.cached_list_count() == MAX_CACHED_LISTS
                && sh
                    .lists
                    .shards
                    .iter()
                    .all(|s| s.read().len() == MAX_CACHED_LISTS / LIST_CACHE_SHARDS)
        );
        sh.lists.clear();
        assert_eq!(sh.cached_list_count(), 0);

        // Multi-page sequential doc_map join.
        for start in (0..160u32).step_by(40) {
            store.transaction_wait(Duration::from_secs(5), |tx| {
                for i in start..(start + 40).min(160) {
                    let comp = tkey(&format!("pk-{i:04}"), None).encode_composite_key()?;
                    if i % 11 != 0 {
                        tx.put(&keys::doc_map_key(tid, &comp)?, &(i + 1).to_be_bytes())?;
                    }
                    if i % 7 != 0 {
                        tx.put(
                            &keys::spfresh_map_key(tid, vidx, &comp)?,
                            &SpfreshMapEntry {
                                record_id: u64::from(i),
                                list_id: i % 4,
                                version: 1,
                                pk_hash: u64::from(i),
                            }
                            .encode(),
                        )?;
                    }
                }
                Ok(())
            })?;
        }
        let snap2 = store.snapshot()?;
        let opened = CachedSpfreshIndex::open(
            &snap2,
            tid,
            vidx,
            Arc::default(),
            1,
            snap2.generation(),
            Arc::default(),
        )?
        .unwrap();
        for i in 0..160u32 {
            let (hd, hv, rid) = (i % 11 != 0, i % 7 != 0, u64::from(i));
            assert_eq!(
                opened.record_to_key.get(rid),
                hv.then(|| tkey(&format!("pk-{i:04}"), None)).as_ref()
            );
            assert_eq!(opened.record_to_doc.get(rid), (hv && hd).then_some(i + 1));
        }
        Ok(())
    }
}
