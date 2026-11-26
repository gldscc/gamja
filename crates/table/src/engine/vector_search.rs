//! Hybrid filtered vector search across hot `vec_delta` B+Tree entries and SPFresh posting lists.

use crate::{
    engine::{
        TableEngine,
        codec::{
            SpfreshMapEntry, corrupt, decode_row_from_snapshot, decode_spfresh_table_key,
            decode_vec_delta_into, to_vector_metric,
        },
        projection::{enforce_split_range_snapshot, key_matches_partition},
        store_io::{self, scan_snapshot_prefix},
        vector_tiering::{ColdVectorManifest, decode_raw_slice_to_f32, load_cold_manifest_snap},
    },
    expr::CompiledFilter,
    keys,
};
use contracts::table::{
    KeyScalar, TableId, TableKey, VectorQueryReq, VectorQueryResp, VectorSearchHit,
};
use model::{Error, Result};
use parking_lot::RwLock;
use std::{
    cell::RefCell,
    cmp::Ordering,
    collections::{BinaryHeap, HashMap, HashSet},
    sync::Arc,
    sync::atomic::Ordering as AtomicOrdering,
};
use vector::{
    DistanceMetric, QuantizerKind, SearchHit, SearchParams, SearchScratch,
    spfresh::{
        CentroidDirectory, PostingList, PostingListId, VectorRecordId, search_spfresh_with_rerank,
    },
};
use volume::{Address, Snapshot};

thread_local! {
    static SEARCH_SCRATCH: RefCell<SearchScratch> = RefCell::new(SearchScratch::new());
}

fn with_search_scratch<R>(f: impl FnOnce(&mut SearchScratch) -> Result<R>) -> Result<R> {
    SEARCH_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut scratch) => f(&mut scratch),
        Err(_) => {
            let mut fallback = SearchScratch::new();
            f(&mut fallback)
        }
    })
}

pub(crate) struct PkPostingIndex {
    lists: Vec<PostingListId>,
    vec_ids: Vec<VectorRecordId>,
    vec_lists: Vec<PostingListId>,
}

#[derive(Clone)]
pub(crate) struct CachedPostingEntry {
    list: Arc<PostingList>,
    raw_base_addr: Option<Address>,
    raw_byte_len: u32,
}

/// Cached SPFresh `CentroidDirectory`, lazy codes-only `PostingList` cache, optional
/// `ColdVectorManifest`, and `pk_ord -> (lists, vec_ids)` index.
pub(crate) struct CachedSpfreshIndex {
    global_version: u64,
    directory: Arc<CentroidDirectory>,
    cold_manifest: Option<Arc<ColdVectorManifest>>,
    lists: RwLock<HashMap<PostingListId, CachedPostingEntry>>,
    pk_index: HashMap<Vec<u8>, PkPostingIndex>,
}

impl CachedSpfreshIndex {
    fn open(snap: &Snapshot, table_id: TableId, vidx_id: u32) -> Result<Option<Self>> {
        let Some(directory) = store_io::load_centroid_directory(snap, table_id, vidx_id)? else {
            return Ok(None);
        };
        let cold_manifest = load_cold_manifest_snap(snap, table_id, vidx_id)?.map(Arc::new);
        let mut grouped: HashMap<Vec<u8>, Vec<(VectorRecordId, PostingListId)>> = HashMap::new();
        let map_prefix = keys::spfresh_map_prefix(table_id, vidx_id)?;
        scan_snapshot_prefix(snap, &map_prefix, None, true, |k, v| {
            let key = keys::decode_spfresh_map_key(table_id, vidx_id, k)?;
            let entry = SpfreshMapEntry::decode(v)?;
            let pk_ord = key.pk.encode_order_key()?;
            grouped
                .entry(pk_ord)
                .or_default()
                .push((entry.record_id, entry.list_id));
            Ok(true)
        })?;

        let mut pk_index = HashMap::with_capacity(grouped.len());
        for (pk_ord, mut pairs) in grouped {
            pairs.sort_unstable_by_key(|&(id, _)| id);
            let vec_ids: Vec<VectorRecordId> = pairs.iter().map(|&(id, _)| id).collect();
            let vec_lists: Vec<PostingListId> = pairs.iter().map(|&(_, lid)| lid).collect();
            let mut lists = vec_lists.clone();
            lists.sort_unstable();
            lists.dedup();
            pk_index.insert(
                pk_ord,
                PkPostingIndex {
                    lists,
                    vec_ids,
                    vec_lists,
                },
            );
        }

        Ok(Some(Self {
            global_version: directory.global_version,
            directory: Arc::new(directory),
            cold_manifest,
            lists: RwLock::new(HashMap::new()),
            pk_index,
        }))
    }

    fn get_or_load_hot_entry(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
        list_id: PostingListId,
    ) -> Result<CachedPostingEntry> {
        if let Some(cached) = self.lists.read().get(&list_id) {
            return Ok(cached.clone());
        }
        let loaded = store_io::load_posting_list_codes_only(snap, table_id, vidx_id, list_id)?;
        let entry = CachedPostingEntry {
            list: Arc::new(loaded.list),
            raw_base_addr: loaded.raw_base_addr,
            raw_byte_len: loaded.raw_byte_len,
        };
        let mut map = self.lists.write();
        Ok(map.entry(list_id).or_insert(entry).clone())
    }

    #[cfg(test)]
    pub(crate) fn cached_list_count(&self) -> usize {
        self.lists.read().len()
    }

    #[cfg(test)]
    pub(crate) fn cached_raw_vecs_bytes(&self) -> usize {
        self.lists
            .read()
            .values()
            .map(|e| e.list.raw_vecs.capacity())
            .sum()
    }
}

struct LoadedSearchList {
    list: Arc<PostingList>,
    raw_base_addr: Option<Address>,
    raw_byte_len: u32,
    is_cold: bool,
}

#[derive(Clone)]
struct DeltaCandidate {
    score: f32,
    key: TableKey,
}

impl PartialEq for DeltaCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for DeltaCandidate {}

impl Ord for DeltaCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| cmp_table_key(&self.key, &other.key))
    }
}

impl PartialOrd for DeltaCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn cmp_table_key(a: &TableKey, b: &TableKey) -> Ordering {
    let pk_ord = a.pk.cmp_canonical(&b.pk).unwrap_or(Ordering::Equal);
    if pk_ord != Ordering::Equal {
        return pk_ord;
    }
    match (&a.sk, &b.sk) {
        (Some(sa), Some(sb)) => sa.cmp_canonical(sb).unwrap_or(Ordering::Equal),
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
    }
}

impl TableEngine {
    pub(crate) fn vector_query_impl(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        let vidx = schema
            .vector_indexes
            .iter()
            .find(|v| v.name == req.index_name)
            .ok_or(model::Error::InvalidArgument(
                "vector index not found in table",
            ))?;
        if req.vector.len() != vidx.dimension as usize {
            return Err(model::Error::InvalidArgument(
                "query vector dimension mismatches vector index",
            ));
        }

        let target_pk = match &req.partition_key {
            Some(pk_attr) => Some(pk_attr.as_key_scalar(schema.key_schema.partition_key.kind)?),
            None => None,
        };
        if req.consistent_read {
            let pk_bytes = target_pk
                .as_ref()
                .map(KeyScalar::encode_order_key)
                .transpose()?;
            self.bridge.read_fence(req.table_id, pk_bytes.as_deref())?;
        }

        let filter = req
            .filter
            .as_ref()
            .map(CompiledFilter::compile)
            .transpose()?;
        let snap = self.store.snapshot()?;
        if let Some(pk) = target_pk.as_ref() {
            enforce_split_range_snapshot(&snap, req.table_id, pk)?;
        }
        let vidx_id = keys::deterministic_index_id(&vidx.name);
        let metric = to_vector_metric(vidx.metric);

        let mut delta_shadowed: HashSet<TableKey> = HashSet::new();
        let mut candidates: Vec<(f32, TableKey)> = Vec::new();

        scan_hot_vec_delta(
            &snap,
            req.table_id,
            vidx_id,
            vidx.dimension as usize,
            metric,
            req,
            target_pk.as_ref(),
            &mut delta_shadowed,
            &mut candidates,
        )?;

        let probed_lists = self.scan_spfresh_index(
            &snap,
            vidx_id,
            req,
            target_pk.as_ref(),
            &delta_shadowed,
            &mut candidates,
        )?;

        candidates.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| cmp_table_key(&a.1, &b.1)));

        let mut hits = Vec::with_capacity(req.top_k);
        for (score, key) in candidates {
            if let Some(pk_filter) = &req.partition_key
                && !key_matches_partition(&key.pk, pk_filter, schema.key_schema.partition_key.kind)?
            {
                continue;
            }
            if !req.include_item && filter.is_none() {
                hits.push(VectorSearchHit {
                    key,
                    item: None,
                    score,
                });
                if hits.len() >= req.top_k {
                    break;
                }
                continue;
            }
            let r_key = keys::row_key(req.table_id, &key)?;
            let Some(raw_row) = snap.get(&r_key)? else {
                continue;
            };
            let mut item = decode_row_from_snapshot(&snap, &raw_row)?;
            if let Some(f) = &filter
                && !f.eval(&item)?
            {
                continue;
            }
            let out_item = if req.include_item {
                if !req.include_vector {
                    item.remove(&vidx.vector_attr);
                }
                Some(item)
            } else {
                None
            };
            hits.push(VectorSearchHit {
                key,
                item: out_item,
                score,
            });
            if hits.len() >= req.top_k {
                break;
            }
        }

        self.record_vector_query(req.table_id);
        Ok(VectorQueryResp { hits, probed_lists })
    }

    fn get_or_open_spfresh_index(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
    ) -> Result<Option<Arc<CachedSpfreshIndex>>> {
        let Some(disk_version) =
            store_io::peek_centroid_directory_version(snap, table_id, vidx_id)?
        else {
            self.spfresh_indexes.write().remove(&(table_id, vidx_id));
            return Ok(None);
        };

        if let Some(cached) = self.spfresh_indexes.read().get(&(table_id, vidx_id))
            && cached.global_version == disk_version
        {
            return Ok(Some(Arc::clone(cached)));
        }

        let Some(opened) = CachedSpfreshIndex::open(snap, table_id, vidx_id)? else {
            return Ok(None);
        };
        let opened = Arc::new(opened);
        let mut cache = self.spfresh_indexes.write();
        if let Some(existing) = cache.get(&(table_id, vidx_id))
            && existing.global_version == opened.global_version
        {
            return Ok(Some(Arc::clone(existing)));
        }
        cache.insert((table_id, vidx_id), Arc::clone(&opened));
        Ok(Some(opened))
    }

    fn scan_spfresh_index(
        &self,
        snap: &Snapshot,
        vidx_id: u32,
        req: &VectorQueryReq,
        target_pk: Option<&KeyScalar>,
        shadowed: &HashSet<TableKey>,
        candidates: &mut Vec<(f32, TableKey)>,
    ) -> Result<usize> {
        let Some(cached) = self.get_or_open_spfresh_index(snap, req.table_id, vidx_id)? else {
            return Ok(0);
        };
        let total_vecs: usize = cached
            .directory
            .entries
            .iter()
            .map(|e| e.count as usize)
            .sum();
        let nlist = cached.directory.entries.len();
        if total_vecs == 0 || nlist == 0 {
            return Ok(0);
        }

        let default_nprobe = nlist.clamp(1, 8);
        let nprobe = req.nprobe.unwrap_or(default_nprobe).min(nlist).max(1);
        let oversample = req.oversample.unwrap_or(4).max(1);
        let filter_multiplier = if req.filter.is_some() { 16 } else { 1 };

        if let Some(pk) = target_pk {
            let pk_ord = pk.encode_order_key()?;
            let Some(pk_entry) = cached.pk_index.get(&pk_ord) else {
                return Ok(0);
            };
            if shadowed.is_empty() {
                let search_k = req
                    .top_k
                    .saturating_mul(filter_multiplier)
                    .min(pk_entry.vec_ids.len())
                    .max(1);
                let (hits, probed) = self.run_spfresh_search(
                    snap,
                    &cached,
                    req.table_id,
                    vidx_id,
                    &req.vector,
                    SearchParams {
                        k: search_k,
                        nprobe,
                        oversample,
                    },
                    Some(&pk_entry.lists),
                    |id| pk_entry.vec_ids.binary_search(&id).is_ok(),
                )?;
                collect_hits(snap, req.table_id, vidx_id, &hits, shadowed, candidates)?;
                return Ok(probed);
            }

            let shadowed_ids = resolve_shadowed_ids(snap, req.table_id, vidx_id, shadowed)?;
            let mut active_count = 0usize;
            let mut active_lists = Vec::with_capacity(pk_entry.lists.len());
            for (&vid, &lid) in pk_entry.vec_ids.iter().zip(&pk_entry.vec_lists) {
                if !shadowed_ids.contains(&vid) {
                    active_count += 1;
                    active_lists.push(lid);
                }
            }
            if active_count == 0 {
                return Ok(0);
            }
            active_lists.sort_unstable();
            active_lists.dedup();
            let search_k = req
                .top_k
                .saturating_mul(filter_multiplier)
                .min(active_count)
                .max(1);
            let (hits, probed) = self.run_spfresh_search(
                snap,
                &cached,
                req.table_id,
                vidx_id,
                &req.vector,
                SearchParams {
                    k: search_k,
                    nprobe,
                    oversample,
                },
                Some(&active_lists),
                |id| !shadowed_ids.contains(&id) && pk_entry.vec_ids.binary_search(&id).is_ok(),
            )?;
            collect_hits(snap, req.table_id, vidx_id, &hits, shadowed, candidates)?;
            return Ok(probed);
        }

        if !shadowed.is_empty() && shadowed.len() <= 1024 {
            let shadowed_ids = resolve_shadowed_ids(snap, req.table_id, vidx_id, shadowed)?;
            let remaining = total_vecs.saturating_sub(shadowed_ids.len());
            if remaining == 0 {
                return Ok(0);
            }
            let search_k = req
                .top_k
                .saturating_mul(filter_multiplier)
                .min(remaining)
                .max(1);
            let (hits, probed) = self.run_spfresh_search(
                snap,
                &cached,
                req.table_id,
                vidx_id,
                &req.vector,
                SearchParams {
                    k: search_k,
                    nprobe,
                    oversample,
                },
                None,
                |id| !shadowed_ids.contains(&id),
            )?;
            collect_hits(snap, req.table_id, vidx_id, &hits, shadowed, candidates)?;
            return Ok(probed);
        }

        let search_k = req
            .top_k
            .saturating_mul(filter_multiplier)
            .saturating_add(shadowed.len())
            .min(total_vecs)
            .max(req.top_k.min(total_vecs));
        let (hits, probed) = self.run_spfresh_search(
            snap,
            &cached,
            req.table_id,
            vidx_id,
            &req.vector,
            SearchParams {
                k: search_k,
                nprobe,
                oversample,
            },
            None,
            |_| true,
        )?;
        collect_hits(snap, req.table_id, vidx_id, &hits, shadowed, candidates)?;
        Ok(probed)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_spfresh_search<F>(
        &self,
        snap: &Snapshot,
        cached: &CachedSpfreshIndex,
        table_id: TableId,
        vidx_id: u32,
        query: &[f32],
        params: SearchParams,
        candidate_lists: Option<&[PostingListId]>,
        allow_id: F,
    ) -> Result<(Vec<SearchHit>, usize)>
    where
        F: FnMut(u64) -> bool,
    {
        let dim = cached.directory.config.dim;
        let raw_encoding = cached.directory.config.raw_encoding;
        let raw_stride = raw_encoding.bytes_per_vec(dim);
        let loaded_meta: RefCell<HashMap<PostingListId, LoadedSearchList>> = RefCell::new(
            HashMap::with_capacity(params.nprobe.min(cached.directory.entries.len())),
        );

        let (hits, probed) = with_search_scratch(|scratch| {
            search_spfresh_with_rerank(
                &cached.directory,
                query,
                params,
                candidate_lists,
                allow_id,
                |list_id| {
                    if let Some(cold_manifest) = cached.cold_manifest.as_ref()
                        && cold_manifest.lists.contains_key(&list_id)
                    {
                        let list =
                            self.load_cold_posting_list(table_id, vidx_id, cold_manifest, list_id)?;
                        loaded_meta.borrow_mut().insert(
                            list_id,
                            LoadedSearchList {
                                list: Arc::clone(&list),
                                raw_base_addr: None,
                                raw_byte_len: 0,
                                is_cold: true,
                            },
                        );
                        return Ok(list);
                    }
                    let entry = cached.get_or_load_hot_entry(snap, table_id, vidx_id, list_id)?;
                    loaded_meta.borrow_mut().insert(
                        list_id,
                        LoadedSearchList {
                            list: Arc::clone(&entry.list),
                            raw_base_addr: entry.raw_base_addr,
                            raw_byte_len: entry.raw_byte_len,
                            is_cold: false,
                        },
                    );
                    Ok(entry.list)
                },
                |targets, out_f32| {
                    let meta = loaded_meta.borrow();
                    let mut hot_targets: Vec<(usize, Address)> = Vec::new();
                    let mut cold_targets: Vec<(usize, PostingListId, usize)> = Vec::new();

                    for (out_idx, &(list_id, slot, record_id)) in targets.iter().enumerate() {
                        let info = meta.get(&list_id).ok_or(Error::NotFound)?;
                        if info.list.record_ids.get(slot) != Some(&record_id) {
                            return Err(corrupt("rerank slot record_id mismatch"));
                        }
                        if info.is_cold {
                            cold_targets.push((out_idx, list_id, slot));
                        } else {
                            let base_addr = info.raw_base_addr.ok_or_else(|| {
                                corrupt("hot posting list missing companion raw extent")
                            })?;
                            let end_byte = (slot + 1)
                                .checked_mul(raw_stride)
                                .ok_or_else(|| corrupt("hot raw vector offset overflow"))?;
                            if end_byte > info.raw_byte_len as usize {
                                return Err(corrupt("hot raw vector slot out of bounds"));
                            }
                            let offset =
                                base_addr
                                    .offset
                                    .checked_add((slot * raw_stride) as u32)
                                    .ok_or_else(|| corrupt("hot raw extent address overflow"))?;
                            let addr = Address {
                                offset,
                                ..base_addr
                            };
                            hot_targets.push((out_idx, addr));
                        }
                    }

                    if !hot_targets.is_empty() {
                        let mut raw_buf = vec![0u8; hot_targets.len() * raw_stride];
                        let mut batch: Vec<(Address, &mut [u8])> = hot_targets
                            .iter()
                            .zip(raw_buf.chunks_exact_mut(raw_stride))
                            .map(|(&(_, addr), slot_buf)| (addr, slot_buf))
                            .collect();
                        snap.read_bytes_batch(&mut batch)?;
                        for (&(out_idx, _), raw_slice) in
                            hot_targets.iter().zip(raw_buf.chunks_exact(raw_stride))
                        {
                            decode_raw_slice_to_f32(
                                raw_encoding,
                                raw_slice,
                                &mut out_f32[out_idx * dim..(out_idx + 1) * dim],
                            );
                        }
                    }

                    if !cold_targets.is_empty() {
                        let cold_manifest = cached.cold_manifest.as_ref().ok_or(Error::NotFound)?;
                        self.fetch_cold_raw_vectors(
                            cold_manifest,
                            raw_encoding,
                            dim,
                            &cold_targets,
                            out_f32,
                        )?;
                    }

                    Ok(())
                },
                scratch,
            )
        })?;

        if cached.directory.config.quantizer_kind == QuantizerKind::RaBitQ4 && probed > 0 {
            self.vector_perf
                .rabitq4_fastscan_queries_total
                .fetch_add(1, AtomicOrdering::Relaxed);
        }
        Ok((hits, probed))
    }
}

fn resolve_shadowed_ids(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    shadowed: &HashSet<TableKey>,
) -> Result<HashSet<VectorRecordId>> {
    let mut ids = HashSet::with_capacity(shadowed.len());
    for key in shadowed {
        let comp_key = key.encode_composite_key()?;
        let map_key = keys::spfresh_map_key(table_id, vidx_id, &comp_key)?;
        if let Some(raw) = snap.get(&map_key)? {
            let entry = SpfreshMapEntry::decode(&raw)?;
            ids.insert(entry.record_id);
        }
    }
    Ok(ids)
}

fn collect_hits(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    hits: &[SearchHit],
    shadowed: &HashSet<TableKey>,
    out: &mut Vec<(f32, TableKey)>,
) -> Result<()> {
    for hit in hits {
        let id_key = keys::spfresh_id_key(table_id, vidx_id, hit.id)?;
        let raw_key = snap
            .get(&id_key)?
            .ok_or_else(|| corrupt("spfresh_id missing vector record"))?;
        let key = decode_spfresh_table_key(&raw_key)?;
        if !shadowed.contains(&key) {
            out.push((hit.distance, key));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_hot_vec_delta(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    dim: usize,
    metric: DistanceMetric,
    req: &VectorQueryReq,
    target_pk: Option<&KeyScalar>,
    shadowed: &mut HashSet<TableKey>,
    candidates: &mut Vec<(f32, TableKey)>,
) -> Result<()> {
    let prefix = match target_pk {
        Some(pk) => keys::vec_delta_pk_prefix(table_id, vidx_id, pk)?,
        None => keys::vec_delta_index_prefix(table_id, vidx_id)?,
    };
    let cap = req
        .top_k
        .saturating_mul(if req.filter.is_some() { 16 } else { 1 })
        .max(1);
    let mut heap: BinaryHeap<DeltaCandidate> = BinaryHeap::with_capacity(cap.min(256));
    let mut vec_buf = Vec::with_capacity(dim);

    scan_snapshot_prefix(snap, &prefix, None, true, |k, v| {
        let key = keys::decode_vec_delta_key(table_id, vidx_id, k)?;
        shadowed.insert(key.clone());
        if decode_vec_delta_into(v, dim, &mut vec_buf)? {
            let score = metric.distance(&req.vector, &vec_buf);
            let cand = DeltaCandidate { score, key };
            if heap.len() < cap {
                heap.push(cand);
            } else if let Some(worst) = heap.peek()
                && cand < *worst
            {
                heap.pop();
                heap.push(cand);
            }
        }
        Ok(true)
    })?;

    candidates.extend(heap.into_iter().map(|c| (c.score, c.key)));
    Ok(())
}
