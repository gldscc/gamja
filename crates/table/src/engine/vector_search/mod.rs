//! Hybrid filtered vector search across hot `vec_delta` B+Tree entries and SPFresh posting lists.

mod cache;
mod delta;

pub(crate) use cache::{CachedSpfreshIndex, LoadedSearchList};

use self::delta::{cmp_table_key, scan_hot_vec_delta};
use crate::{
    engine::{
        TableEngine,
        codec::{
            SpfreshMapEntry, corrupt, decode_row_from_snapshot, decode_spfresh_table_key,
            to_vector_metric,
        },
        projection::{enforce_split_range_snapshot, key_matches_partition},
        vector_tiering::decode_raw_slice_to_f32,
    },
    expr::CompiledFilter,
    keys,
};
use contracts::table::{
    KeyScalar, TableId, TableKey, VectorIndexSpec, VectorQueryReq, VectorQueryResp, VectorSearchHit,
};
use model::{Error, Result};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering as AtomicOrdering},
};
use vector::{
    DocBitset, QuantizerKind, SearchHit, SearchParams, SearchScratch,
    spfresh::{PostingListId, VectorRecordId, search_spfresh_with_rerank},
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
        let filter_multiplier = if req.filter.is_some() { 16 } else { 1 };
        let delta_cap = req.top_k.saturating_mul(filter_multiplier).max(1);
        let mut candidates: Vec<(f32, TableKey)> = Vec::with_capacity(delta_cap);

        scan_hot_vec_delta(
            &snap,
            req.table_id,
            vidx_id,
            vidx.dimension as usize,
            metric,
            &req.vector,
            delta_cap,
            target_pk.as_ref(),
            None,
            &mut delta_shadowed,
            &mut candidates,
        )?;

        let probed_lists = self.scan_spfresh_index(
            &snap,
            req.table_id,
            vidx_id,
            &req.vector,
            req.top_k,
            req.nprobe,
            req.oversample.unwrap_or(4).max(1),
            filter_multiplier,
            target_pk.as_ref(),
            None,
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
            self.vector_perf.record_item_hydration_read();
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

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn search_dense_for_hybrid(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx: &VectorIndexSpec,
        query: &[f32],
        top_k: usize,
        nprobe: Option<usize>,
        oversample: usize,
        bitset: Option<&DocBitset>,
    ) -> Result<Vec<(f32, TableKey)>> {
        let vidx_id = keys::deterministic_index_id(&vidx.name);
        let metric = to_vector_metric(vidx.metric);
        let mut delta_shadowed: HashSet<TableKey> = HashSet::new();
        let mut candidates: Vec<(f32, TableKey)> = Vec::with_capacity(top_k);
        scan_hot_vec_delta(
            snap,
            table_id,
            vidx_id,
            vidx.dimension as usize,
            metric,
            query,
            top_k,
            None,
            bitset,
            &mut delta_shadowed,
            &mut candidates,
        )?;
        let _probed = self.scan_spfresh_index(
            snap,
            table_id,
            vidx_id,
            query,
            top_k,
            nprobe,
            oversample.max(1),
            1,
            None,
            bitset,
            &delta_shadowed,
            &mut candidates,
        )?;
        candidates.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| cmp_table_key(&a.1, &b.1)));
        candidates.truncate(top_k);
        Ok(candidates)
    }

    pub(crate) fn get_or_open_spfresh_index(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
    ) -> Result<Option<Arc<CachedSpfreshIndex>>> {
        let Some(disk_version) =
            crate::engine::store_io::peek_centroid_directory_version(snap, table_id, vidx_id)?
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

    #[allow(clippy::too_many_arguments)]
    fn scan_spfresh_index(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
        query: &[f32],
        top_k: usize,
        req_nprobe: Option<usize>,
        oversample: usize,
        filter_multiplier: usize,
        target_pk: Option<&KeyScalar>,
        bitset: Option<&DocBitset>,
        shadowed: &HashSet<TableKey>,
        candidates: &mut Vec<(f32, TableKey)>,
    ) -> Result<usize> {
        let Some(cached) = self.get_or_open_spfresh_index(snap, table_id, vidx_id)? else {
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
        let nprobe = req_nprobe.unwrap_or(default_nprobe).min(nlist).max(1);
        let allow_bitset = |id: VectorRecordId| {
            bitset.is_none_or(|bs| {
                cached
                    .record_to_doc
                    .get(&id)
                    .is_some_and(|&doc_id| bs.contains(doc_id))
            })
        };

        if let Some(pk) = target_pk {
            let pk_ord = pk.encode_order_key()?;
            let Some(pk_entry) = cached.pk_index.get(&pk_ord) else {
                return Ok(0);
            };
            if shadowed.is_empty() {
                let search_k = top_k
                    .saturating_mul(filter_multiplier)
                    .min(pk_entry.vec_ids.len())
                    .max(1);
                let (hits, probed) = self.run_spfresh_search(
                    snap,
                    &cached,
                    table_id,
                    vidx_id,
                    query,
                    SearchParams {
                        k: search_k,
                        nprobe,
                        oversample,
                    },
                    Some(&pk_entry.lists),
                    |id| pk_entry.vec_ids.binary_search(&id).is_ok() && allow_bitset(id),
                )?;
                collect_hits(snap, table_id, vidx_id, &hits, shadowed, candidates)?;
                return Ok(probed);
            }

            let shadowed_ids = resolve_shadowed_ids(snap, table_id, vidx_id, shadowed)?;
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
            let search_k = top_k
                .saturating_mul(filter_multiplier)
                .min(active_count)
                .max(1);
            let (hits, probed) = self.run_spfresh_search(
                snap,
                &cached,
                table_id,
                vidx_id,
                query,
                SearchParams {
                    k: search_k,
                    nprobe,
                    oversample,
                },
                Some(&active_lists),
                |id| {
                    !shadowed_ids.contains(&id)
                        && pk_entry.vec_ids.binary_search(&id).is_ok()
                        && allow_bitset(id)
                },
            )?;
            collect_hits(snap, table_id, vidx_id, &hits, shadowed, candidates)?;
            return Ok(probed);
        }

        if !shadowed.is_empty() && shadowed.len() <= 1024 {
            let shadowed_ids = resolve_shadowed_ids(snap, table_id, vidx_id, shadowed)?;
            let remaining = total_vecs.saturating_sub(shadowed_ids.len());
            if remaining == 0 {
                return Ok(0);
            }
            let search_k = top_k
                .saturating_mul(filter_multiplier)
                .min(remaining)
                .max(1);
            let (hits, probed) = self.run_spfresh_search(
                snap,
                &cached,
                table_id,
                vidx_id,
                query,
                SearchParams {
                    k: search_k,
                    nprobe,
                    oversample,
                },
                None,
                |id| !shadowed_ids.contains(&id) && allow_bitset(id),
            )?;
            collect_hits(snap, table_id, vidx_id, &hits, shadowed, candidates)?;
            return Ok(probed);
        }

        let search_k = top_k
            .saturating_mul(filter_multiplier)
            .saturating_add(shadowed.len())
            .min(total_vecs)
            .max(top_k.min(total_vecs));
        let (hits, probed) = self.run_spfresh_search(
            snap,
            &cached,
            table_id,
            vidx_id,
            query,
            SearchParams {
                k: search_k,
                nprobe,
                oversample,
            },
            None,
            allow_bitset,
        )?;
        collect_hits(snap, table_id, vidx_id, &hits, shadowed, candidates)?;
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
                    let list = self.load_search_list_meta(
                        snap,
                        cached,
                        table_id,
                        vidx_id,
                        list_id,
                        &mut loaded_meta.borrow_mut(),
                    )?;
                    Ok(list)
                },
                |targets, out_f32| {
                    let meta = loaded_meta.borrow();
                    self.fetch_raw_rerank_vectors(snap, cached, &meta, targets, out_f32)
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

    pub(crate) fn load_search_list_meta(
        &self,
        snap: &Snapshot,
        cached: &CachedSpfreshIndex,
        table_id: TableId,
        vidx_id: u32,
        list_id: PostingListId,
        loaded_meta: &mut HashMap<PostingListId, LoadedSearchList>,
    ) -> Result<Arc<vector::spfresh::PostingList>> {
        if let Some(existing) = loaded_meta.get(&list_id) {
            return Ok(Arc::clone(&existing.list));
        }
        if let Some(cold_manifest) = cached.cold_manifest.as_ref()
            && cold_manifest.lists.contains_key(&list_id)
        {
            let list = self.load_cold_posting_list(table_id, vidx_id, cold_manifest, list_id)?;
            loaded_meta.insert(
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
        loaded_meta.insert(
            list_id,
            LoadedSearchList {
                list: Arc::clone(&entry.list),
                raw_base_addr: entry.raw_base_addr,
                raw_byte_len: entry.raw_byte_len,
                is_cold: false,
            },
        );
        Ok(entry.list)
    }

    pub(crate) fn fetch_raw_rerank_vectors(
        &self,
        snap: &Snapshot,
        cached: &CachedSpfreshIndex,
        meta: &HashMap<PostingListId, LoadedSearchList>,
        targets: &[(PostingListId, usize, VectorRecordId)],
        out_f32: &mut [f32],
    ) -> Result<()> {
        let dim = cached.directory.config.dim;
        let raw_encoding = cached.directory.config.raw_encoding;
        let raw_stride = raw_encoding.bytes_per_vec(dim);
        let mut hot_targets: Vec<(usize, Address)> = Vec::with_capacity(targets.len());
        let mut cold_targets: Vec<(usize, PostingListId, usize)> = if cached.cold_manifest.is_some()
        {
            Vec::with_capacity(targets.len())
        } else {
            Vec::new()
        };

        for (out_idx, &(list_id, slot, record_id)) in targets.iter().enumerate() {
            let info = meta.get(&list_id).ok_or(Error::NotFound)?;
            if info.list.record_ids.get(slot) != Some(&record_id) {
                return Err(corrupt("rerank slot record_id mismatch"));
            }
            if info.is_cold {
                cold_targets.push((out_idx, list_id, slot));
            } else {
                let base_addr = info
                    .raw_base_addr
                    .ok_or_else(|| corrupt("hot posting list missing companion raw extent"))?;
                let end_byte = (slot + 1)
                    .checked_mul(raw_stride)
                    .ok_or_else(|| corrupt("hot raw vector offset overflow"))?;
                if end_byte > info.raw_byte_len as usize {
                    return Err(corrupt("hot raw vector slot out of bounds"));
                }
                let offset = base_addr
                    .offset
                    .checked_add((slot * raw_stride) as u32)
                    .ok_or_else(|| corrupt("hot raw extent address overflow"))?;
                hot_targets.push((
                    out_idx,
                    Address {
                        offset,
                        ..base_addr
                    },
                ));
            }
        }

        if !hot_targets.is_empty() {
            let mut raw_buf = vec![0u8; hot_targets.len() * raw_stride];
            let mut batch: Vec<(Address, &mut [u8])> = Vec::with_capacity(hot_targets.len());
            batch.extend(
                hot_targets
                    .iter()
                    .zip(raw_buf.chunks_exact_mut(raw_stride))
                    .map(|(&(_, addr), slot_buf)| (addr, slot_buf)),
            );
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
            cold_targets.sort_unstable_by_key(|&(_, list_id, slot)| (list_id, slot));
            self.fetch_cold_raw_vectors(cold_manifest, raw_encoding, dim, &cold_targets, out_f32)?;
        }

        Ok(())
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
    out.reserve(hits.len());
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
