//! Hybrid filtered vector search across hot `vec_delta` B+Tree entries and SPFresh posting lists.

mod cache;
mod delta;
mod rerank;

pub(crate) use cache::{CachedSpfreshIndex, LoadedSearchList, SpfreshIndexGeneration};
pub(crate) use delta::VecDeltaTracker;

use self::{
    cache::select_target_list_ids,
    delta::{DeltaQuerySpec, DeltaScanOutput, cmp_table_key, scan_hot_vec_delta},
    rerank::{AllowIdFn, build_allow_id, collect_hits, resolve_shadowed_ids, resolve_spfresh_key},
};
use crate::{
    engine::{
        TableEngine,
        codec::{decode_row_from_snapshot, to_vector_metric},
        hybrid_cache::{CachedPayloadIndex, resolve_doc_id_from_snap},
        projection::{enforce_split_range_snapshot, key_matches_partition},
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
    DocBitset, QuantizerKind, SearchHit, SearchParams, SpfreshSearchCtx, spfresh::PostingListId,
};
use volume::Snapshot;

/// Query specification for hybrid dense vector branch execution.
pub(crate) struct DenseHybridQuery<'a> {
    pub(crate) table_id: TableId,
    pub(crate) vidx: &'a VectorIndexSpec,
    pub(crate) query: &'a [f32],
    pub(crate) top_k: usize,
    pub(crate) nprobe: Option<usize>,
    pub(crate) oversample: usize,
    pub(crate) bitset: Option<Arc<DocBitset>>,
}

struct SpfreshScanSpec<'a> {
    table_id: TableId,
    vidx_id: u32,
    query: &'a [f32],
    top_k: usize,
    req_nprobe: Option<usize>,
    oversample: usize,
    filter_multiplier: usize,
    target_pk: Option<&'a KeyScalar>,
    bitset: Option<Arc<DocBitset>>,
}

struct SpfreshScanResult {
    cached: Arc<CachedSpfreshIndex>,
    hits: Vec<SearchHit>,
    probed: usize,
}

struct SpfreshRunSpec<'a> {
    table_id: TableId,
    vidx_id: u32,
    query: &'a [f32],
    params: SearchParams,
    candidate_lists: Option<&'a [PostingListId]>,
    allow_id: Option<AllowIdFn>,
}

impl TableEngine {
    pub(crate) fn vector_query_impl(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        req.validate()?;
        let (schema, snap) = if req.consistent_read {
            let schema = self.get_table_schema(req.table_id)?;
            let vidx = find_vidx(&schema, &req.index_name)?;
            validate_query_dim(&req.vector, vidx)?;
            let pk_bytes = match &req.partition_key {
                Some(pk_attr) => Some(
                    pk_attr
                        .as_key_scalar(schema.key_schema.partition_key.kind)?
                        .encode_order_key()?,
                ),
                None => None,
            };
            self.bridge.read_fence(req.table_id, pk_bytes.as_deref())?;
            let snap = self.store.snapshot()?;
            (schema, snap)
        } else {
            let snap = self.store.snapshot()?;
            let schema = self.get_table_schema_from_snap(&snap, req.table_id)?;
            let vidx = find_vidx(&schema, &req.index_name)?;
            validate_query_dim(&req.vector, vidx)?;
            (schema, snap)
        };
        let vidx = find_vidx(&schema, &req.index_name)?;

        let target_pk = match &req.partition_key {
            Some(pk_attr) => Some(pk_attr.as_key_scalar(schema.key_schema.partition_key.kind)?),
            None => None,
        };
        if let Some(pk) = target_pk.as_ref() {
            enforce_split_range_snapshot(&snap, req.table_id, pk)?;
        }
        let vidx_id = keys::deterministic_index_id(&vidx.name);
        let metric = to_vector_metric(vidx.metric);
        let delta_tracker = self.vec_delta_tracker(req.table_id, vidx_id);
        let observed_delta_state = delta_tracker.snapshot_state();

        let mut delta_shadowed: HashSet<TableKey> = HashSet::new();
        let filter_multiplier = if req.filter.is_some() { 16 } else { 1 };
        let delta_cap = req.top_k.saturating_mul(filter_multiplier).max(1);
        let mut candidates: Vec<(f32, TableKey)> = Vec::with_capacity(delta_cap);

        scan_hot_vec_delta(
            &snap,
            &delta_tracker,
            observed_delta_state,
            &DeltaQuerySpec {
                table_id: req.table_id,
                vidx_id,
                dim: vidx.dimension as usize,
                metric,
                query: &req.vector,
                cap: delta_cap,
                target_pk: target_pk.as_ref(),
                bitset: None,
            },
            DeltaScanOutput {
                shadowed: &mut delta_shadowed,
                candidates: &mut candidates,
            },
        )?;

        let mut probed_lists = 0usize;
        if let Some(scan) = self.scan_spfresh_index(
            &snap,
            SpfreshScanSpec {
                table_id: req.table_id,
                vidx_id,
                query: &req.vector,
                top_k: req.top_k,
                req_nprobe: req.nprobe,
                oversample: req.oversample.unwrap_or(4).max(1),
                filter_multiplier,
                target_pk: target_pk.as_ref(),
                bitset: None,
            },
            &delta_shadowed,
        )? {
            probed_lists = scan.probed;
            collect_hits(
                &snap,
                &scan.cached,
                req.table_id,
                vidx_id,
                &scan.hits,
                &delta_shadowed,
                &mut candidates,
            )?;
        }

        candidates.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| cmp_table_key(&a.1, &b.1)));

        let filter = req
            .filter
            .as_ref()
            .map(CompiledFilter::compile)
            .transpose()?;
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

    pub(crate) fn search_dense_for_hybrid(
        &self,
        snap: &Snapshot,
        req: DenseHybridQuery<'_>,
    ) -> Result<Vec<(f32, TableKey)>> {
        let vidx_id = keys::deterministic_index_id(&req.vidx.name);
        let metric = to_vector_metric(req.vidx.metric);
        let delta_tracker = self.vec_delta_tracker(req.table_id, vidx_id);
        let observed_delta_state = delta_tracker.snapshot_state();
        let mut delta_shadowed: HashSet<TableKey> = HashSet::new();
        let mut candidates: Vec<(f32, TableKey)> = Vec::with_capacity(req.top_k);
        scan_hot_vec_delta(
            snap,
            &delta_tracker,
            observed_delta_state,
            &DeltaQuerySpec {
                table_id: req.table_id,
                vidx_id,
                dim: req.vidx.dimension as usize,
                metric,
                query: req.query,
                cap: req.top_k,
                target_pk: None,
                bitset: req.bitset.as_deref(),
            },
            DeltaScanOutput {
                shadowed: &mut delta_shadowed,
                candidates: &mut candidates,
            },
        )?;
        if let Some(scan) = self.scan_spfresh_index(
            snap,
            SpfreshScanSpec {
                table_id: req.table_id,
                vidx_id,
                query: req.query,
                top_k: req.top_k,
                req_nprobe: req.nprobe,
                oversample: req.oversample.max(1),
                filter_multiplier: 1,
                target_pk: None,
                bitset: req.bitset,
            },
            &delta_shadowed,
        )? {
            collect_hits(
                snap,
                &scan.cached,
                req.table_id,
                vidx_id,
                &scan.hits,
                &delta_shadowed,
                &mut candidates,
            )?;
        }
        candidates.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| cmp_table_key(&a.1, &b.1)));
        candidates.truncate(req.top_k);
        Ok(candidates)
    }

    pub(crate) fn search_dense_doc_ids_for_hybrid(
        &self,
        snap: &Snapshot,
        req: DenseHybridQuery<'_>,
        p_cache: Option<&CachedPayloadIndex>,
    ) -> Result<Vec<(u64, f32)>> {
        let vidx_id = keys::deterministic_index_id(&req.vidx.name);
        let metric = to_vector_metric(req.vidx.metric);
        let delta_tracker = self.vec_delta_tracker(req.table_id, vidx_id);
        let observed_delta_state = delta_tracker.snapshot_state();
        let mut delta_shadowed: HashSet<TableKey> = HashSet::new();
        let mut delta_candidates: Vec<(f32, TableKey)> = Vec::new();
        scan_hot_vec_delta(
            snap,
            &delta_tracker,
            observed_delta_state,
            &DeltaQuerySpec {
                table_id: req.table_id,
                vidx_id,
                dim: req.vidx.dimension as usize,
                metric,
                query: req.query,
                cap: req.top_k,
                target_pk: None,
                bitset: req.bitset.as_deref(),
            },
            DeltaScanOutput {
                shadowed: &mut delta_shadowed,
                candidates: &mut delta_candidates,
            },
        )?;

        let mut doc_hits: Vec<(u64, f32)> = Vec::with_capacity(req.top_k + delta_candidates.len());
        for (dist, key) in delta_candidates {
            let doc_id = if let Some(pc) = p_cache {
                let comp = key.encode_composite_key()?;
                pc.key_to_doc.get(&comp).copied()
            } else {
                resolve_doc_id_from_snap(snap, req.table_id, &key)?
            };
            if let Some(id) = doc_id {
                doc_hits.push((u64::from(id), dist));
            }
        }

        if let Some(scan) = self.scan_spfresh_index(
            snap,
            SpfreshScanSpec {
                table_id: req.table_id,
                vidx_id,
                query: req.query,
                top_k: req.top_k,
                req_nprobe: req.nprobe,
                oversample: req.oversample.max(1),
                filter_multiplier: 1,
                target_pk: None,
                bitset: req.bitset,
            },
            &delta_shadowed,
        )? {
            for hit in scan.hits {
                if !delta_shadowed.is_empty() {
                    let shadowed_match = match scan.cached.record_to_key.get(hit.id) {
                        Some(k) => delta_shadowed.contains(k),
                        None => {
                            let key = resolve_spfresh_key(
                                snap,
                                &scan.cached,
                                req.table_id,
                                vidx_id,
                                hit.id,
                            )?;
                            delta_shadowed.contains(&key)
                        }
                    };
                    if shadowed_match {
                        continue;
                    }
                }
                let doc_id = match scan.cached.record_to_doc.get(hit.id) {
                    Some(id) => Some(id),
                    None => {
                        let key =
                            resolve_spfresh_key(snap, &scan.cached, req.table_id, vidx_id, hit.id)?;
                        if let Some(pc) = p_cache {
                            let comp = key.encode_composite_key()?;
                            pc.key_to_doc.get(&comp).copied()
                        } else {
                            resolve_doc_id_from_snap(snap, req.table_id, &key)?
                        }
                    }
                };
                if let Some(id) = doc_id {
                    doc_hits.push((u64::from(id), hit.distance));
                }
            }
        }

        doc_hits.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        doc_hits.truncate(req.top_k);
        Ok(doc_hits)
    }

    pub(crate) fn get_or_open_spfresh_index(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
    ) -> Result<Option<Arc<CachedSpfreshIndex>>> {
        let snap_gen = snap.generation();
        if let Some(cached) = self.spfresh_indexes.read().get(&(table_id, vidx_id))
            && cached.is_valid_for(snap_gen)
        {
            return Ok(Some(Arc::clone(cached)));
        }

        let gen_state = self.spfresh_gen_state(table_id, vidx_id);
        let gen_before = gen_state.epoch.load(AtomicOrdering::Acquire);
        let Some(opened) = CachedSpfreshIndex::open(
            snap,
            table_id,
            vidx_id,
            Arc::clone(&gen_state),
            gen_before,
            snap_gen,
            Arc::clone(&self.vector_perf),
        )?
        else {
            return Ok(None);
        };
        let opened = Arc::new(opened);
        if snap_gen >= gen_state.min_store_gen.load(AtomicOrdering::Acquire)
            && gen_state.epoch.load(AtomicOrdering::Acquire) == gen_before
        {
            let mut cache = self.spfresh_indexes.write();
            if let Some(existing) = cache.get(&(table_id, vidx_id))
                && existing.is_valid_for(snap_gen)
            {
                return Ok(Some(Arc::clone(existing)));
            }
            cache.insert((table_id, vidx_id), Arc::clone(&opened));
        }
        Ok(Some(opened))
    }

    fn scan_spfresh_index(
        &self,
        snap: &Snapshot,
        spec: SpfreshScanSpec<'_>,
        shadowed: &HashSet<TableKey>,
    ) -> Result<Option<SpfreshScanResult>> {
        let Some(cached) = self.get_or_open_spfresh_index(snap, spec.table_id, spec.vidx_id)?
        else {
            return Ok(None);
        };
        let total_vecs: usize = cached
            .directory
            .entries
            .iter()
            .map(|e| e.count as usize)
            .sum();
        let nlist = cached.directory.entries.len();
        if total_vecs == 0 || nlist == 0 {
            return Ok(None);
        }

        let default_nprobe = nlist.clamp(1, 8);
        let nprobe = spec.req_nprobe.unwrap_or(default_nprobe).min(nlist).max(1);

        if let Some(pk) = spec.target_pk {
            let pk_ord = pk.encode_order_key()?;
            let Some(pk_entry) = cached.pk_index.get(&pk_ord) else {
                return Ok(None);
            };
            if shadowed.is_empty() {
                let search_k = spec
                    .top_k
                    .saturating_mul(spec.filter_multiplier)
                    .min(pk_entry.vec_ids.len())
                    .max(1);
                let allow_id = build_allow_id(&cached, Some(pk_ord), None, spec.bitset);
                let (hits, probed) = self.run_spfresh_search(
                    snap,
                    &cached,
                    SpfreshRunSpec {
                        table_id: spec.table_id,
                        vidx_id: spec.vidx_id,
                        query: spec.query,
                        params: SearchParams {
                            k: search_k,
                            nprobe,
                            oversample: spec.oversample,
                        },
                        candidate_lists: Some(&pk_entry.lists),
                        allow_id,
                    },
                )?;
                return Ok(Some(SpfreshScanResult {
                    cached,
                    hits,
                    probed,
                }));
            }

            let shadowed_ids = resolve_shadowed_ids(snap, spec.table_id, spec.vidx_id, shadowed)?;
            let mut active_count = 0usize;
            let mut active_lists = Vec::with_capacity(pk_entry.lists.len());
            for (&vid, &lid) in pk_entry.vec_ids.iter().zip(&pk_entry.vec_lists) {
                if !shadowed_ids.contains(&vid) {
                    active_count += 1;
                    active_lists.push(lid);
                }
            }
            if active_count == 0 {
                return Ok(None);
            }
            active_lists.sort_unstable();
            active_lists.dedup();
            let search_k = spec
                .top_k
                .saturating_mul(spec.filter_multiplier)
                .min(active_count)
                .max(1);
            let allow_id = build_allow_id(&cached, Some(pk_ord), Some(shadowed_ids), spec.bitset);
            let (hits, probed) = self.run_spfresh_search(
                snap,
                &cached,
                SpfreshRunSpec {
                    table_id: spec.table_id,
                    vidx_id: spec.vidx_id,
                    query: spec.query,
                    params: SearchParams {
                        k: search_k,
                        nprobe,
                        oversample: spec.oversample,
                    },
                    candidate_lists: Some(&active_lists),
                    allow_id,
                },
            )?;
            return Ok(Some(SpfreshScanResult {
                cached,
                hits,
                probed,
            }));
        }

        if !shadowed.is_empty() && shadowed.len() <= 1024 {
            let shadowed_ids = resolve_shadowed_ids(snap, spec.table_id, spec.vidx_id, shadowed)?;
            let remaining = total_vecs.saturating_sub(shadowed_ids.len());
            if remaining == 0 {
                return Ok(None);
            }
            let search_k = spec
                .top_k
                .saturating_mul(spec.filter_multiplier)
                .min(remaining)
                .max(1);
            let allow_id = build_allow_id(&cached, None, Some(shadowed_ids), spec.bitset);
            let (hits, probed) = self.run_spfresh_search(
                snap,
                &cached,
                SpfreshRunSpec {
                    table_id: spec.table_id,
                    vidx_id: spec.vidx_id,
                    query: spec.query,
                    params: SearchParams {
                        k: search_k,
                        nprobe,
                        oversample: spec.oversample,
                    },
                    candidate_lists: None,
                    allow_id,
                },
            )?;
            return Ok(Some(SpfreshScanResult {
                cached,
                hits,
                probed,
            }));
        }

        let search_k = spec
            .top_k
            .saturating_mul(spec.filter_multiplier)
            .saturating_add(shadowed.len())
            .min(total_vecs)
            .max(spec.top_k.min(total_vecs));
        let allow_id = build_allow_id(&cached, None, None, spec.bitset);
        let (hits, probed) = self.run_spfresh_search(
            snap,
            &cached,
            SpfreshRunSpec {
                table_id: spec.table_id,
                vidx_id: spec.vidx_id,
                query: spec.query,
                params: SearchParams {
                    k: search_k,
                    nprobe,
                    oversample: spec.oversample,
                },
                candidate_lists: None,
                allow_id,
            },
        )?;
        Ok(Some(SpfreshScanResult {
            cached,
            hits,
            probed,
        }))
    }

    fn run_spfresh_search(
        &self,
        snap: &Snapshot,
        cached: &CachedSpfreshIndex,
        spec: SpfreshRunSpec<'_>,
    ) -> Result<(Vec<SearchHit>, usize)> {
        let SpfreshRunSpec {
            table_id,
            vidx_id,
            query,
            params,
            candidate_lists,
            allow_id,
        } = spec;
        let prefetch_ids =
            select_target_list_ids(&cached.directory, query, params.nprobe, candidate_lists)?;
        cached.prefetch_hot_entries(snap, table_id, vidx_id, &prefetch_ids)?;

        let loaded_meta: RefCell<HashMap<PostingListId, LoadedSearchList>> = RefCell::new(
            HashMap::with_capacity(params.nprobe.min(cached.directory.entries.len())),
        );

        let (hits, probed, cascade_stats) = cached.microbatch.search_with_rerank(
            SpfreshSearchCtx {
                dir: &cached.directory,
                query,
                params,
                candidate_lists,
            },
            allow_id,
            |list_id| {
                self.load_search_list_meta(
                    snap,
                    cached,
                    table_id,
                    vidx_id,
                    list_id,
                    &mut loaded_meta.borrow_mut(),
                )
            },
            |targets, out_f32| {
                let meta = loaded_meta.borrow();
                self.fetch_raw_rerank_vectors(snap, cached, &meta, targets, out_f32)
            },
        )?;

        self.vector_perf.record_cascade(&cascade_stats);
        if cached.directory.config.quantizer_kind == QuantizerKind::RaBitQ4 && probed > 0 {
            self.vector_perf
                .rabitq4_fastscan_queries_total
                .fetch_add(1, AtomicOrdering::Relaxed);
        }
        Ok((hits, probed))
    }
}

fn find_vidx<'a>(
    schema: &'a contracts::table::TableSchema,
    index_name: &str,
) -> Result<&'a VectorIndexSpec> {
    schema
        .vector_indexes
        .iter()
        .find(|v| v.name == index_name)
        .ok_or(Error::InvalidArgument("vector index not found in table"))
}

fn validate_query_dim(query: &[f32], vidx: &VectorIndexSpec) -> Result<()> {
    if query.len() != vidx.dimension as usize {
        return Err(Error::InvalidArgument(
            "query vector dimension mismatches vector index",
        ));
    }
    Ok(())
}
