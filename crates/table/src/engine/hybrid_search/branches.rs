//! Composable `SearchBranch` execution stages for payload pre-filtering,
//! dense SPFresh + `vec_delta`, sparse Block-Max WAND, and ColBERT `MaxSim`.

use super::{
    HybridSearchScratch,
    fusion::{DenseBranchHits, FilterConstraint, FilterStage, PayloadFilterState},
};
use crate::{
    engine::{
        TableEngine,
        codec::{SpfreshMapEntry, decode_vec_delta_into, to_vector_metric},
        hybrid_cache::{CachedPayloadIndex, resolve_doc_id_from_snap, resolve_doc_key_from_snap},
        hybrid_codec::convert_payload_predicate,
        sparse_ops::{SparseScoreMode, merge_query_weights, wand_search_lists_with_scratch},
        vector_search::LoadedSearchList,
    },
    keys,
};
use contracts::table::{
    MultiVectorIndexSpec, PayloadPredicate, SparseIndexSpec, TableId, TableKey, TableSchema,
    VectorIndexSpec,
};
use model::Result;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use vector::{
    FilterExecutionPlan, OptimizerConfig,
    sparse::PostingList,
    spfresh::{PostingListId, VectorRecordId},
};
use volume::Snapshot;

pub(crate) enum SearchBranch<'a> {
    PayloadPreFilter {
        predicate: &'a PayloadPredicate,
        schema: &'a TableSchema,
    },
    DenseSpfresh {
        spec: &'a VectorIndexSpec,
        query: &'a [f32],
        leg_k: usize,
        nprobe: Option<usize>,
        oversample: usize,
        needs_doc_ids: bool,
    },
    SparseBlockMaxWand {
        spec: &'a SparseIndexSpec,
        text_query: Option<&'a str>,
        sparse_vector: Option<&'a [(u32, f32)]>,
        leg_k: usize,
    },
    MultiVectorMaxSim {
        spec: &'a MultiVectorIndexSpec,
        query_vectors: &'a [Vec<f32>],
        top_k: usize,
    },
}

pub(crate) enum BranchOutput {
    PreFilter(FilterStage),
    Dense(DenseBranchHits),
    Sparse(Vec<(u64, f32)>),
    MultiVector {
        hits: Vec<(u64, f32)>,
        index_len: usize,
    },
}

impl BranchOutput {
    pub(crate) fn into_prefilter(self) -> FilterStage {
        match self {
            Self::PreFilter(stage) => stage,
            _ => FilterStage::Unfiltered,
        }
    }

    pub(crate) fn into_dense(self) -> DenseBranchHits {
        match self {
            Self::Dense(hits) => hits,
            _ => DenseBranchHits::Empty,
        }
    }

    pub(crate) fn into_sparse(self) -> Vec<(u64, f32)> {
        match self {
            Self::Sparse(hits) => hits,
            _ => Vec::new(),
        }
    }

    pub(crate) fn into_multivec(self) -> (Vec<(u64, f32)>, usize) {
        match self {
            Self::MultiVector { hits, index_len } => (hits, index_len),
            _ => (Vec::new(), 0),
        }
    }
}

pub(crate) fn execute_branch(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    branch: SearchBranch<'_>,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<BranchOutput> {
    match branch {
        SearchBranch::PayloadPreFilter { predicate, schema } => Ok(BranchOutput::PreFilter(
            plan_payload_filter(engine, snap, schema, predicate)?,
        )),
        SearchBranch::DenseSpfresh {
            spec,
            query,
            leg_k,
            nprobe,
            oversample,
            needs_doc_ids,
        } => {
            let hits = match filter {
                FilterStage::Filtered(state) => match &state.constraint {
                    FilterConstraint::ExactIds(matched_ids) => {
                        DenseBranchHits::Mapped(score_dense_prefilter_exact(
                            engine,
                            snap,
                            table_id,
                            spec,
                            query,
                            matched_ids,
                            &state.cache,
                            leg_k,
                            &mut scratch.vec_buf,
                        )?)
                    }
                    FilterConstraint::Bitmap(bitset) => {
                        let raw = engine.search_dense_for_hybrid(
                            snap,
                            table_id,
                            spec,
                            query,
                            leg_k,
                            nprobe,
                            oversample,
                            Some(bitset),
                        )?;
                        DenseBranchHits::Mapped(map_dense_keys_to_doc_ids(
                            snap,
                            table_id,
                            raw,
                            Some(&state.cache),
                        )?)
                    }
                },
                FilterStage::Unfiltered => {
                    let raw = engine.search_dense_for_hybrid(
                        snap, table_id, spec, query, leg_k, nprobe, oversample, None,
                    )?;
                    if needs_doc_ids {
                        DenseBranchHits::Mapped(map_dense_keys_to_doc_ids(
                            snap, table_id, raw, None,
                        )?)
                    } else {
                        DenseBranchHits::Unmapped(raw)
                    }
                }
            };
            Ok(BranchOutput::Dense(hits))
        }
        SearchBranch::SparseBlockMaxWand {
            spec,
            text_query,
            sparse_vector,
            leg_k,
        } => Ok(BranchOutput::Sparse(run_sparse_branch(
            engine,
            snap,
            table_id,
            spec,
            text_query,
            sparse_vector,
            leg_k,
            filter,
            scratch,
        )?)),
        SearchBranch::MultiVectorMaxSim {
            spec,
            query_vectors,
            top_k,
        } => {
            let (hits, index_len) = run_multivec_branch(
                engine,
                snap,
                table_id,
                spec,
                query_vectors,
                top_k,
                filter,
                scratch,
            )?;
            Ok(BranchOutput::MultiVector { hits, index_len })
        }
    }
}

fn plan_payload_filter(
    engine: &TableEngine,
    snap: &Snapshot,
    schema: &TableSchema,
    predicate: &PayloadPredicate,
) -> Result<FilterStage> {
    let vec_pred = convert_payload_predicate(predicate, schema)?;
    let p_cache = engine.get_or_open_payload_index(snap, schema)?;
    let planned = vector::plan_filter(&p_cache.index, &vec_pred, OptimizerConfig::default())?;
    let selectivity_bps = planned.selectivity_bps.min(10_000) as u16;
    let estimated_candidates = planned.matched_count as u64;
    let constraint = match planned.plan {
        FilterExecutionPlan::PreFilterExact => FilterConstraint::ExactIds(planned.to_sorted_ids()),
        FilterExecutionPlan::PostFilterIvfBitmap => FilterConstraint::Bitmap(planned.into_bitset()),
    };
    Ok(FilterStage::Filtered(PayloadFilterState {
        cache: p_cache,
        constraint,
        estimated_candidates,
        selectivity_bps,
    }))
}

/// Scores pre-filtered `matched_ids` directly from `vec_delta` and SPFresh raw extents,
/// guaranteeing zero primary row (`row_key`) reads.
#[allow(clippy::too_many_arguments)]
fn score_dense_prefilter_exact(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    vidx: &VectorIndexSpec,
    query: &[f32],
    matched_ids: &[u32],
    p_cache: &CachedPayloadIndex,
    cap: usize,
    vec_buf: &mut Vec<f32>,
) -> Result<Vec<(u64, f32)>> {
    let vidx_id = keys::deterministic_index_id(&vidx.name);
    let dim = vidx.dimension as usize;
    let metric = to_vector_metric(vidx.metric);
    let spfresh_opt = engine.get_or_open_spfresh_index(snap, table_id, vidx_id)?;
    let mut scored: Vec<(u64, f32)> = Vec::with_capacity(matched_ids.len());
    let mut spfresh_pending: Vec<(u64, PostingListId, VectorRecordId)> = if spfresh_opt.is_some() {
        Vec::with_capacity(matched_ids.len())
    } else {
        Vec::new()
    };

    for &doc_id in matched_ids {
        let key = match p_cache.doc_to_key.get(&doc_id) {
            Some(k) => k.clone(),
            None => match resolve_doc_key_from_snap(snap, table_id, doc_id)? {
                Some(k) => k,
                None => continue,
            },
        };
        let vd_key = keys::vec_delta_key(table_id, vidx_id, &key)?;
        if let Some(raw_vd) = snap.get(&vd_key)? {
            if decode_vec_delta_into(&raw_vd, dim, vec_buf)? {
                scored.push((u64::from(doc_id), metric.distance(query, vec_buf)));
            }
            continue;
        }
        if spfresh_opt.is_some() {
            let comp_key = key.encode_composite_key()?;
            let map_key = keys::spfresh_map_key(table_id, vidx_id, &comp_key)?;
            if let Some(raw_map) = snap.get(&map_key)? {
                let entry = SpfreshMapEntry::decode(&raw_map)?;
                spfresh_pending.push((u64::from(doc_id), entry.list_id, entry.record_id));
            }
        }
    }

    if !spfresh_pending.is_empty()
        && let Some(cached) = spfresh_opt.as_ref()
    {
        spfresh_pending.sort_unstable_by_key(|&(_, list_id, _)| list_id);
        let mut loaded_meta: HashMap<PostingListId, LoadedSearchList> =
            HashMap::with_capacity(spfresh_pending.len().min(cached.directory.entries.len()));
        let mut targets: Vec<(PostingListId, usize, VectorRecordId)> =
            Vec::with_capacity(spfresh_pending.len());
        let mut target_doc_ids: Vec<u64> = Vec::with_capacity(spfresh_pending.len());

        for &(doc_u64, list_id, record_id) in &spfresh_pending {
            let list = engine.load_search_list_meta(
                snap,
                cached,
                table_id,
                vidx_id,
                list_id,
                &mut loaded_meta,
            )?;
            if let Some(slot) = list.record_ids.iter().position(|&id| id == record_id) {
                targets.push((list_id, slot, record_id));
                target_doc_ids.push(doc_u64);
            }
        }

        if !targets.is_empty() {
            let mut raw_f32 = vec![0.0f32; targets.len() * dim];
            engine.fetch_raw_rerank_vectors(snap, cached, &loaded_meta, &targets, &mut raw_f32)?;
            for (&doc_u64, vec_slice) in target_doc_ids.iter().zip(raw_f32.chunks_exact(dim)) {
                scored.push((doc_u64, metric.distance(query, vec_slice)));
            }
        }
    }

    scored.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    scored.truncate(cap);
    Ok(scored)
}

fn map_dense_keys_to_doc_ids(
    snap: &Snapshot,
    table_id: TableId,
    raw_dense: Vec<(f32, TableKey)>,
    p_cache: Option<&CachedPayloadIndex>,
) -> Result<Vec<(u64, f32)>> {
    let mut out = Vec::with_capacity(raw_dense.len());
    for (dist, key) in raw_dense {
        let doc_id = if let Some(pc) = p_cache {
            let comp = key.encode_composite_key()?;
            pc.key_to_doc.get(&comp).copied()
        } else {
            resolve_doc_id_from_snap(snap, table_id, &key)?
        };
        if let Some(id) = doc_id {
            out.push((u64::from(id), dist));
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn run_sparse_branch(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    spec: &SparseIndexSpec,
    text_query: Option<&str>,
    sparse_vector: Option<&[(u32, f32)]>,
    top_k: usize,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<Vec<(u64, f32)>> {
    scratch.raw_q.clear();
    if let Some(text) = text_query {
        for (tid, qtf) in vector::tokenize_unicode_cjk(text) {
            scratch.raw_q.push((tid, qtf as f32));
        }
    }
    if let Some(sv) = sparse_vector {
        scratch.raw_q.extend_from_slice(sv);
    }
    let query_terms = merge_query_weights(scratch.raw_q.drain(..))?;
    if query_terms.is_empty() {
        return Ok(Vec::new());
    }

    let cached = engine.get_or_open_sparse_index(snap, table_id, spec)?;
    if cached.doc_count == 0 {
        return Ok(Vec::new());
    }

    let sidx_id = keys::deterministic_index_id(&spec.name);
    let mut loaded: Vec<(f32, Arc<PostingList>)> = Vec::with_capacity(query_terms.len());
    for (tid, qw) in query_terms {
        if let Some(list) = cached.get_or_load_posting_list(engine, snap, table_id, sidx_id, tid)? {
            loaded.push((qw, list));
        }
    }
    if loaded.is_empty() {
        return Ok(Vec::new());
    }

    let mut refs: Vec<(f32, &PostingList)> = Vec::with_capacity(loaded.len());
    refs.extend(loaded.iter().map(|(qw, arc)| (*qw, arc.as_ref())));
    let mode = match cached.metric {
        contracts::table::SparseMetric::Bm25 { .. } => SparseScoreMode::Bm25 {
            doc_lens: &cached.doc_lens,
            avg_dl: cached.avg_doc_len(),
            params: cached.params,
            num_docs: cached.doc_count,
        },
        contracts::table::SparseMetric::DotProduct => SparseScoreMode::Dot,
    };
    Ok(wand_search_lists_with_scratch(
        &refs,
        mode,
        top_k,
        |id| filter.allows_doc_id(id),
        &mut scratch.wand,
    ))
}

#[allow(clippy::too_many_arguments)]
fn run_multivec_branch(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    spec: &MultiVectorIndexSpec,
    query_vectors: &[Vec<f32>],
    top_k: usize,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<(Vec<(u64, f32)>, usize)> {
    let mv_cached = engine.get_or_open_multivec_index(snap, table_id, spec)?;
    let mut q_refs: Vec<&[f32]> = Vec::with_capacity(query_vectors.len());
    q_refs.extend(query_vectors.iter().map(Vec::as_slice));
    let hits = match filter {
        FilterStage::Filtered(state) => match &state.constraint {
            FilterConstraint::ExactIds(ids) => {
                let mut allowed: HashSet<u64> = HashSet::with_capacity(ids.len());
                allowed.extend(ids.iter().copied().map(u64::from));
                mv_cached.index.search_with_scratch(
                    &q_refs,
                    top_k,
                    Some(&allowed),
                    &mut scratch.multivec,
                )?
            }
            FilterConstraint::Bitmap(bitset) => mv_cached.index.search_filtered_with_scratch(
                &q_refs,
                top_k,
                |id| bitset.contains(id as u32),
                &mut scratch.multivec,
            )?,
        },
        FilterStage::Unfiltered => {
            mv_cached
                .index
                .search_with_scratch(&q_refs, top_k, None, &mut scratch.multivec)?
        }
    };
    Ok((hits, mv_cached.index.len()))
}
