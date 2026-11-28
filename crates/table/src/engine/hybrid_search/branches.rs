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
        hybrid_cache::{CachedPayloadIndex, resolve_doc_key_from_snap},
        hybrid_codec::convert_payload_predicate,
        sparse_ops::{SparseScoreMode, merge_query_weights, wand_search_lists_with_scratch},
        vector_search::LoadedSearchList,
    },
    keys,
};
use contracts::table::{
    MultiVectorIndexSpec, PayloadPredicate, SparseIndexSpec, TableId, TableSchema, VectorIndexSpec,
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
                        DenseBranchHits::Mapped(engine.search_dense_doc_ids_for_hybrid(
                            snap,
                            table_id,
                            spec,
                            query,
                            leg_k,
                            nprobe,
                            oversample,
                            Some(Arc::clone(bitset)),
                            Some(&state.cache),
                        )?)
                    }
                },
                FilterStage::Unfiltered => {
                    if needs_doc_ids {
                        DenseBranchHits::Mapped(engine.search_dense_doc_ids_for_hybrid(
                            snap, table_id, spec, query, leg_k, nprobe, oversample, None, None,
                        )?)
                    } else {
                        let raw = engine.search_dense_for_hybrid(
                            snap, table_id, spec, query, leg_k, nprobe, oversample, None,
                        )?;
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
        FilterExecutionPlan::PostFilterIvfBitmap => {
            FilterConstraint::Bitmap(Arc::new(planned.into_bitset()))
        }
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
    let check_vec_delta = !engine
        .vec_delta_tracker(table_id, vidx_id)
        .is_clean_empty_at(snap.generation());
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
        if check_vec_delta {
            let vd_key = keys::vec_delta_key(table_id, vidx_id, &key)?;
            if let Some(raw_vd) = snap.get(&vd_key)? {
                if decode_vec_delta_into(&raw_vd, dim, vec_buf)? {
                    scored.push((u64::from(doc_id), metric.distance(query, vec_buf)));
                }
                continue;
            }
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
        let mut unique_lists: Vec<PostingListId> =
            Vec::with_capacity(spfresh_pending.len().min(cached.directory.entries.len()));
        for &(_, list_id, _) in &spfresh_pending {
            if unique_lists.last().copied() != Some(list_id) {
                unique_lists.push(list_id);
            }
        }
        cached.prefetch_hot_entries(snap, table_id, vidx_id, &unique_lists)?;

        let mut loaded_meta: HashMap<PostingListId, LoadedSearchList> =
            HashMap::with_capacity(unique_lists.len());
        let mut targets: Vec<(PostingListId, usize, VectorRecordId)> =
            Vec::with_capacity(spfresh_pending.len());
        let mut target_doc_ids: Vec<u64> = Vec::with_capacity(spfresh_pending.len());
        let mut match_scratch = GroupMatchScratch::default();

        let mut group_start = 0;
        while group_start < spfresh_pending.len() {
            let list_id = spfresh_pending[group_start].1;
            let mut group_end = group_start + 1;
            while group_end < spfresh_pending.len() && spfresh_pending[group_end].1 == list_id {
                group_end += 1;
            }
            let group = &spfresh_pending[group_start..group_end];
            let list = engine.load_search_list_meta(
                snap,
                cached,
                table_id,
                vidx_id,
                list_id,
                &mut loaded_meta,
            )?;
            match_list_group_candidates(
                group,
                &list.record_ids,
                &mut match_scratch,
                &mut targets,
                &mut target_doc_ids,
            );
            group_start = group_end;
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

#[derive(Default)]
struct GroupMatchScratch {
    head: HashMap<VectorRecordId, usize>,
    next_same: Vec<usize>,
    slots: Vec<usize>,
}

const GROUP_LINEAR_MATCH_THRESHOLD: usize = 4;

fn match_list_group_candidates(
    group: &[(u64, PostingListId, VectorRecordId)],
    list_record_ids: &[VectorRecordId],
    scratch: &mut GroupMatchScratch,
    targets: &mut Vec<(PostingListId, usize, VectorRecordId)>,
    target_doc_ids: &mut Vec<u64>,
) {
    if group.len() < GROUP_LINEAR_MATCH_THRESHOLD {
        for &(doc_u64, list_id, record_id) in group {
            if let Some(slot) = list_record_ids.iter().position(|&id| id == record_id) {
                targets.push((list_id, slot, record_id));
                target_doc_ids.push(doc_u64);
            }
        }
        return;
    }

    scratch.head.clear();
    scratch.head.reserve(group.len());
    scratch.next_same.clear();
    scratch.next_same.resize(group.len(), usize::MAX);
    scratch.slots.clear();
    scratch.slots.resize(group.len(), usize::MAX);

    for (idx, &(_, _, record_id)) in group.iter().enumerate() {
        if let Some(prev_head) = scratch.head.insert(record_id, idx) {
            scratch.next_same[idx] = prev_head;
        }
    }

    let mut remaining = scratch.head.len();
    for (slot, &rid) in list_record_ids.iter().enumerate() {
        if let Some(mut idx) = scratch.head.remove(&rid) {
            while idx != usize::MAX {
                scratch.slots[idx] = slot;
                idx = scratch.next_same[idx];
            }
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
    }

    for (&(doc_u64, list_id, record_id), &slot) in group.iter().zip(scratch.slots.iter()) {
        if slot != usize::MAX {
            targets.push((list_id, slot, record_id));
            target_doc_ids.push(doc_u64);
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_linear_match(
        pending: &[(u64, PostingListId, VectorRecordId)],
        lists: &HashMap<PostingListId, Vec<VectorRecordId>>,
    ) -> (Vec<(PostingListId, usize, VectorRecordId)>, Vec<u64>) {
        let mut targets = Vec::new();
        let mut doc_ids = Vec::new();
        for &(doc_u64, list_id, record_id) in pending {
            if let Some(record_ids) = lists.get(&list_id)
                && let Some(slot) = record_ids.iter().position(|&id| id == record_id)
            {
                targets.push((list_id, slot, record_id));
                doc_ids.push(doc_u64);
            }
        }
        (targets, doc_ids)
    }

    fn grouped_match(
        pending: &[(u64, PostingListId, VectorRecordId)],
        lists: &HashMap<PostingListId, Vec<VectorRecordId>>,
    ) -> (Vec<(PostingListId, usize, VectorRecordId)>, Vec<u64>) {
        let mut sorted = pending.to_vec();
        sorted.sort_unstable_by_key(|&(_, list_id, _)| list_id);

        let mut targets = Vec::new();
        let mut doc_ids = Vec::new();
        let mut scratch = GroupMatchScratch::default();
        let mut start = 0;
        while start < sorted.len() {
            let list_id = sorted[start].1;
            let mut end = start + 1;
            while end < sorted.len() && sorted[end].1 == list_id {
                end += 1;
            }
            if let Some(record_ids) = lists.get(&list_id) {
                match_list_group_candidates(
                    &sorted[start..end],
                    record_ids,
                    &mut scratch,
                    &mut targets,
                    &mut doc_ids,
                );
            }
            start = end;
        }
        (targets, doc_ids)
    }

    #[test]
    fn grouped_candidate_matching_matches_reference_linear() {
        let mut lists: HashMap<PostingListId, Vec<VectorRecordId>> = HashMap::new();
        // List 1: unsorted with a duplicate record_id (102) to verify first-slot tie-breaking.
        lists.insert(1, vec![109, 102, 105, 100, 107, 102, 101, 108, 103, 104]);
        // List 2: 3 candidates (< 4 threshold).
        lists.insert(2, vec![204, 201, 203, 202, 200]);
        // List 3: exactly 4 candidates (== 4 threshold) with missing IDs.
        lists.insert(3, vec![305, 302, 304, 301]);
        // List 4: empty list.
        lists.insert(4, Vec::new());
        // List 5: large list (100 entries) with 12 candidates including duplicates in group.
        let list5: Vec<VectorRecordId> = (0..100).rev().map(|i| 5000 + i * 3).collect();
        lists.insert(5, list5);

        let mut pending = vec![
            // List 1: 6 candidates (>= 4), includes duplicate 102 and missing 999.
            (10, 1, 102),
            (11, 1, 999),
            (12, 1, 104),
            (13, 1, 109),
            (14, 1, 102),
            (15, 1, 100),
            // List 2: 2 candidates (< 4).
            (20, 2, 203),
            (21, 2, 299),
            // List 3: 4 candidates (== 4).
            (30, 3, 301),
            (31, 3, 399),
            (32, 3, 305),
            (33, 3, 302),
            // List 4: 5 candidates on empty list.
            (40, 4, 400),
            (41, 4, 401),
            (42, 4, 402),
            (43, 4, 403),
            (44, 4, 404),
        ];
        for i in 0..12u64 {
            let rid = if i % 4 == 0 { 5000 + 30 } else { 5000 + i * 21 };
            pending.push((50 + i, 5, rid));
        }

        // Compare against reference linear scan on the exact same sorted order.
        let mut sorted = pending.clone();
        sorted.sort_unstable_by_key(|&(_, list_id, _)| list_id);

        let expected = reference_linear_match(&sorted, &lists);
        let actual = grouped_match(&pending, &lists);
        assert_eq!(actual, expected);
        assert!(!actual.0.is_empty());
        // Verify duplicate record_id 102 in list 1 always picked slot 1 (first occurrence).
        let list1_102_slots: Vec<usize> = actual
            .0
            .iter()
            .filter(|&&(lid, _, rid)| lid == 1 && rid == 102)
            .map(|&(_, slot, _)| slot)
            .collect();
        assert_eq!(list1_102_slots, vec![1, 1]);
    }
}
