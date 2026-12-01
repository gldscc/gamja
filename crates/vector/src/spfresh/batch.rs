//! Batch GEMM SPFresh search execution across coalesced query LUTs.

#![forbid(unsafe_code)]

use std::{
    cell::RefCell,
    collections::{BTreeMap, BinaryHeap},
    sync::Arc,
};

use model::{IntHashMap, IntHashSet, int_hash_map_with_capacity};

use super::{
    CentroidDirectory, PostingListId, VectorRecordId,
    cascade::{
        ApproxCandidate, CascadeListQuery, CascadeStats, FastScanBlockSlice, OrderedF32,
        RerankCandidate, RerankContext, RerankScratch, ShortlistEntry, Stage1Scratch,
        ensure_cos_table, record_latest_approx, rerank_with_early_stopping, score_block_lanes,
        stage1_screen_list,
    },
    list::PostingList,
    search::{
        SearchHit, SearchParams, SearchScratch, SpfreshSearchCtx, search_spfresh_with_cascade,
        select_candidate_centroids,
    },
};
use crate::{
    DistanceMetric, Error, PreparedQuery, Quantizer, QuantizerKind, RaBitQ4Quantizer, Result,
    fastscan::{FASTSCAN_BLOCK_LANES, QueryLut4},
    quantizer::make_quantizer,
    simd,
};

/// One query inside a micro-batched [`search_spfresh_batch`] invocation.
pub struct BatchQuery<'a> {
    pub query: &'a [f32],
    pub params: SearchParams,
    pub candidate_lists: Option<&'a [PostingListId]>,
    pub allow_id: Option<&'a (dyn Fn(u64) -> bool + Sync)>,
}

impl<'a> BatchQuery<'a> {
    /// Creates an unfiltered [`BatchQuery`].
    pub fn new(query: &'a [f32], params: SearchParams) -> Self {
        Self {
            query,
            params,
            candidate_lists: None,
            allow_id: None,
        }
    }
}

/// Executes a fused batch of SPFresh queries reading raw vectors from loaded `PostingList`s.
pub fn search_spfresh_batch<L>(
    dir: &CentroidDirectory,
    queries: &[BatchQuery<'_>],
    mut load_list: L,
) -> Result<Vec<(Vec<SearchHit>, usize, CascadeStats)>>
where
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
{
    let dim = dir.config.dim;
    let loaded_lists: RefCell<IntHashMap<PostingListId, Arc<PostingList>>> =
        RefCell::new(IntHashMap::default());
    search_spfresh_batch_with_rerank(
        dir,
        queries,
        |list_id| {
            let list = load_list(list_id)?;
            loaded_lists.borrow_mut().insert(list_id, Arc::clone(&list));
            Ok(list)
        },
        |targets, out_f32| {
            let lists = loaded_lists.borrow();
            for (idx, &(list_id, slot, record_id)) in targets.iter().enumerate() {
                let list = lists.get(&list_id).ok_or(Error::NotFound)?;
                if list.record_ids.get(slot) != Some(&record_id) {
                    return Err(Error::Corruption(format!(
                        "rerank slot mismatch for list {list_id} slot {slot}"
                    )));
                }
                list.extract_raw_f32(slot, &mut out_f32[idx * dim..(idx + 1) * dim])?;
            }
            Ok(())
        },
    )
}

struct QueryState {
    query_norm_sq: f32,
    candidate_cap: usize,
    probed_lists: usize,
    stats: CascadeStats,
    prepared: PreparedQuery,
    s1_upper_heap: BinaryHeap<OrderedF32>,
    dedup_map: IntHashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
}

/// Executes a fused batch of SPFresh queries (`2..=32`+) using an external `rerank_fetch`.
///
/// Deduplicates/unions probed `PostingListId`s across the batch, streams each `AlignedBlock32`
/// once through [`crate::simd::fastscan32_lut_blocks_batch`] scoring active queries simultaneously,
/// and finishes with per-query provable error-bound early-stopping rerank.
pub fn search_spfresh_batch_with_rerank<L, R>(
    dir: &CentroidDirectory,
    queries: &[BatchQuery<'_>],
    mut load_list: L,
    mut rerank_fetch: R,
) -> Result<Vec<(Vec<SearchHit>, usize, CascadeStats)>>
where
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    dir.config.validate()?;
    if queries.is_empty() {
        return Ok(Vec::new());
    }
    if queries.len() == 1 {
        let q = &queries[0];
        let mut scratch = SearchScratch::new();
        let res = search_spfresh_with_cascade(
            SpfreshSearchCtx {
                dir,
                query: q.query,
                params: q.params,
                candidate_lists: q.candidate_lists,
            },
            |id| q.allow_id.is_none_or(|f| f(id)),
            load_list,
            rerank_fetch,
            &mut scratch,
        )?;
        return Ok(vec![res]);
    }

    let dim = dir.config.dim;
    let m = queries.len();
    for q in queries {
        if q.query.len() != dim {
            return Err(Error::InvalidArgument("query dimension mismatch"));
        }
        if q.params.k > 0
            && !dir.entries.is_empty()
            && (q.params.nprobe == 0 || q.params.oversample == 0)
        {
            return Err(Error::InvalidArgument("nprobe and oversample must be >= 1"));
        }
    }

    let is_rabitq4 = dir.config.quantizer_kind == QuantizerKind::RaBitQ4;
    let rabitq4 = is_rabitq4.then(|| RaBitQ4Quantizer::with_seed(dim, dir.config.rotation_seed));
    let std_quantizer: Option<Box<dyn Quantizer>> =
        (!is_rabitq4).then(|| make_quantizer(dir.config.quantizer_kind, dim));

    let mut cos_table = Vec::new();
    if let Some(rq) = &rabitq4 {
        ensure_cos_table(rq.padded_dim(), &mut cos_table);
    }

    let mut centroid_dists = Vec::new();
    let mut seen_list_ids = IntHashSet::default();
    let mut list_to_queries: BTreeMap<PostingListId, Vec<usize>> = BTreeMap::new();
    let mut q_states = Vec::with_capacity(m);

    for (qi, q) in queries.iter().enumerate() {
        let mut prepared = PreparedQuery::default();
        if q.params.k > 0 && !dir.entries.is_empty() {
            if let Some(rq) = &rabitq4 {
                if dir.config.metric != DistanceMetric::L2 {
                    rq.prepare_query_into(q.query, &mut prepared)?;
                }
            } else if let Some(sq) = &std_quantizer {
                sq.prepare_query_into(q.query, &mut prepared)?;
            }
            select_candidate_centroids(
                dir,
                q.query,
                q.params.nprobe,
                q.candidate_lists,
                &mut centroid_dists,
                &mut seen_list_ids,
            )?;
            for &(_, list_id) in &centroid_dists {
                list_to_queries.entry(list_id).or_default().push(qi);
            }
        }
        q_states.push(QueryState {
            query_norm_sq: simd::dot_f32(q.query, q.query),
            candidate_cap: q
                .params
                .k
                .saturating_mul(q.params.oversample)
                .max(q.params.k),
            probed_lists: 0,
            stats: CascadeStats::default(),
            prepared,
            s1_upper_heap: BinaryHeap::new(),
            dedup_map: IntHashMap::default(),
        });
    }

    let mut loaded_lists: IntHashMap<PostingListId, Arc<PostingList>> =
        int_hash_map_with_capacity(list_to_queries.len());
    let mut query_residual = Vec::with_capacity(dim);
    let mut s1_candidates = Vec::new();
    let mut block_masks_batch: Vec<Vec<u32>> = Vec::new();
    let mut centroid_dots: Vec<f32> = Vec::new();
    let mut s1_ran_flags: Vec<bool> = Vec::new();
    let mut active_for_block: Vec<usize> = Vec::new();
    let mut out_u32_batch: Vec<[u32; FASTSCAN_BLOCK_LANES]> = Vec::new();
    let mut decode_scratch = Vec::new();

    for (list_id, active_qs) in &list_to_queries {
        let list = load_list(*list_id)?;
        for &qi in active_qs {
            q_states[qi].probed_lists += 1;
        }
        if list.is_empty() {
            continue;
        }
        if list.dim != dim
            || list.metric != dir.config.metric
            || list.quantizer_kind != dir.config.quantizer_kind
        {
            return Err(Error::Corruption(format!(
                "posting list {list_id} configuration mismatch with directory"
            )));
        }

        let active_len = active_qs.len();
        if let Some(rq) = &rabitq4 {
            block_masks_batch.resize_with(active_len, Vec::new);
            centroid_dots.resize(active_len, 0.0);
            s1_ran_flags.resize(active_len, false);

            for (a_idx, &qi) in active_qs.iter().enumerate() {
                let q = &queries[qi];
                if dir.config.metric == DistanceMetric::L2 {
                    query_residual.clear();
                    for (&qv, &cv) in q.query.iter().zip(list.centroid.iter()) {
                        query_residual.push(qv - cv);
                    }
                    rq.prepare_query_into(&query_residual, &mut q_states[qi].prepared)?;
                }
                centroid_dots[a_idx] = simd::dot_f32(q.query, &list.centroid);
                let mut allow = |id: u64| q.allow_id.is_none_or(|f| f(id));
                let cap = q_states[qi].candidate_cap;
                let q_norm_sq = q_states[qi].query_norm_sq;
                let st = &mut q_states[qi];
                let list_query = CascadeListQuery {
                    prepared: &st.prepared,
                    metric: dir.config.metric,
                    query_norm_sq: q_norm_sq,
                    centroid_dot_q: centroid_dots[a_idx],
                };
                let (s1_ran, screened, kept) = stage1_screen_list(
                    &list,
                    list_query,
                    cap,
                    &cos_table,
                    &mut allow,
                    Stage1Scratch {
                        s1_upper_heap: &mut st.s1_upper_heap,
                        s1_candidates: &mut s1_candidates,
                        block_masks: &mut block_masks_batch[a_idx],
                    },
                );
                s1_ran_flags[a_idx] = s1_ran;
                st.stats.stage1_screened += screened;
                st.stats.stage1_kept += kept;
            }

            let num_blocks = list.packed_fastscan.len();
            for block_idx in 0..num_blocks {
                active_for_block.clear();
                for (a_idx, masks) in block_masks_batch[..active_len].iter().enumerate() {
                    if masks[block_idx] != 0 {
                        active_for_block.push(a_idx);
                    }
                }
                if active_for_block.is_empty() {
                    continue;
                }
                let batch_w = active_for_block.len();
                out_u32_batch.resize(batch_w, [0u32; FASTSCAN_BLOCK_LANES]);
                let mut lut_refs: Vec<&QueryLut4> = Vec::with_capacity(batch_w);
                for &a_idx in &active_for_block {
                    let qi = active_qs[a_idx];
                    lut_refs.push(&q_states[qi].prepared.rabitq4_lut);
                }
                list.packed_fastscan[block_idx]
                    .accumulate_batch(&lut_refs, &mut out_u32_batch[..batch_w]);

                let start_slot = block_idx * FASTSCAN_BLOCK_LANES;
                for (local_i, &a_idx) in active_for_block.iter().enumerate() {
                    let qi = active_qs[a_idx];
                    let q = &queries[qi];
                    let mut allow = |id: u64| q.allow_id.is_none_or(|f| f(id));
                    let st = &mut q_states[qi];
                    let scored = score_block_lanes(
                        &list,
                        FastScanBlockSlice {
                            list_id: *list_id,
                            start_slot,
                            lane_mask: block_masks_batch[a_idx][block_idx],
                            acc_u32: &out_u32_batch[local_i],
                        },
                        CascadeListQuery {
                            prepared: &st.prepared,
                            metric: dir.config.metric,
                            query_norm_sq: st.query_norm_sq,
                            centroid_dot_q: centroid_dots[a_idx],
                        },
                        (!s1_ran_flags[a_idx]).then_some(&mut allow),
                        &mut st.dedup_map,
                    );
                    st.stats.stage2_scored += scored;
                }
            }
            loaded_lists.insert(*list_id, list);
        } else if let Some(sq) = &std_quantizer {
            let code_stride = sq.code_bytes();
            let meta_stride = sq.meta_bytes();
            for &qi in active_qs {
                let q = &queries[qi];
                let st = &mut q_states[qi];
                for slot in 0..list.len() {
                    let id = list.record_ids[slot];
                    if !q.allow_id.is_none_or(|f| f(id)) {
                        continue;
                    }
                    st.stats.stage2_scored += 1;
                    let rec_ver = list.record_versions[slot];
                    let c_slice = &list.std_codes[slot * code_stride..(slot + 1) * code_stride];
                    let m_slice = &list.std_metas[slot * meta_stride..(slot + 1) * meta_stride];
                    let approx_dist = sq.score_prepared(
                        &st.prepared,
                        dir.config.metric,
                        c_slice,
                        m_slice,
                        &mut decode_scratch,
                    );
                    record_latest_approx(
                        &mut st.dedup_map,
                        id,
                        rec_ver,
                        approx_dist,
                        *list_id,
                        slot,
                    );
                }
            }
        }
    }

    let mut approx_heap: BinaryHeap<ApproxCandidate> = BinaryHeap::new();
    let mut shortlist: Vec<ShortlistEntry> = Vec::new();
    let mut rerank_targets = Vec::new();
    let mut rerank_vecs = Vec::new();
    let mut rerank_heap: BinaryHeap<RerankCandidate> = BinaryHeap::new();
    let mut temp_prepared = PreparedQuery::default();
    let mut results = Vec::with_capacity(m);

    for (qi, st) in q_states.iter_mut().enumerate() {
        let q = &queries[qi];
        if q.params.k == 0 || st.dedup_map.is_empty() {
            results.push((Vec::new(), st.probed_lists, st.stats));
            continue;
        }
        let rerank_ctx = RerankContext {
            dir,
            query: q.query,
            query_norm_sq: st.query_norm_sq,
            k: q.params.k,
            candidate_cap: st.candidate_cap,
            rabitq4: rabitq4.as_ref(),
            shared_prepared: &st.prepared,
            loaded_lists: &loaded_lists,
        };
        let mut rerank_scratch = RerankScratch {
            dedup_map: &mut st.dedup_map,
            approx_heap: &mut approx_heap,
            shortlist: &mut shortlist,
            rerank_targets: &mut rerank_targets,
            rerank_vecs: &mut rerank_vecs,
            rerank_heap: &mut rerank_heap,
            query_residual: &mut query_residual,
            temp_prepared: &mut temp_prepared,
        };
        let (hits, evaluated, early_stopped) =
            rerank_with_early_stopping(&rerank_ctx, &mut rerank_scratch, &mut rerank_fetch)?;
        st.stats.rerank_evaluated = evaluated;
        st.stats.rerank_early_stopped = early_stopped;
        results.push((hits, st.probed_lists, st.stats));
    }

    Ok(results)
}
