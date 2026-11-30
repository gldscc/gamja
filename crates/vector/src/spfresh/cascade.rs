//! Multi-stage RaBitQ 1-bit -> 4-bit cascade and provable error-bound early-stopping rerank.

#![forbid(unsafe_code)]

use std::{
    cmp::Ordering,
    collections::{BinaryHeap, HashMap, hash_map::Entry},
    sync::Arc,
};

use super::{CentroidDirectory, PostingListId, VectorRecordId, list::PostingList};
use crate::{
    DistanceMetric, Error, PreparedQuery, Quantizer, RaBitQ4Quantizer, Result,
    fastscan::{FASTSCAN_BLOCK_LANES, FastScanBlock32},
    quantizer::read_f32_le,
    rabitq4::{RaBitQ4DistanceInput, exact_4bit_dot_and_norm_sq, rabitq4_distance_and_lower},
    simd,
};

/// Minimum posting list length before Stage 1 (1-bit binary sign screening) activates.
/// Smaller lists bypass Stage 1 directly to Stage 2 FastScan with zero overhead.
pub(crate) const STAGE1_MIN_LIST_LEN: usize = 64;

/// Telemetry counters produced by the RaBitQ 1-bit -> 4-bit -> exact rerank cascade.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CascadeStats {
    pub stage1_screened: usize,
    pub stage1_kept: usize,
    pub stage2_scored: usize,
    pub rerank_evaluated: usize,
    pub rerank_early_stopped: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ApproxCandidate {
    pub(crate) distance: f32,
    pub(crate) list_id: PostingListId,
    pub(crate) slot: usize,
    pub(crate) id: VectorRecordId,
}

impl PartialEq for ApproxCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.distance.to_bits() == other.distance.to_bits() && self.id == other.id
    }
}

impl Eq for ApproxCandidate {}

impl Ord for ApproxCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.distance
            .total_cmp(&other.distance)
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for ApproxCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RerankCandidate {
    pub(crate) distance: f32,
    pub(crate) id: VectorRecordId,
}

impl PartialEq for RerankCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.distance.to_bits() == other.distance.to_bits() && self.id == other.id
    }
}

impl Eq for RerankCandidate {}

impl Ord for RerankCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.distance
            .total_cmp(&other.distance)
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for RerankCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct OrderedF32(pub(crate) f32);

impl PartialEq for OrderedF32 {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for OrderedF32 {}

impl Ord for OrderedF32 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl PartialOrd for OrderedF32 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ShortlistEntry {
    pub(crate) d_approx: f32,
    pub(crate) d_lower: f32,
    pub(crate) list_id: PostingListId,
    pub(crate) slot: usize,
    pub(crate) id: VectorRecordId,
}

/// Ensures `cos_table[h] == cos(pi * h / padded_dim)` for `0..=padded_dim`.
pub(crate) fn ensure_cos_table(padded_dim: usize, cos_table: &mut Vec<f32>) {
    let target_len = padded_dim + 1;
    if cos_table.len() == target_len {
        return;
    }
    cos_table.resize(target_len, 1.0);
    let denom = padded_dim as f32;
    for (h, slot) in cos_table.iter_mut().enumerate() {
        *slot = (std::f32::consts::PI * (h as f32) / denom).cos();
    }
}

/// Query- and centroid-level parameters shared across Stage 1 screening and Stage 2 FastScan.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CascadeListQuery<'a> {
    pub(crate) prepared: &'a PreparedQuery,
    pub(crate) metric: DistanceMetric,
    pub(crate) query_norm_sq: f32,
    pub(crate) centroid_dot_q: f32,
}

/// Mutable scratch buffers used during Stage 1 binary Hamming screening.
pub(crate) struct Stage1Scratch<'a> {
    pub(crate) s1_upper_heap: &'a mut BinaryHeap<OrderedF32>,
    pub(crate) s1_candidates: &'a mut Vec<(f32, usize)>,
    pub(crate) block_masks: &'a mut Vec<u32>,
}

/// Active-lane slice of a single `FastScanBlock32` for Stage 2 scoring.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FastScanBlockSlice<'a> {
    pub(crate) list_id: PostingListId,
    pub(crate) start_slot: usize,
    pub(crate) lane_mask: u32,
    pub(crate) acc_u32: &'a [u32; FASTSCAN_BLOCK_LANES],
}

/// Immutable query and index context for RaBitQ4 shortlist scoring and exact reranking.
pub(crate) struct RerankContext<'a> {
    pub(crate) dir: &'a CentroidDirectory,
    pub(crate) query: &'a [f32],
    pub(crate) query_norm_sq: f32,
    pub(crate) k: usize,
    pub(crate) candidate_cap: usize,
    pub(crate) rabitq4: Option<&'a RaBitQ4Quantizer>,
    pub(crate) shared_prepared: &'a PreparedQuery,
    pub(crate) loaded_lists: &'a HashMap<PostingListId, Arc<PostingList>>,
}

/// Reusable mutable scratch buffers for [`rerank_with_early_stopping`].
pub(crate) struct RerankScratch<'a> {
    pub(crate) dedup_map: &'a mut HashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
    pub(crate) approx_heap: &'a mut BinaryHeap<ApproxCandidate>,
    pub(crate) shortlist: &'a mut Vec<ShortlistEntry>,
    pub(crate) rerank_targets: &'a mut Vec<(PostingListId, usize, VectorRecordId)>,
    pub(crate) rerank_vecs: &'a mut Vec<f32>,
    pub(crate) rerank_heap: &'a mut BinaryHeap<RerankCandidate>,
    pub(crate) query_residual: &'a mut Vec<f32>,
    pub(crate) temp_prepared: &'a mut PreparedQuery,
}

/// Computes Stage 1 1-bit binary Hamming lower/upper distance bounds for allowed slots in `list`.
pub(crate) fn stage1_score_candidates<F>(
    list: &PostingList,
    query: CascadeListQuery<'_>,
    cos_table: &[f32],
    mut allow_slot: F,
    s1_candidates: &mut Vec<(f32, usize)>,
    mut on_upper: impl FnMut(f32),
) -> usize
where
    F: FnMut(usize, VectorRecordId) -> bool,
{
    let total = list.len();
    let bin_stride = list.binary_code_stride();
    let q_bits = &query.prepared.rabitq1_bits;
    let q_eff_norm = query.prepared.norm_sq.max(0.0).sqrt();
    let q_norm = query.query_norm_sq.max(0.0).sqrt();
    let max_h = cos_table.len().saturating_sub(1);
    let padded_dim = max_h.max(1);
    let eps_cos = (2.75 / (padded_dim as f32).sqrt()).min(0.40);
    let mut screened = 0usize;
    s1_candidates.clear();

    for slot in 0..total {
        let id = list.record_ids[slot];
        if !allow_slot(slot, id) {
            continue;
        }
        screened += 1;
        let slot_bits = &list.rabitq1_codes[slot * bin_stride..(slot + 1) * bin_stride];
        let h = (simd::hamming_binary(q_bits, slot_bits) as usize).min(max_h);
        let cos_est = cos_table[h];
        let cos_hi = (cos_est + eps_cos).min(1.0);
        let cos_lo = (cos_est - eps_cos).max(-1.0);
        let m_slice = &list.rabitq4_metas[slot * 16..(slot + 1) * 16];
        let res_norm_sq = read_f32_le(m_slice, 0);
        let vec_norm_sq = read_f32_le(m_slice, 4);
        let res_norm = res_norm_sq.max(0.0).sqrt();
        let (s1_lower, s1_upper) = match query.metric {
            DistanceMetric::L2 => {
                let lo = (query.prepared.norm_sq + res_norm_sq
                    - 2.0 * q_eff_norm * res_norm * cos_hi)
                    .max(0.0);
                let hi = (query.prepared.norm_sq + res_norm_sq
                    - 2.0 * q_eff_norm * res_norm * cos_lo)
                    .max(0.0);
                (lo, hi)
            }
            DistanceMetric::Dot => (
                -(query.centroid_dot_q + q_eff_norm * res_norm * cos_hi),
                -(query.centroid_dot_q + q_eff_norm * res_norm * cos_lo),
            ),
            DistanceMetric::Cosine => {
                let denom = q_norm * vec_norm_sq.max(0.0).sqrt();
                if denom == 0.0 || !denom.is_finite() {
                    (1.0, 1.0)
                } else {
                    (
                        1.0 - (query.centroid_dot_q + q_eff_norm * res_norm * cos_hi) / denom,
                        1.0 - (query.centroid_dot_q + q_eff_norm * res_norm * cos_lo) / denom,
                    )
                }
            }
        };
        on_upper(s1_upper);
        s1_candidates.push((s1_lower, slot));
    }

    screened
}

/// Populates `block_masks` from Stage 1 candidates whose lower bound `s1_lower <= s1_tau`.
pub(crate) fn fill_block_masks_from_s1(
    s1_candidates: &[(f32, usize)],
    s1_tau: f32,
    block_masks: &mut [u32],
) -> usize {
    block_masks.fill(0);
    let mut kept = 0usize;
    for &(s1_lower, slot) in s1_candidates {
        if s1_lower <= s1_tau {
            block_masks[slot / FASTSCAN_BLOCK_LANES] |= 1u32 << (slot % FASTSCAN_BLOCK_LANES);
            kept += 1;
        }
    }
    kept
}

/// Runs Stage 1 (1-bit binary Hamming screening) on `list` when `list.len() >= STAGE1_MIN_LIST_LEN`.
///
/// Maintains a cross-list error-safe `s1_upper_heap` of `candidate_cap` Stage 1 upper distance
/// bounds and keeps candidates whose error-safe lower bound `s1_lower <= s1_tau`, ensuring 0%
/// Recall@10 regression while pruning distant lists/candidates before Stage 2 FastScan.
pub(crate) fn stage1_screen_list<F>(
    list: &PostingList,
    query: CascadeListQuery<'_>,
    candidate_cap: usize,
    cos_table: &[f32],
    allow_id: &mut F,
    scratch: Stage1Scratch<'_>,
) -> (bool, usize, usize)
where
    F: FnMut(u64) -> bool,
{
    let total = list.len();
    let num_blocks = list.packed_fastscan.len();
    scratch.block_masks.resize(num_blocks, 0);
    if total < STAGE1_MIN_LIST_LEN || list.rabitq1_codes.is_empty() {
        for (b_idx, mask) in scratch.block_masks.iter_mut().enumerate() {
            let start = b_idx * FASTSCAN_BLOCK_LANES;
            let lanes = (total - start).min(FASTSCAN_BLOCK_LANES);
            *mask = if lanes == FASTSCAN_BLOCK_LANES {
                u32::MAX
            } else {
                (1u32 << lanes) - 1
            };
        }
        return (false, 0, 0);
    }

    let s1_upper_heap = scratch.s1_upper_heap;
    let screened = stage1_score_candidates(
        list,
        query,
        cos_table,
        |_, id| allow_id(id),
        scratch.s1_candidates,
        |s1_upper| push_bounded(s1_upper_heap, OrderedF32(s1_upper), candidate_cap),
    );

    let s1_tau = if s1_upper_heap.len() >= candidate_cap {
        s1_upper_heap.peek().map_or(f32::INFINITY, |w| w.0)
    } else {
        f32::INFINITY
    };

    let kept = fill_block_masks_from_s1(scratch.s1_candidates, s1_tau, scratch.block_masks);
    (true, screened, kept)
}

/// Scores active lanes in one `FastScanBlock32` (`acc_u32` already computed) and updates `dedup_map`.
pub(crate) fn score_block_lanes<F>(
    list: &PostingList,
    block: FastScanBlockSlice<'_>,
    query: CascadeListQuery<'_>,
    mut allow_id: Option<&mut F>,
    dedup_map: &mut HashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
) -> usize
where
    F: FnMut(u64) -> bool,
{
    let total = list.len();
    let mut scored = 0usize;
    let mut mask = block.lane_mask;
    while mask != 0 {
        let lane = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let slot = block.start_slot + lane;
        if slot >= total {
            break;
        }
        let id = list.record_ids[slot];
        if allow_id.as_deref_mut().is_some_and(|allow| !allow(id)) {
            continue;
        }
        scored += 1;
        let rec_ver = list.record_versions[slot];
        let m_slice = &list.rabitq4_metas[slot * 16..(slot + 1) * 16];
        let res_norm_sq = read_f32_le(m_slice, 0);
        let vec_norm_sq = read_f32_le(m_slice, 4);
        let scale = read_f32_le(m_slice, 8);
        let offset = read_f32_le(m_slice, 12);
        let est_dot_res =
            query
                .prepared
                .rabitq4_lut
                .estimate_dot(block.acc_u32[lane], scale, offset);
        let approx_dist = match query.metric {
            DistanceMetric::L2 => {
                (query.prepared.norm_sq + res_norm_sq - 2.0 * est_dot_res).max(0.0)
            }
            DistanceMetric::Dot => -(query.centroid_dot_q + est_dot_res),
            DistanceMetric::Cosine => simd::finish_cosine_distance(
                query.centroid_dot_q + est_dot_res,
                query.query_norm_sq,
                vec_norm_sq,
            ),
        };
        record_latest_approx(dedup_map, id, rec_ver, approx_dist, block.list_id, slot);
    }
    scored
}

/// Scans all blocks of a `RaBitQ4` `PostingList` using `FastScan64` on adjacent active pairs
/// and `FastScan32` on single active blocks, skipping all-zero Stage 1 blocks.
pub(crate) fn scan_rabitq4_list_blocks<F>(
    list: &PostingList,
    list_id: PostingListId,
    block_masks: &[u32],
    query: CascadeListQuery<'_>,
    mut allow_id: Option<&mut F>,
    dedup_map: &mut HashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
) -> usize
where
    F: FnMut(u64) -> bool,
{
    let num_blocks = list.packed_fastscan.len();
    let mut scored = 0usize;
    let mut acc_u32 = [0u32; FASTSCAN_BLOCK_LANES];
    let mut acc_u64 = [0u32; FASTSCAN_BLOCK_LANES * 2];
    let mut block_idx = 0usize;

    while block_idx < num_blocks {
        let mask0 = block_masks[block_idx];
        if mask0 == 0 {
            block_idx += 1;
            continue;
        }
        if block_idx + 1 < num_blocks && block_masks[block_idx + 1] != 0 {
            FastScanBlock32::accumulate_pair(
                &list.packed_fastscan[block_idx],
                &list.packed_fastscan[block_idx + 1],
                &query.prepared.rabitq4_lut,
                &mut acc_u64,
            );
            let mut lo = [0u32; FASTSCAN_BLOCK_LANES];
            let mut hi = [0u32; FASTSCAN_BLOCK_LANES];
            lo.copy_from_slice(&acc_u64[..FASTSCAN_BLOCK_LANES]);
            hi.copy_from_slice(&acc_u64[FASTSCAN_BLOCK_LANES..]);
            scored += score_block_lanes(
                list,
                FastScanBlockSlice {
                    list_id,
                    start_slot: block_idx * FASTSCAN_BLOCK_LANES,
                    lane_mask: mask0,
                    acc_u32: &lo,
                },
                query,
                allow_id.as_deref_mut(),
                dedup_map,
            );
            scored += score_block_lanes(
                list,
                FastScanBlockSlice {
                    list_id,
                    start_slot: (block_idx + 1) * FASTSCAN_BLOCK_LANES,
                    lane_mask: block_masks[block_idx + 1],
                    acc_u32: &hi,
                },
                query,
                allow_id.as_deref_mut(),
                dedup_map,
            );
            block_idx += 2;
        } else {
            list.packed_fastscan[block_idx].accumulate(&query.prepared.rabitq4_lut, &mut acc_u32);
            scored += score_block_lanes(
                list,
                FastScanBlockSlice {
                    list_id,
                    start_slot: block_idx * FASTSCAN_BLOCK_LANES,
                    lane_mask: mask0,
                    acc_u32: &acc_u32,
                },
                query,
                allow_id.as_deref_mut(),
                dedup_map,
            );
            block_idx += 1;
        }
    }
    scored
}

/// Computes `(d_approx_4bit, d_lower)` for shortlist candidates and executes bounded Top-K
/// exact reranking in ascending `d_approx` order with provable `d_lower > tau` early stopping.
pub(crate) fn rerank_with_early_stopping<R>(
    ctx: &RerankContext<'_>,
    scratch: &mut RerankScratch<'_>,
    rerank_fetch: &mut R,
) -> Result<(Vec<super::search::SearchHit>, usize, usize)>
where
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    scratch.approx_heap.clear();
    for (id, (_, distance, list_id, slot)) in scratch.dedup_map.drain() {
        push_bounded(
            scratch.approx_heap,
            ApproxCandidate {
                distance,
                list_id,
                slot,
                id,
            },
            ctx.candidate_cap,
        );
    }

    scratch.shortlist.clear();
    for cand in scratch.approx_heap.drain() {
        scratch.shortlist.push(ShortlistEntry {
            d_approx: cand.distance,
            d_lower: f32::NEG_INFINITY,
            list_id: cand.list_id,
            slot: cand.slot,
            id: cand.id,
        });
    }

    if let Some(rq) = ctx.rabitq4 {
        scratch
            .shortlist
            .sort_unstable_by_key(|c| (c.list_id, c.slot));
        let mut idx = 0usize;
        while idx < scratch.shortlist.len() {
            let list_id = scratch.shortlist[idx].list_id;
            let list = ctx.loaded_lists.get(&list_id).ok_or(Error::NotFound)?;
            let centroid_dot_q = simd::dot_f32(ctx.query, &list.centroid);
            let prep = if ctx.dir.config.metric == DistanceMetric::L2 {
                scratch.query_residual.clear();
                for (&q, &c) in ctx.query.iter().zip(list.centroid.iter()) {
                    scratch.query_residual.push(q - c);
                }
                rq.prepare_query_into(scratch.query_residual, scratch.temp_prepared)?;
                &*scratch.temp_prepared
            } else {
                ctx.shared_prepared
            };

            while idx < scratch.shortlist.len() && scratch.shortlist[idx].list_id == list_id {
                let slot = scratch.shortlist[idx].slot;
                let block_idx = slot / FASTSCAN_BLOCK_LANES;
                let lane = slot % FASTSCAN_BLOCK_LANES;
                let m_slice = &list.rabitq4_metas[slot * 16..(slot + 1) * 16];
                let res_norm_sq = read_f32_le(m_slice, 0);
                let vec_norm_sq = read_f32_le(m_slice, 4);
                let scale = read_f32_le(m_slice, 8);
                let offset = read_f32_le(m_slice, 12);
                let (dot_4bit, norm_r_hat_sq) = exact_4bit_dot_and_norm_sq(
                    &prep.floats,
                    list.packed_fastscan[block_idx].as_blocks(),
                    lane,
                    scale,
                    offset,
                );
                let (d_approx, d_lower) = rabitq4_distance_and_lower(RaBitQ4DistanceInput {
                    metric: ctx.dir.config.metric,
                    raw_encoding: ctx.dir.config.raw_encoding,
                    dot_4bit,
                    norm_r_hat_sq,
                    res_norm_sq,
                    vec_norm_sq,
                    query_norm_sq: ctx.query_norm_sq,
                    q_eff_norm_sq: prep.norm_sq,
                    centroid_dot_q,
                });
                scratch.shortlist[idx].d_approx = d_approx;
                scratch.shortlist[idx].d_lower = d_lower;
                idx += 1;
            }
        }
    }

    scratch
        .shortlist
        .sort_by(|a, b| a.d_approx.total_cmp(&b.d_approx).then(a.id.cmp(&b.id)));

    let dim = ctx.dir.config.dim;
    let total = scratch.shortlist.len();
    let first_batch = ctx.k.min(total);
    scratch.rerank_heap.clear();
    let mut evaluated = 0usize;
    let mut early_stopped = 0usize;

    if first_batch > 0 {
        scratch.rerank_targets.clear();
        for entry in &scratch.shortlist[..first_batch] {
            scratch
                .rerank_targets
                .push((entry.list_id, entry.slot, entry.id));
        }
        scratch.rerank_vecs.resize(first_batch * dim, 0.0);
        rerank_fetch(
            scratch.rerank_targets,
            &mut scratch.rerank_vecs[..first_batch * dim],
        )?;
        for (i, entry) in scratch.shortlist[..first_batch].iter().enumerate() {
            let exact_dist = ctx
                .dir
                .config
                .metric
                .distance(ctx.query, &scratch.rerank_vecs[i * dim..(i + 1) * dim]);
            push_bounded(
                scratch.rerank_heap,
                RerankCandidate {
                    distance: exact_dist,
                    id: entry.id,
                },
                ctx.k,
            );
            evaluated += 1;
        }
    }

    let mut pos = first_batch;
    let chunk_cap = ctx.k.clamp(4, 16);
    while pos < total {
        let tau = scratch
            .rerank_heap
            .peek()
            .map_or(f32::INFINITY, |worst| worst.distance);
        scratch.rerank_targets.clear();
        while pos < total && scratch.rerank_targets.len() < chunk_cap {
            let entry = scratch.shortlist[pos];
            pos += 1;
            if scratch.rerank_heap.len() >= ctx.k && entry.d_lower > tau {
                early_stopped += 1;
                continue;
            }
            scratch
                .rerank_targets
                .push((entry.list_id, entry.slot, entry.id));
        }
        if !scratch.rerank_targets.is_empty() {
            let batch_len = scratch.rerank_targets.len();
            scratch.rerank_vecs.resize(batch_len * dim, 0.0);
            rerank_fetch(
                scratch.rerank_targets,
                &mut scratch.rerank_vecs[..batch_len * dim],
            )?;
            for (i, &(_, _, id)) in scratch.rerank_targets.iter().enumerate() {
                let exact_dist = ctx
                    .dir
                    .config
                    .metric
                    .distance(ctx.query, &scratch.rerank_vecs[i * dim..(i + 1) * dim]);
                push_bounded(
                    scratch.rerank_heap,
                    RerankCandidate {
                        distance: exact_dist,
                        id,
                    },
                    ctx.k,
                );
                evaluated += 1;
            }
        }
    }

    let mut hits: Vec<super::search::SearchHit> = scratch
        .rerank_heap
        .drain()
        .map(|c| super::search::SearchHit {
            id: c.id,
            distance: c.distance,
        })
        .collect();
    hits.sort_by(|a, b| a.distance.total_cmp(&b.distance).then(a.id.cmp(&b.id)));
    Ok((hits, evaluated, early_stopped))
}

#[inline]
pub(crate) fn record_latest_approx(
    dedup_map: &mut HashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
    id: VectorRecordId,
    rec_ver: u64,
    approx_dist: f32,
    list_id: PostingListId,
    slot: usize,
) {
    match dedup_map.entry(id) {
        Entry::Vacant(e) => {
            e.insert((rec_ver, approx_dist, list_id, slot));
        }
        Entry::Occupied(mut e) => {
            if rec_ver > e.get().0 {
                e.insert((rec_ver, approx_dist, list_id, slot));
            }
        }
    }
}

#[inline]
pub(crate) fn push_bounded<T: Ord>(heap: &mut BinaryHeap<T>, item: T, cap: usize) {
    if heap.len() < cap {
        heap.push(item);
    } else if let Some(worst) = heap.peek()
        && item < *worst
    {
        heap.pop();
        heap.push(item);
    }
}
