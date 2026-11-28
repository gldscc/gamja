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
    rabitq4::{exact_4bit_dot_and_norm_sq, rabitq4_distance_and_lower},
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

/// Runs Stage 1 (1-bit binary Hamming screening) on `list` when `list.len() >= STAGE1_MIN_LIST_LEN`.
///
/// Maintains a cross-list error-safe `s1_upper_heap` of `candidate_cap` Stage 1 upper distance
/// bounds and keeps candidates whose error-safe lower bound `s1_lower <= s1_tau`, ensuring 0%
/// Recall@10 regression while pruning distant lists/candidates before Stage 2 FastScan.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stage1_screen_list<F>(
    list: &PostingList,
    prepared: &PreparedQuery,
    metric: DistanceMetric,
    query_norm_sq: f32,
    centroid_dot_q: f32,
    candidate_cap: usize,
    allow_id: &mut F,
    cos_table: &[f32],
    s1_upper_heap: &mut BinaryHeap<OrderedF32>,
    s1_candidates: &mut Vec<(f32, usize)>,
    block_masks: &mut Vec<u32>,
) -> (bool, usize, usize)
where
    F: FnMut(u64) -> bool,
{
    let total = list.len();
    let num_blocks = list.packed_fastscan.len();
    block_masks.resize(num_blocks, 0);
    if total < STAGE1_MIN_LIST_LEN || list.rabitq1_codes.is_empty() {
        for (b_idx, mask) in block_masks.iter_mut().enumerate() {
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

    block_masks.fill(0);
    let bin_stride = list.binary_code_stride();
    let q_bits = &prepared.rabitq1_bits;
    let q_eff_norm = prepared.norm_sq.max(0.0).sqrt();
    let q_norm = query_norm_sq.max(0.0).sqrt();
    let max_h = cos_table.len().saturating_sub(1);
    let padded_dim = max_h.max(1);
    let eps_cos = (2.75 / (padded_dim as f32).sqrt()).min(0.40);
    let mut screened = 0usize;
    s1_candidates.clear();

    for slot in 0..total {
        let id = list.record_ids[slot];
        if !allow_id(id) {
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
        let (s1_lower, s1_upper) = match metric {
            DistanceMetric::L2 => {
                let lo = (prepared.norm_sq + res_norm_sq - 2.0 * q_eff_norm * res_norm * cos_hi)
                    .max(0.0);
                let hi = (prepared.norm_sq + res_norm_sq - 2.0 * q_eff_norm * res_norm * cos_lo)
                    .max(0.0);
                (lo, hi)
            }
            DistanceMetric::Dot => (
                -(centroid_dot_q + q_eff_norm * res_norm * cos_hi),
                -(centroid_dot_q + q_eff_norm * res_norm * cos_lo),
            ),
            DistanceMetric::Cosine => {
                let denom = q_norm * vec_norm_sq.max(0.0).sqrt();
                if denom == 0.0 || !denom.is_finite() {
                    (1.0, 1.0)
                } else {
                    (
                        1.0 - (centroid_dot_q + q_eff_norm * res_norm * cos_hi) / denom,
                        1.0 - (centroid_dot_q + q_eff_norm * res_norm * cos_lo) / denom,
                    )
                }
            }
        };
        push_bounded(s1_upper_heap, OrderedF32(s1_upper), candidate_cap);
        s1_candidates.push((s1_lower, slot));
    }

    let s1_tau = if s1_upper_heap.len() >= candidate_cap {
        s1_upper_heap.peek().map_or(f32::INFINITY, |w| w.0)
    } else {
        f32::INFINITY
    };

    let mut kept = 0usize;
    for &(s1_lower, slot) in s1_candidates.iter() {
        if s1_lower <= s1_tau {
            block_masks[slot / FASTSCAN_BLOCK_LANES] |= 1u32 << (slot % FASTSCAN_BLOCK_LANES);
            kept += 1;
        }
    }
    (true, screened, kept)
}

/// Scores active lanes in one `FastScanBlock32` (`acc_u32` already computed) and updates `dedup_map`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn score_block_lanes<F>(
    list: &PostingList,
    list_id: PostingListId,
    start_slot: usize,
    lane_mask: u32,
    acc_u32: &[u32; FASTSCAN_BLOCK_LANES],
    prepared: &PreparedQuery,
    metric: DistanceMetric,
    query_norm_sq: f32,
    centroid_dot_q: f32,
    check_allow: bool,
    allow_id: &mut F,
    dedup_map: &mut HashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
) -> usize
where
    F: FnMut(u64) -> bool,
{
    let total = list.len();
    let mut scored = 0usize;
    let mut mask = lane_mask;
    while mask != 0 {
        let lane = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let slot = start_slot + lane;
        if slot >= total {
            break;
        }
        let id = list.record_ids[slot];
        if check_allow && !allow_id(id) {
            continue;
        }
        scored += 1;
        let rec_ver = list.record_versions[slot];
        let m_slice = &list.rabitq4_metas[slot * 16..(slot + 1) * 16];
        let res_norm_sq = read_f32_le(m_slice, 0);
        let vec_norm_sq = read_f32_le(m_slice, 4);
        let scale = read_f32_le(m_slice, 8);
        let offset = read_f32_le(m_slice, 12);
        let est_dot_res = prepared
            .rabitq4_lut
            .estimate_dot(acc_u32[lane], scale, offset);
        let approx_dist = match metric {
            DistanceMetric::L2 => (prepared.norm_sq + res_norm_sq - 2.0 * est_dot_res).max(0.0),
            DistanceMetric::Dot => -(centroid_dot_q + est_dot_res),
            DistanceMetric::Cosine => simd::finish_cosine_distance(
                centroid_dot_q + est_dot_res,
                query_norm_sq,
                vec_norm_sq,
            ),
        };
        record_latest_approx(dedup_map, id, rec_ver, approx_dist, list_id, slot);
    }
    scored
}

/// Scans all blocks of a `RaBitQ4` `PostingList` using `FastScan64` on adjacent active pairs
/// and `FastScan32` on single active blocks, skipping all-zero Stage 1 blocks.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_rabitq4_list_blocks<F>(
    list: &PostingList,
    list_id: PostingListId,
    block_masks: &[u32],
    prepared: &PreparedQuery,
    metric: DistanceMetric,
    query_norm_sq: f32,
    centroid_dot_q: f32,
    check_allow: bool,
    allow_id: &mut F,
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
                &prepared.rabitq4_lut,
                &mut acc_u64,
            );
            let mut lo = [0u32; FASTSCAN_BLOCK_LANES];
            let mut hi = [0u32; FASTSCAN_BLOCK_LANES];
            lo.copy_from_slice(&acc_u64[..FASTSCAN_BLOCK_LANES]);
            hi.copy_from_slice(&acc_u64[FASTSCAN_BLOCK_LANES..]);
            scored += score_block_lanes(
                list,
                list_id,
                block_idx * FASTSCAN_BLOCK_LANES,
                mask0,
                &lo,
                prepared,
                metric,
                query_norm_sq,
                centroid_dot_q,
                check_allow,
                allow_id,
                dedup_map,
            );
            scored += score_block_lanes(
                list,
                list_id,
                (block_idx + 1) * FASTSCAN_BLOCK_LANES,
                block_masks[block_idx + 1],
                &hi,
                prepared,
                metric,
                query_norm_sq,
                centroid_dot_q,
                check_allow,
                allow_id,
                dedup_map,
            );
            block_idx += 2;
        } else {
            list.packed_fastscan[block_idx].accumulate(&prepared.rabitq4_lut, &mut acc_u32);
            scored += score_block_lanes(
                list,
                list_id,
                block_idx * FASTSCAN_BLOCK_LANES,
                mask0,
                &acc_u32,
                prepared,
                metric,
                query_norm_sq,
                centroid_dot_q,
                check_allow,
                allow_id,
                dedup_map,
            );
            block_idx += 1;
        }
    }
    scored
}

/// Computes `(d_approx_4bit, d_lower)` for shortlist candidates and executes bounded Top-K
/// exact reranking in ascending `d_approx` order with provable `d_lower > tau` early stopping.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rerank_with_early_stopping<R>(
    dir: &CentroidDirectory,
    query: &[f32],
    query_norm_sq: f32,
    k: usize,
    candidate_cap: usize,
    rabitq4: Option<&RaBitQ4Quantizer>,
    shared_prepared: &PreparedQuery,
    loaded_lists: &HashMap<PostingListId, Arc<PostingList>>,
    dedup_map: &mut HashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
    approx_heap: &mut BinaryHeap<ApproxCandidate>,
    shortlist: &mut Vec<ShortlistEntry>,
    rerank_targets: &mut Vec<(PostingListId, usize, VectorRecordId)>,
    rerank_vecs: &mut Vec<f32>,
    rerank_heap: &mut BinaryHeap<RerankCandidate>,
    query_residual: &mut Vec<f32>,
    temp_prepared: &mut PreparedQuery,
    rerank_fetch: &mut R,
) -> Result<(Vec<super::search::SearchHit>, usize, usize)>
where
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    approx_heap.clear();
    for (id, (_, distance, list_id, slot)) in dedup_map.drain() {
        push_bounded(
            approx_heap,
            ApproxCandidate {
                distance,
                list_id,
                slot,
                id,
            },
            candidate_cap,
        );
    }

    shortlist.clear();
    for cand in approx_heap.drain() {
        shortlist.push(ShortlistEntry {
            d_approx: cand.distance,
            d_lower: f32::NEG_INFINITY,
            list_id: cand.list_id,
            slot: cand.slot,
            id: cand.id,
        });
    }

    if let Some(rq) = rabitq4 {
        shortlist.sort_unstable_by_key(|c| (c.list_id, c.slot));
        let mut idx = 0usize;
        while idx < shortlist.len() {
            let list_id = shortlist[idx].list_id;
            let list = loaded_lists.get(&list_id).ok_or(Error::NotFound)?;
            let centroid_dot_q = simd::dot_f32(query, &list.centroid);
            let prep = if dir.config.metric == DistanceMetric::L2 {
                query_residual.clear();
                for (&q, &c) in query.iter().zip(list.centroid.iter()) {
                    query_residual.push(q - c);
                }
                rq.prepare_query_into(query_residual, temp_prepared)?;
                &*temp_prepared
            } else {
                shared_prepared
            };

            while idx < shortlist.len() && shortlist[idx].list_id == list_id {
                let slot = shortlist[idx].slot;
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
                let (d_approx, d_lower) = rabitq4_distance_and_lower(
                    dir.config.metric,
                    dir.config.raw_encoding,
                    dot_4bit,
                    norm_r_hat_sq,
                    res_norm_sq,
                    vec_norm_sq,
                    query_norm_sq,
                    prep.norm_sq,
                    centroid_dot_q,
                );
                shortlist[idx].d_approx = d_approx;
                shortlist[idx].d_lower = d_lower;
                idx += 1;
            }
        }
    }

    shortlist.sort_by(|a, b| a.d_approx.total_cmp(&b.d_approx).then(a.id.cmp(&b.id)));

    let dim = dir.config.dim;
    let total = shortlist.len();
    let first_batch = k.min(total);
    rerank_heap.clear();
    let mut evaluated = 0usize;
    let mut early_stopped = 0usize;

    if first_batch > 0 {
        rerank_targets.clear();
        for entry in &shortlist[..first_batch] {
            rerank_targets.push((entry.list_id, entry.slot, entry.id));
        }
        rerank_vecs.resize(first_batch * dim, 0.0);
        rerank_fetch(rerank_targets, &mut rerank_vecs[..first_batch * dim])?;
        for (i, entry) in shortlist[..first_batch].iter().enumerate() {
            let exact_dist = dir
                .config
                .metric
                .distance(query, &rerank_vecs[i * dim..(i + 1) * dim]);
            push_bounded(
                rerank_heap,
                RerankCandidate {
                    distance: exact_dist,
                    id: entry.id,
                },
                k,
            );
            evaluated += 1;
        }
    }

    let mut pos = first_batch;
    let chunk_cap = k.clamp(4, 16);
    while pos < total {
        let tau = rerank_heap
            .peek()
            .map_or(f32::INFINITY, |worst| worst.distance);
        rerank_targets.clear();
        while pos < total && rerank_targets.len() < chunk_cap {
            let entry = shortlist[pos];
            pos += 1;
            if rerank_heap.len() >= k && entry.d_lower > tau {
                early_stopped += 1;
                continue;
            }
            rerank_targets.push((entry.list_id, entry.slot, entry.id));
        }
        if !rerank_targets.is_empty() {
            let batch_len = rerank_targets.len();
            rerank_vecs.resize(batch_len * dim, 0.0);
            rerank_fetch(rerank_targets, &mut rerank_vecs[..batch_len * dim])?;
            for (i, &(_, _, id)) in rerank_targets.iter().enumerate() {
                let exact_dist = dir
                    .config
                    .metric
                    .distance(query, &rerank_vecs[i * dim..(i + 1) * dim]);
                push_bounded(
                    rerank_heap,
                    RerankCandidate {
                        distance: exact_dist,
                        id,
                    },
                    k,
                );
                evaluated += 1;
            }
        }
    }

    let mut hits: Vec<super::search::SearchHit> = rerank_heap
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
