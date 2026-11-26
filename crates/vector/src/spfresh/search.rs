//! Bounded Top-K SPFresh search with FastScan32 `RaBitQ4` scoring, version deduplication,
//! and pluggable exact SIMD reranking.

#![forbid(unsafe_code)]

use std::{
    cell::RefCell,
    cmp::Ordering,
    collections::{BinaryHeap, HashMap, HashSet, hash_map::Entry},
    sync::Arc,
};

use super::{CentroidDirectory, PostingListId, VectorRecordId, list::PostingList};
use crate::{
    DistanceMetric, Error, PreparedQuery, Quantizer, QuantizerKind, RaBitQ4Quantizer, Result,
    fastscan::FASTSCAN_BLOCK_LANES,
    quantizer::{make_quantizer, read_f32_le},
    simd,
};

/// Search parameters for bounded Top-K SPFresh retrieval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchParams {
    pub k: usize,
    pub nprobe: usize,
    pub oversample: usize,
}

impl SearchParams {
    /// Creates default search parameters (`oversample = 4`).
    pub fn new(k: usize, nprobe: usize) -> Self {
        Self {
            k,
            nprobe,
            oversample: 4,
        }
    }
}

/// Ranked search result hit (`distance` smaller is closer).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SearchHit {
    pub id: u64,
    pub distance: f32,
}

#[derive(Debug, Clone, Copy)]
struct ApproxCandidate {
    distance: f32,
    list_id: PostingListId,
    slot: usize,
    id: VectorRecordId,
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
struct RerankCandidate {
    distance: f32,
    id: VectorRecordId,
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

/// Reusable per-worker search buffers eliminating per-query heap churn.
#[derive(Debug, Default)]
pub struct SearchScratch {
    centroid_dists: Vec<(f32, PostingListId)>,
    seen_list_ids: HashSet<PostingListId>,
    prepared: PreparedQuery,
    query_residual: Vec<f32>,
    dedup_map: HashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
    approx_heap: BinaryHeap<ApproxCandidate>,
    rerank_heap: BinaryHeap<RerankCandidate>,
    rerank_targets: Vec<(PostingListId, usize, VectorRecordId)>,
    rerank_vecs: Vec<f32>,
    decode_scratch: Vec<f32>,
    reserved_bytes: usize,
}

impl SearchScratch {
    /// Creates an empty [`SearchScratch`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Total byte capacity currently accounted for across reusable scratch buffers.
    pub fn reserved_bytes(&self) -> usize {
        self.centroid_dists.capacity() * std::mem::size_of::<(f32, PostingListId)>()
            + self.prepared.capacity_bytes()
            + self.query_residual.capacity() * 4
            + self.dedup_map.capacity()
                * std::mem::size_of::<(VectorRecordId, (u64, f32, PostingListId, usize))>()
            + self.approx_heap.capacity() * std::mem::size_of::<ApproxCandidate>()
            + self.rerank_heap.capacity() * std::mem::size_of::<RerankCandidate>()
            + self.rerank_targets.capacity()
                * std::mem::size_of::<(PostingListId, usize, VectorRecordId)>()
            + self.rerank_vecs.capacity() * 4
            + self.decode_scratch.capacity() * 4
    }
}

/// Executes bounded Top-K SPFresh search reading raw rerank vectors directly from the loaded
/// [`Arc<PostingList>`]s, returning `(hits, probed_list_count)`.
pub fn search_spfresh<F, L>(
    dir: &CentroidDirectory,
    query: &[f32],
    params: SearchParams,
    candidate_lists: Option<&[PostingListId]>,
    allow_id: F,
    mut load_list: L,
    scratch: &mut SearchScratch,
) -> Result<(Vec<SearchHit>, usize)>
where
    F: FnMut(u64) -> bool,
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
{
    let dim = dir.config.dim;
    let loaded_lists: RefCell<HashMap<PostingListId, Arc<PostingList>>> =
        RefCell::new(HashMap::with_capacity(params.nprobe.min(dir.entries.len())));

    search_spfresh_with_rerank(
        dir,
        query,
        params,
        candidate_lists,
        allow_id,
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
        scratch,
    )
}

/// Executes bounded Top-K SPFresh search with an external batch raw-vector fetcher `rerank_fetch`.
///
/// `rerank_fetch` receives `(list_id, slot, record_id)` tuples for the top `k * oversample`
/// approximate candidates and writes `dim` `f32`s per candidate into `out_f32`.
#[allow(clippy::too_many_arguments)]
pub fn search_spfresh_with_rerank<F, L, R>(
    dir: &CentroidDirectory,
    query: &[f32],
    params: SearchParams,
    candidate_lists: Option<&[PostingListId]>,
    mut allow_id: F,
    mut load_list: L,
    mut rerank_fetch: R,
    scratch: &mut SearchScratch,
) -> Result<(Vec<SearchHit>, usize)>
where
    F: FnMut(u64) -> bool,
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    dir.config.validate()?;
    let dim = dir.config.dim;
    if query.len() != dim {
        return Err(Error::InvalidArgument("query dimension mismatch"));
    }
    if params.k == 0 || dir.entries.is_empty() {
        return Ok((Vec::new(), 0));
    }
    if params.nprobe == 0 || params.oversample == 0 {
        return Err(Error::InvalidArgument("nprobe and oversample must be >= 1"));
    }

    select_candidate_centroids(dir, query, params.nprobe, candidate_lists, scratch)?;
    if scratch.centroid_dists.is_empty() {
        return Ok((Vec::new(), 0));
    }

    let is_rabitq4 = dir.config.quantizer_kind == QuantizerKind::RaBitQ4;
    let rabitq4 = is_rabitq4.then(|| RaBitQ4Quantizer::with_seed(dim, dir.config.rotation_seed));
    let std_quantizer: Option<Box<dyn Quantizer>> =
        (!is_rabitq4).then(|| make_quantizer(dir.config.quantizer_kind, dim));

    if let Some(rq) = &rabitq4 {
        if dir.config.metric != DistanceMetric::L2 {
            rq.prepare_query_into(query, &mut scratch.prepared)?;
        }
    } else if let Some(q) = &std_quantizer {
        q.prepare_query_into(query, &mut scratch.prepared)?;
    }

    let query_norm_sq = simd::dot_f32(query, query);
    scratch.dedup_map.clear();
    let mut probed_lists = 0usize;

    for idx in 0..scratch.centroid_dists.len() {
        let list_id = scratch.centroid_dists[idx].1;
        let list = load_list(list_id)?;
        probed_lists += 1;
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

        if let Some(rq) = &rabitq4 {
            if dir.config.metric == DistanceMetric::L2 {
                scratch.query_residual.clear();
                for (&q, &c) in query.iter().zip(list.centroid.iter()) {
                    scratch.query_residual.push(q - c);
                }
                rq.prepare_query_into(&scratch.query_residual, &mut scratch.prepared)?;
            }
            let centroid_dot_q = simd::dot_f32(query, &list.centroid);
            let mut acc_u32 = [0u32; FASTSCAN_BLOCK_LANES];
            let total = list.len();

            for (block_idx, block) in list.packed_fastscan.iter().enumerate() {
                let start_slot = block_idx * FASTSCAN_BLOCK_LANES;
                let lane_count = (total - start_slot).min(FASTSCAN_BLOCK_LANES);
                block.accumulate(&scratch.prepared.rabitq4_lut, &mut acc_u32);

                for (lane, &acc) in acc_u32[..lane_count].iter().enumerate() {
                    let slot = start_slot + lane;
                    let id = list.record_ids[slot];
                    if !allow_id(id) {
                        continue;
                    }
                    let rec_ver = list.record_versions[slot];
                    let m_slice = &list.rabitq4_metas[slot * 16..(slot + 1) * 16];
                    let res_norm_sq = read_f32_le(m_slice, 0);
                    let vec_norm_sq = read_f32_le(m_slice, 4);
                    let scale = read_f32_le(m_slice, 8);
                    let offset = read_f32_le(m_slice, 12);
                    let est_dot_res = scratch
                        .prepared
                        .rabitq4_lut
                        .estimate_dot(acc, scale, offset);
                    let approx_dist = match dir.config.metric {
                        DistanceMetric::L2 => {
                            (scratch.prepared.norm_sq + res_norm_sq - 2.0 * est_dot_res).max(0.0)
                        }
                        DistanceMetric::Dot => -(centroid_dot_q + est_dot_res),
                        DistanceMetric::Cosine => simd::finish_cosine_distance(
                            centroid_dot_q + est_dot_res,
                            query_norm_sq,
                            vec_norm_sq,
                        ),
                    };
                    record_latest_approx(
                        &mut scratch.dedup_map,
                        id,
                        rec_ver,
                        approx_dist,
                        list_id,
                        slot,
                    );
                }
            }
        } else if let Some(q) = &std_quantizer {
            let code_stride = q.code_bytes();
            let meta_stride = q.meta_bytes();
            for slot in 0..list.len() {
                let id = list.record_ids[slot];
                if !allow_id(id) {
                    continue;
                }
                let rec_ver = list.record_versions[slot];
                let c_slice = &list.std_codes[slot * code_stride..(slot + 1) * code_stride];
                let m_slice = &list.std_metas[slot * meta_stride..(slot + 1) * meta_stride];
                let approx_dist = q.score_prepared(
                    &scratch.prepared,
                    dir.config.metric,
                    c_slice,
                    m_slice,
                    &mut scratch.decode_scratch,
                );
                record_latest_approx(
                    &mut scratch.dedup_map,
                    id,
                    rec_ver,
                    approx_dist,
                    list_id,
                    slot,
                );
            }
        }
    }

    if scratch.dedup_map.is_empty() {
        return Ok((Vec::new(), probed_lists));
    }

    let candidate_cap = params.k.saturating_mul(params.oversample).max(params.k);
    scratch.approx_heap.clear();
    for (id, (_, distance, list_id, slot)) in scratch.dedup_map.drain() {
        push_bounded(
            &mut scratch.approx_heap,
            ApproxCandidate {
                distance,
                list_id,
                slot,
                id,
            },
            candidate_cap,
        );
    }

    scratch.rerank_targets.clear();
    for cand in scratch.approx_heap.drain() {
        scratch
            .rerank_targets
            .push((cand.list_id, cand.slot, cand.id));
    }
    scratch
        .rerank_targets
        .sort_unstable_by_key(|&(list_id, slot, _)| (list_id, slot));

    let rerank_count = scratch.rerank_targets.len();
    scratch.rerank_vecs.resize(rerank_count * dim, 0.0);
    rerank_fetch(
        &scratch.rerank_targets,
        &mut scratch.rerank_vecs[..rerank_count * dim],
    )?;

    scratch.rerank_heap.clear();
    for (idx, &(_, _, id)) in scratch.rerank_targets.iter().enumerate() {
        let raw_vec = &scratch.rerank_vecs[idx * dim..(idx + 1) * dim];
        let exact_dist = dir.config.metric.distance(query, raw_vec);
        push_bounded(
            &mut scratch.rerank_heap,
            RerankCandidate {
                distance: exact_dist,
                id,
            },
            params.k,
        );
    }

    let mut hits: Vec<SearchHit> = scratch
        .rerank_heap
        .drain()
        .map(|c| SearchHit {
            id: c.id,
            distance: c.distance,
        })
        .collect();
    hits.sort_by(|a, b| a.distance.total_cmp(&b.distance).then(a.id.cmp(&b.id)));
    scratch.reserved_bytes = scratch.reserved_bytes.max(scratch.reserved_bytes());
    Ok((hits, probed_lists))
}

fn select_candidate_centroids(
    dir: &CentroidDirectory,
    query: &[f32],
    nprobe: usize,
    candidate_lists: Option<&[PostingListId]>,
    scratch: &mut SearchScratch,
) -> Result<()> {
    match candidate_lists {
        None => {
            dir.top_nprobe(query, nprobe, &mut scratch.centroid_dists);
            Ok(())
        }
        Some(lists) => {
            scratch.centroid_dists.clear();
            scratch.seen_list_ids.clear();
            if lists.is_empty() {
                return Ok(());
            }
            for &list_id in lists {
                if !scratch.seen_list_ids.insert(list_id) {
                    continue;
                }
                let entry = dir.entry(list_id).ok_or(Error::InvalidArgument(
                    "candidate posting list id not found in directory",
                ))?;
                let d = dir.config.metric.distance(query, &entry.centroid);
                scratch.centroid_dists.push((d, list_id));
            }
            let probe = nprobe.min(scratch.centroid_dists.len());
            if probe < scratch.centroid_dists.len() {
                scratch
                    .centroid_dists
                    .select_nth_unstable_by(probe - 1, |a, b| {
                        a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
                    });
                scratch.centroid_dists.truncate(probe);
            }
            scratch
                .centroid_dists
                .sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            Ok(())
        }
    }
}

#[inline]
fn record_latest_approx(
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
fn push_bounded<T: Ord>(heap: &mut BinaryHeap<T>, item: T, cap: usize) {
    if heap.len() < cap {
        heap.push(item);
    } else if let Some(worst) = heap.peek()
        && item < *worst
    {
        heap.pop();
        heap.push(item);
    }
}
