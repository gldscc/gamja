//! Bounded Top-K SPFresh search with RaBitQ 1-bit -> 4-bit FastScan cascade,
//! version deduplication, and provable error-bound early-stopping rerank.

#![forbid(unsafe_code)]

use std::{
    cell::RefCell,
    collections::{BinaryHeap, HashMap, HashSet},
    sync::Arc,
};

use super::{
    CentroidDirectory, PostingListId, VectorRecordId,
    cascade::{
        ApproxCandidate, CascadeListQuery, CascadeStats, OrderedF32, RerankCandidate,
        RerankContext, RerankScratch, STAGE1_MIN_LIST_LEN, ShortlistEntry, Stage1Scratch,
        ensure_cos_table, fill_block_masks_from_s1, push_bounded, record_latest_approx,
        rerank_with_early_stopping, scan_rabitq4_list_blocks, stage1_score_candidates,
        stage1_screen_list,
    },
    list::PostingList,
};
use crate::{
    DistanceMetric, Error, PreparedQuery, Quantizer, QuantizerKind, RaBitQ4Quantizer, Result,
    fastscan::FASTSCAN_BLOCK_LANES, quantizer::make_quantizer, simd,
};

const PARALLEL_MIN_LISTS: usize = 16;
const PARALLEL_MIN_TOTAL_VECS: usize = 8_192;
const MAX_SEARCH_WORKERS: usize = 4;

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

/// Reusable per-worker search buffers eliminating per-query heap churn.
#[derive(Debug, Default)]
pub struct SearchScratch {
    pub(crate) centroid_dists: Vec<(f32, PostingListId)>,
    pub(crate) seen_list_ids: HashSet<PostingListId>,
    pub(crate) prepared: PreparedQuery,
    pub(crate) temp_prepared: PreparedQuery,
    pub(crate) query_residual: Vec<f32>,
    pub(crate) cos_table: Vec<f32>,
    pub(crate) s1_upper_heap: BinaryHeap<OrderedF32>,
    pub(crate) s1_candidates: Vec<(f32, usize)>,
    pub(crate) block_masks: Vec<u32>,
    pub(crate) loaded_lists: HashMap<PostingListId, Arc<PostingList>>,
    pub(crate) dedup_map: HashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
    pub(crate) approx_heap: BinaryHeap<ApproxCandidate>,
    pub(crate) shortlist: Vec<ShortlistEntry>,
    pub(crate) rerank_heap: BinaryHeap<RerankCandidate>,
    pub(crate) rerank_targets: Vec<(PostingListId, usize, VectorRecordId)>,
    pub(crate) rerank_vecs: Vec<f32>,
    pub(crate) decode_scratch: Vec<f32>,
    pub(crate) reserved_bytes: usize,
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
    load_list: L,
    scratch: &mut SearchScratch,
) -> Result<(Vec<SearchHit>, usize)>
where
    F: FnMut(u64) -> bool,
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
{
    let (hits, probed, _) = search_spfresh_cascade(
        dir,
        query,
        params,
        candidate_lists,
        allow_id,
        load_list,
        scratch,
    )?;
    Ok((hits, probed))
}

/// Query specification for SPFresh posting-list retrieval.
#[derive(Debug, Clone, Copy)]
pub struct SpfreshSearchCtx<'a> {
    pub dir: &'a CentroidDirectory,
    pub query: &'a [f32],
    pub params: SearchParams,
    pub candidate_lists: Option<&'a [PostingListId]>,
}

impl<'a> SpfreshSearchCtx<'a> {
    /// Creates an unfiltered [`SpfreshSearchCtx`] probing the full directory.
    pub fn new(dir: &'a CentroidDirectory, query: &'a [f32], params: SearchParams) -> Self {
        Self {
            dir,
            query,
            params,
            candidate_lists: None,
        }
    }
}

/// Executes bounded Top-K SPFresh search reading raw rerank vectors directly from the loaded
/// [`Arc<PostingList>`]s, returning `(hits, probed_list_count, CascadeStats)`.
pub fn search_spfresh_cascade<F, L>(
    dir: &CentroidDirectory,
    query: &[f32],
    params: SearchParams,
    candidate_lists: Option<&[PostingListId]>,
    allow_id: F,
    mut load_list: L,
    scratch: &mut SearchScratch,
) -> Result<(Vec<SearchHit>, usize, CascadeStats)>
where
    F: FnMut(u64) -> bool,
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
{
    let dim = dir.config.dim;
    let loaded_lists: RefCell<HashMap<PostingListId, Arc<PostingList>>> =
        RefCell::new(HashMap::with_capacity(params.nprobe.min(dir.entries.len())));

    search_spfresh_with_cascade(
        SpfreshSearchCtx {
            dir,
            query,
            params,
            candidate_lists,
        },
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
pub fn search_spfresh_with_rerank<F, L, R>(
    ctx: SpfreshSearchCtx<'_>,
    allow_id: F,
    load_list: L,
    rerank_fetch: R,
    scratch: &mut SearchScratch,
) -> Result<(Vec<SearchHit>, usize)>
where
    F: FnMut(u64) -> bool,
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    let (hits, probed, _) =
        search_spfresh_with_cascade(ctx, allow_id, load_list, rerank_fetch, scratch)?;
    Ok((hits, probed))
}

/// Executes bounded Top-K SPFresh search with an external raw-vector fetcher `rerank_fetch`,
/// returning `(hits, probed_list_count, CascadeStats)` from the 1-bit -> 4-bit -> early-stop rerank cascade.
pub fn search_spfresh_with_cascade<F, L, R>(
    ctx: SpfreshSearchCtx<'_>,
    allow_id: F,
    load_list: L,
    rerank_fetch: R,
    scratch: &mut SearchScratch,
) -> Result<(Vec<SearchHit>, usize, CascadeStats)>
where
    F: FnMut(u64) -> bool,
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    search_spfresh_with_cascade_inner(ctx, allow_id, load_list, rerank_fetch, scratch, true)
}

#[cfg(test)]
pub(crate) fn search_spfresh_with_cascade_serial<F, L, R>(
    ctx: SpfreshSearchCtx<'_>,
    allow_id: F,
    load_list: L,
    rerank_fetch: R,
    scratch: &mut SearchScratch,
) -> Result<(Vec<SearchHit>, usize, CascadeStats)>
where
    F: FnMut(u64) -> bool,
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    search_spfresh_with_cascade_inner(ctx, allow_id, load_list, rerank_fetch, scratch, false)
}

fn search_spfresh_with_cascade_inner<F, L, R>(
    ctx: SpfreshSearchCtx<'_>,
    mut allow_id: F,
    mut load_list: L,
    mut rerank_fetch: R,
    scratch: &mut SearchScratch,
    allow_parallel: bool,
) -> Result<(Vec<SearchHit>, usize, CascadeStats)>
where
    F: FnMut(u64) -> bool,
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    let dir = ctx.dir;
    let query = ctx.query;
    let params = ctx.params;
    let candidate_lists = ctx.candidate_lists;
    dir.config.validate()?;
    let dim = dir.config.dim;
    if query.len() != dim {
        return Err(Error::InvalidArgument("query dimension mismatch"));
    }
    if params.k == 0 || dir.entries.is_empty() {
        return Ok((Vec::new(), 0, CascadeStats::default()));
    }
    if params.nprobe == 0 || params.oversample == 0 {
        return Err(Error::InvalidArgument("nprobe and oversample must be >= 1"));
    }

    select_candidate_centroids(
        dir,
        query,
        params.nprobe,
        candidate_lists,
        &mut scratch.centroid_dists,
        &mut scratch.seen_list_ids,
    )?;
    if scratch.centroid_dists.is_empty() {
        return Ok((Vec::new(), 0, CascadeStats::default()));
    }

    let is_rabitq4 = dir.config.quantizer_kind == QuantizerKind::RaBitQ4;
    let rabitq4 = is_rabitq4.then(|| RaBitQ4Quantizer::with_seed(dim, dir.config.rotation_seed));
    let std_quantizer: Option<Box<dyn Quantizer>> =
        (!is_rabitq4).then(|| make_quantizer(dir.config.quantizer_kind, dim));

    if let Some(rq) = &rabitq4 {
        ensure_cos_table(rq.padded_dim(), &mut scratch.cos_table);
        if dir.config.metric != DistanceMetric::L2 {
            rq.prepare_query_into(query, &mut scratch.prepared)?;
        }
    } else if let Some(q) = &std_quantizer {
        q.prepare_query_into(query, &mut scratch.prepared)?;
    }

    let query_norm_sq = simd::dot_f32(query, query);
    let candidate_cap = params.k.saturating_mul(params.oversample).max(params.k);
    scratch.dedup_map.clear();
    scratch.loaded_lists.clear();
    scratch.s1_upper_heap.clear();
    let mut probed_lists = 0usize;
    let mut stats = CascadeStats::default();

    let workers =
        if allow_parallel && is_rabitq4 && scratch.centroid_dists.len() >= PARALLEL_MIN_LISTS {
            std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .min(MAX_SEARCH_WORKERS)
        } else {
            1
        };

    if workers > 1
        && let Some(rq) = &rabitq4
    {
        let mut loaded = Vec::with_capacity(scratch.centroid_dists.len());
        let mut total_vecs = 0usize;
        for idx in 0..scratch.centroid_dists.len() {
            let list_id = scratch.centroid_dists[idx].1;
            let list = load_list(list_id)?;
            probed_lists += 1;
            if list.is_empty() {
                continue;
            }
            validate_posting_list(dir, list_id, &list)?;
            total_vecs = total_vecs.saturating_add(list.len());
            loaded.push((list_id, list));
        }

        if loaded.len() >= PARALLEL_MIN_LISTS && total_vecs >= PARALLEL_MIN_TOTAL_VECS {
            score_rabitq4_lists_parallel(
                ParallelScoreCtx {
                    metric: dir.config.metric,
                    query,
                    query_norm_sq,
                    candidate_cap,
                    rq,
                    lists: &loaded,
                    workers,
                },
                &mut allow_id,
                scratch,
                &mut stats,
            )?;
            for (list_id, list) in loaded {
                scratch.loaded_lists.insert(list_id, list);
            }
        } else {
            let list_ctx = Rabitq4SerialCtx {
                metric: dir.config.metric,
                query,
                query_norm_sq,
                candidate_cap,
                rq,
            };
            for (list_id, list) in loaded {
                score_rabitq4_list_serial(
                    list_ctx,
                    list_id,
                    list,
                    &mut allow_id,
                    scratch,
                    &mut stats,
                )?;
            }
        }
    } else {
        let list_ctx = rabitq4.as_ref().map(|rq| Rabitq4SerialCtx {
            metric: dir.config.metric,
            query,
            query_norm_sq,
            candidate_cap,
            rq,
        });
        for idx in 0..scratch.centroid_dists.len() {
            let list_id = scratch.centroid_dists[idx].1;
            let list = load_list(list_id)?;
            probed_lists += 1;
            if list.is_empty() {
                continue;
            }
            validate_posting_list(dir, list_id, &list)?;

            if let Some(ctx) = list_ctx {
                score_rabitq4_list_serial(ctx, list_id, list, &mut allow_id, scratch, &mut stats)?;
            } else if let Some(q) = &std_quantizer {
                score_std_list_serial(
                    dir.config.metric,
                    q.as_ref(),
                    list_id,
                    &list,
                    &mut allow_id,
                    scratch,
                    &mut stats,
                );
            }
        }
    }

    if scratch.dedup_map.is_empty() {
        scratch.loaded_lists.clear();
        return Ok((Vec::new(), probed_lists, stats));
    }

    scratch.rerank_targets.clear();
    scratch.rerank_targets.reserve(candidate_cap);
    scratch.rerank_vecs.clear();
    scratch.rerank_vecs.reserve(candidate_cap * dim);

    let rerank_ctx = RerankContext {
        dir,
        query,
        query_norm_sq,
        k: params.k,
        candidate_cap,
        rabitq4: rabitq4.as_ref(),
        shared_prepared: &scratch.prepared,
        loaded_lists: &scratch.loaded_lists,
    };
    let mut rerank_scratch = RerankScratch {
        dedup_map: &mut scratch.dedup_map,
        approx_heap: &mut scratch.approx_heap,
        shortlist: &mut scratch.shortlist,
        rerank_targets: &mut scratch.rerank_targets,
        rerank_vecs: &mut scratch.rerank_vecs,
        rerank_heap: &mut scratch.rerank_heap,
        query_residual: &mut scratch.query_residual,
        temp_prepared: &mut scratch.temp_prepared,
    };
    let (hits, evaluated, early_stopped) =
        rerank_with_early_stopping(&rerank_ctx, &mut rerank_scratch, &mut rerank_fetch)?;
    scratch.loaded_lists.clear();
    stats.rerank_evaluated = evaluated;
    stats.rerank_early_stopped = early_stopped;
    scratch.reserved_bytes = scratch.reserved_bytes.max(scratch.reserved_bytes());
    Ok((hits, probed_lists, stats))
}

fn validate_posting_list(
    dir: &CentroidDirectory,
    list_id: PostingListId,
    list: &PostingList,
) -> Result<()> {
    if list.dim != dir.config.dim
        || list.metric != dir.config.metric
        || list.quantizer_kind != dir.config.quantizer_kind
    {
        return Err(Error::Corruption(format!(
            "posting list {list_id} configuration mismatch with directory"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Rabitq4SerialCtx<'a> {
    metric: DistanceMetric,
    query: &'a [f32],
    query_norm_sq: f32,
    candidate_cap: usize,
    rq: &'a RaBitQ4Quantizer,
}

fn score_rabitq4_list_serial<F>(
    ctx: Rabitq4SerialCtx<'_>,
    list_id: PostingListId,
    list: Arc<PostingList>,
    allow_id: &mut F,
    scratch: &mut SearchScratch,
    stats: &mut CascadeStats,
) -> Result<()>
where
    F: FnMut(u64) -> bool,
{
    if ctx.metric == DistanceMetric::L2 {
        scratch.query_residual.clear();
        for (&q, &c) in ctx.query.iter().zip(list.centroid.iter()) {
            scratch.query_residual.push(q - c);
        }
        ctx.rq
            .prepare_query_into(&scratch.query_residual, &mut scratch.prepared)?;
    }
    let centroid_dot_q = simd::dot_f32(ctx.query, &list.centroid);
    let list_query = CascadeListQuery {
        prepared: &scratch.prepared,
        metric: ctx.metric,
        query_norm_sq: ctx.query_norm_sq,
        centroid_dot_q,
    };
    let (s1_ran, screened, kept) = stage1_screen_list(
        &list,
        list_query,
        ctx.candidate_cap,
        &scratch.cos_table,
        allow_id,
        Stage1Scratch {
            s1_upper_heap: &mut scratch.s1_upper_heap,
            s1_candidates: &mut scratch.s1_candidates,
            block_masks: &mut scratch.block_masks,
        },
    );
    stats.stage1_screened += screened;
    stats.stage1_kept += kept;
    stats.stage2_scored += scan_rabitq4_list_blocks(
        &list,
        list_id,
        &scratch.block_masks,
        list_query,
        (!s1_ran).then_some(allow_id),
        &mut scratch.dedup_map,
    );
    scratch.loaded_lists.insert(list_id, list);
    Ok(())
}

fn score_std_list_serial<F>(
    metric: DistanceMetric,
    q: &dyn Quantizer,
    list_id: PostingListId,
    list: &PostingList,
    allow_id: &mut F,
    scratch: &mut SearchScratch,
    stats: &mut CascadeStats,
) where
    F: FnMut(u64) -> bool,
{
    let code_stride = q.code_bytes();
    let meta_stride = q.meta_bytes();
    for slot in 0..list.len() {
        let id = list.record_ids[slot];
        if !allow_id(id) {
            continue;
        }
        stats.stage2_scored += 1;
        let rec_ver = list.record_versions[slot];
        let c_slice = &list.std_codes[slot * code_stride..(slot + 1) * code_stride];
        let m_slice = &list.std_metas[slot * meta_stride..(slot + 1) * meta_stride];
        let approx_dist = q.score_prepared(
            &scratch.prepared,
            metric,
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

struct ParallelListStage1 {
    prepared: Option<PreparedQuery>,
    centroid_dot_q: f32,
    s1_ran: bool,
    screened: usize,
    s1_uppers: Vec<f32>,
    s1_candidates: Vec<(f32, usize)>,
    block_masks: Vec<u32>,
}

fn partition_lists_by_vecs(
    lists: &[(PostingListId, Arc<PostingList>)],
    workers: usize,
) -> Vec<std::ops::Range<usize>> {
    let total_vecs: usize = lists.iter().map(|(_, l)| l.len()).sum();
    let mut ranges = Vec::with_capacity(workers);
    let mut start = 0usize;
    let mut remaining_vecs = total_vecs;
    for w in 0..workers {
        let remaining_workers = workers - w;
        if remaining_workers == 1 || start >= lists.len() {
            if start < lists.len() {
                ranges.push(start..lists.len());
            }
            break;
        }
        let target = remaining_vecs.div_ceil(remaining_workers);
        let max_end = lists.len() - (remaining_workers - 1);
        let mut acc = 0usize;
        let mut end = start;
        while end < max_end {
            acc += lists[end].1.len();
            end += 1;
            if acc >= target {
                break;
            }
        }
        remaining_vecs = remaining_vecs.saturating_sub(acc);
        ranges.push(start..end);
        start = end;
    }
    ranges
}

struct ParallelScoreCtx<'a> {
    metric: DistanceMetric,
    query: &'a [f32],
    query_norm_sq: f32,
    candidate_cap: usize,
    rq: &'a RaBitQ4Quantizer,
    lists: &'a [(PostingListId, Arc<PostingList>)],
    workers: usize,
}

struct Stage1ChunkCtx<'a> {
    metric: DistanceMetric,
    query: &'a [f32],
    query_norm_sq: f32,
    rq: &'a RaBitQ4Quantizer,
    shared_prepared: &'a PreparedQuery,
    cos_table: &'a [f32],
}

fn run_stage1_chunk(
    ctx: Stage1ChunkCtx<'_>,
    lists: &[(PostingListId, Arc<PostingList>)],
    allow_masks: &[Vec<u32>],
) -> Result<Vec<ParallelListStage1>> {
    let mut out = Vec::with_capacity(lists.len());
    let mut query_residual = if ctx.metric == DistanceMetric::L2 {
        Vec::with_capacity(ctx.query.len())
    } else {
        Vec::new()
    };

    for ((_, list), allow_mask) in lists.iter().zip(allow_masks.iter()) {
        let prepared = if ctx.metric == DistanceMetric::L2 {
            query_residual.clear();
            for (&q, &c) in ctx.query.iter().zip(list.centroid.iter()) {
                query_residual.push(q - c);
            }
            let mut local_prep = PreparedQuery::default();
            ctx.rq
                .prepare_query_into(&query_residual, &mut local_prep)?;
            Some(local_prep)
        } else {
            None
        };
        let active_prepared = prepared.as_ref().unwrap_or(ctx.shared_prepared);
        let centroid_dot_q = simd::dot_f32(ctx.query, &list.centroid);
        let s1_ran = list.len() >= STAGE1_MIN_LIST_LEN && !list.rabitq1_codes.is_empty();
        if s1_ran {
            let mut s1_candidates = Vec::with_capacity(list.len());
            let mut s1_uppers = Vec::with_capacity(list.len());
            let list_query = CascadeListQuery {
                prepared: active_prepared,
                metric: ctx.metric,
                query_norm_sq: ctx.query_norm_sq,
                centroid_dot_q,
            };
            let screened = stage1_score_candidates(
                list,
                list_query,
                ctx.cos_table,
                |slot, _| {
                    (allow_mask[slot / FASTSCAN_BLOCK_LANES] >> (slot % FASTSCAN_BLOCK_LANES)) & 1
                        != 0
                },
                &mut s1_candidates,
                |u| s1_uppers.push(u),
            );
            out.push(ParallelListStage1 {
                prepared,
                centroid_dot_q,
                s1_ran: true,
                screened,
                s1_uppers,
                s1_candidates,
                block_masks: Vec::new(),
            });
        } else {
            out.push(ParallelListStage1 {
                prepared,
                centroid_dot_q,
                s1_ran: false,
                screened: 0,
                s1_uppers: Vec::new(),
                s1_candidates: Vec::new(),
                block_masks: allow_mask.clone(),
            });
        }
    }
    Ok(out)
}

type DedupMap = HashMap<VectorRecordId, (u64, f32, PostingListId, usize)>;

struct Stage2WorkerOut {
    scored: usize,
    dedup_map: DedupMap,
}

fn run_stage2_chunk(
    metric: DistanceMetric,
    query_norm_sq: f32,
    shared_prepared: &PreparedQuery,
    lists: &[(PostingListId, Arc<PostingList>)],
    stage1: &[ParallelListStage1],
) -> Stage2WorkerOut {
    let total_cap: usize = lists.iter().map(|(_, l)| l.len()).sum();
    let mut dedup_map = HashMap::with_capacity(total_cap.min(4096));
    let mut scored = 0usize;
    let mut no_filter: Option<&mut fn(u64) -> bool> = None;

    for ((list_id, list), s1) in lists.iter().zip(stage1.iter()) {
        let active_prepared = s1.prepared.as_ref().unwrap_or(shared_prepared);
        let list_query = CascadeListQuery {
            prepared: active_prepared,
            metric,
            query_norm_sq,
            centroid_dot_q: s1.centroid_dot_q,
        };
        scored += scan_rabitq4_list_blocks(
            list,
            *list_id,
            &s1.block_masks,
            list_query,
            no_filter.take(),
            &mut dedup_map,
        );
    }
    Stage2WorkerOut { scored, dedup_map }
}

fn score_rabitq4_lists_parallel<F>(
    ctx: ParallelScoreCtx<'_>,
    allow_id: &mut F,
    scratch: &mut SearchScratch,
    stats: &mut CascadeStats,
) -> Result<()>
where
    F: FnMut(u64) -> bool,
{
    let allow_masks: Vec<Vec<u32>> = ctx
        .lists
        .iter()
        .map(|(_, list)| {
            let mut masks = vec![0u32; list.packed_fastscan.len()];
            for (slot, &id) in list.record_ids.iter().enumerate() {
                if allow_id(id) {
                    masks[slot / FASTSCAN_BLOCK_LANES] |= 1u32 << (slot % FASTSCAN_BLOCK_LANES);
                }
            }
            masks
        })
        .collect();

    let ranges = partition_lists_by_vecs(ctx.lists, ctx.workers);
    let shared_prepared = &scratch.prepared;
    let s1_ctx = Stage1ChunkCtx {
        metric: ctx.metric,
        query: ctx.query,
        query_norm_sq: ctx.query_norm_sq,
        rq: ctx.rq,
        shared_prepared,
        cos_table: &scratch.cos_table,
    };

    let mut stage1_chunks = std::thread::scope(|s| -> Result<Vec<Vec<ParallelListStage1>>> {
        let mut handles = Vec::with_capacity(ranges.len().saturating_sub(1));
        for range in &ranges[1..] {
            let list_slice = &ctx.lists[range.clone()];
            let mask_slice = &allow_masks[range.clone()];
            let chunk_ctx = Stage1ChunkCtx { ..s1_ctx };
            handles.push(s.spawn(move || run_stage1_chunk(chunk_ctx, list_slice, mask_slice)));
        }
        let first_res = run_stage1_chunk(
            Stage1ChunkCtx { ..s1_ctx },
            &ctx.lists[ranges[0].clone()],
            &allow_masks[ranges[0].clone()],
        );
        let mut joined = Vec::with_capacity(ranges.len());
        joined.push(first_res);
        for h in handles {
            let res = h
                .join()
                .map_err(|_| Error::Corruption("parallel SPFresh stage1 worker panicked".into()))?;
            joined.push(res);
        }
        let mut out = Vec::with_capacity(ranges.len());
        for res in joined {
            out.push(res?);
        }
        Ok(out)
    })?;

    // Replay Stage 1 upper-bound heap in exact list order so `s1_tau` and `block_masks`
    // match the single-threaded path bit-for-bit.
    for (range, chunk) in ranges.iter().zip(stage1_chunks.iter_mut()) {
        for ((_, list), list_s1) in ctx.lists[range.clone()].iter().zip(chunk.iter_mut()) {
            if !list_s1.s1_ran {
                continue;
            }
            for &s1_upper in &list_s1.s1_uppers {
                push_bounded(
                    &mut scratch.s1_upper_heap,
                    OrderedF32(s1_upper),
                    ctx.candidate_cap,
                );
            }
            let s1_tau = if scratch.s1_upper_heap.len() >= ctx.candidate_cap {
                scratch.s1_upper_heap.peek().map_or(f32::INFINITY, |w| w.0)
            } else {
                f32::INFINITY
            };
            list_s1.block_masks.resize(list.packed_fastscan.len(), 0);
            let kept =
                fill_block_masks_from_s1(&list_s1.s1_candidates, s1_tau, &mut list_s1.block_masks);
            stats.stage1_screened += list_s1.screened;
            stats.stage1_kept += kept;
        }
    }

    let stage2_chunks = std::thread::scope(|s| -> Result<Vec<_>> {
        let mut handles = Vec::with_capacity(ranges.len().saturating_sub(1));
        for (range, s1_chunk) in ranges[1..].iter().zip(stage1_chunks[1..].iter()) {
            let list_slice = &ctx.lists[range.clone()];
            let metric = ctx.metric;
            let query_norm_sq = ctx.query_norm_sq;
            handles.push(s.spawn(move || {
                run_stage2_chunk(metric, query_norm_sq, shared_prepared, list_slice, s1_chunk)
            }));
        }
        let first = run_stage2_chunk(
            ctx.metric,
            ctx.query_norm_sq,
            shared_prepared,
            &ctx.lists[ranges[0].clone()],
            &stage1_chunks[0],
        );
        let mut out = Vec::with_capacity(ranges.len());
        out.push(first);
        for h in handles {
            let res = h
                .join()
                .map_err(|_| Error::Corruption("parallel SPFresh stage2 worker panicked".into()))?;
            out.push(res);
        }
        Ok(out)
    })?;

    for Stage2WorkerOut {
        scored,
        dedup_map: worker_dedup,
    } in stage2_chunks
    {
        stats.stage2_scored += scored;
        for (id, (rec_ver, approx_dist, list_id, slot)) in worker_dedup {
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

    Ok(())
}

pub(crate) fn select_candidate_centroids(
    dir: &CentroidDirectory,
    query: &[f32],
    nprobe: usize,
    candidate_lists: Option<&[PostingListId]>,
    centroid_dists: &mut Vec<(f32, PostingListId)>,
    seen_list_ids: &mut HashSet<PostingListId>,
) -> Result<()> {
    match candidate_lists {
        None => {
            dir.top_nprobe(query, nprobe, centroid_dists);
            Ok(())
        }
        Some(lists) => {
            centroid_dists.clear();
            seen_list_ids.clear();
            if lists.is_empty() {
                return Ok(());
            }
            for &list_id in lists {
                if !seen_list_ids.insert(list_id) {
                    continue;
                }
                let entry = dir.entry(list_id).ok_or(Error::InvalidArgument(
                    "candidate posting list id not found in directory",
                ))?;
                let d = dir.config.metric.distance(query, &entry.centroid);
                centroid_dists.push((d, list_id));
            }
            let probe = nprobe.min(centroid_dists.len());
            if probe < centroid_dists.len() {
                centroid_dists.select_nth_unstable_by(probe - 1, |a, b| {
                    a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
                });
                centroid_dists.truncate(probe);
            }
            centroid_dists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            Ok(())
        }
    }
}
