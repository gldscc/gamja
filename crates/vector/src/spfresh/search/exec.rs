//! SPFresh search orchestration, candidate centroid selection, and serial list scoring.

#![forbid(unsafe_code)]

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    sync::Arc,
};

use super::super::{
    CentroidDirectory, PostingListId,
    cascade::{
        CascadeListQuery, CascadeStats, RerankContext, RerankScratch, Stage1Scratch,
        ensure_cos_table, record_latest_approx, rerank_with_early_stopping,
        scan_rabitq4_list_blocks, stage1_screen_list,
    },
    list::PostingList,
};
use super::{
    parallel::{
        MAX_SEARCH_WORKERS, PARALLEL_MIN_LISTS, PARALLEL_MIN_TOTAL_VECS, ParallelScoreCtx,
        score_rabitq4_lists_parallel,
    },
    scratch::{SearchHit, SearchParams, SearchScratch},
};
use crate::{
    DistanceMetric, Error, Quantizer, QuantizerKind, RaBitQ4Quantizer, Result,
    quantizer::make_quantizer, simd,
};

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
