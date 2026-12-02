//! Multi-threaded Stage 1 + Stage 2 RaBitQ4 list scoring for high-nprobe SPFresh queries.

#![forbid(unsafe_code)]

use std::sync::Arc;

use model::{IntHashMap, int_hash_map_with_capacity};

use super::super::{
    PostingListId, VectorRecordId,
    cascade::{
        BlockScanCtx, CascadeListQuery, CascadeStats, OrderedF32, STAGE1_MIN_LIST_LEN,
        fill_block_masks_from_s1, push_bounded, record_latest_approx, scan_rabitq4_list_blocks,
        stage1_score_candidates,
    },
    list::PostingList,
};
use super::scratch::SearchScratch;
use crate::{
    DistanceMetric, Error, PreparedQuery, Quantizer, RaBitQ4Quantizer, Result,
    fastscan::FASTSCAN_BLOCK_LANES, simd,
};

pub(super) const PARALLEL_MIN_LISTS: usize = 16;
pub(super) const PARALLEL_MIN_TOTAL_VECS: usize = 8_192;
pub(super) const MAX_SEARCH_WORKERS: usize = 4;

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

pub(super) struct ParallelScoreCtx<'a> {
    pub(super) metric: DistanceMetric,
    pub(super) query: &'a [f32],
    pub(super) query_norm_sq: f32,
    pub(super) candidate_cap: usize,
    pub(super) rq: &'a RaBitQ4Quantizer,
    pub(super) lists: &'a [(PostingListId, Arc<PostingList>)],
    pub(super) workers: usize,
}

#[derive(Clone, Copy)]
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

type DedupMap = IntHashMap<VectorRecordId, (u64, f32, PostingListId, usize)>;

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
    let mut dedup_map = int_hash_map_with_capacity(total_cap.min(4096));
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
        scored += scan_rabitq4_list_blocks(BlockScanCtx {
            list,
            list_id: *list_id,
            block_masks: &s1.block_masks,
            query: list_query,
            allow_id: no_filter.take(),
            dedup_map: &mut dedup_map,
        });
    }
    Stage2WorkerOut { scored, dedup_map }
}

pub(super) fn score_rabitq4_lists_parallel<F>(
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
    let shared_prepared = &scratch.query.prepared;
    let s1_ctx = Stage1ChunkCtx {
        metric: ctx.metric,
        query: ctx.query,
        query_norm_sq: ctx.query_norm_sq,
        rq: ctx.rq,
        shared_prepared,
        cos_table: &scratch.stage1.cos_table,
    };

    let mut stage1_chunks = std::thread::scope(|s| -> Result<Vec<Vec<ParallelListStage1>>> {
        let mut handles = Vec::with_capacity(ranges.len().saturating_sub(1));
        for range in &ranges[1..] {
            let list_slice = &ctx.lists[range.clone()];
            let mask_slice = &allow_masks[range.clone()];
            handles.push(s.spawn(move || run_stage1_chunk(s1_ctx, list_slice, mask_slice)));
        }
        let first_res = run_stage1_chunk(
            s1_ctx,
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
                    &mut scratch.stage1.upper_heap,
                    OrderedF32(s1_upper),
                    ctx.candidate_cap,
                );
            }
            let s1_tau = if scratch.stage1.upper_heap.len() >= ctx.candidate_cap {
                scratch
                    .stage1
                    .upper_heap
                    .peek()
                    .map_or(f32::INFINITY, |w| w.0)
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
                &mut scratch.rerank.dedup_map,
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
