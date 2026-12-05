//! Multi-threaded Stage 1 + Stage 2 RaBitQ4 list scoring for high-nprobe SPFresh queries
//! using the shared bounded [`model::exec::global_fanout_pool`].

#![forbid(unsafe_code)]

use std::sync::Arc;

use model::{IntHashMap, exec::global_fanout_pool, int_hash_map_with_capacity};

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
    DistanceMetric, PreparedQuery, Quantizer, RaBitQ4Quantizer, Result,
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
    pub(super) rq: &'a Arc<RaBitQ4Quantizer>,
    pub(super) lists: &'a [(PostingListId, Arc<PostingList>)],
    pub(super) workers: usize,
}

struct Stage1Shared {
    metric: DistanceMetric,
    query: Vec<f32>,
    query_norm_sq: f32,
    rq: Arc<RaBitQ4Quantizer>,
    shared_prepared: Arc<PreparedQuery>,
    cos_table: Vec<f32>,
}

struct Stage1Task {
    shared: Arc<Stage1Shared>,
    lists: Vec<(PostingListId, Arc<PostingList>)>,
    allow_masks: Vec<Vec<u32>>,
}

struct Stage1ChunkOut {
    lists: Vec<(PostingListId, Arc<PostingList>)>,
    entries: Vec<ParallelListStage1>,
}

fn run_stage1_task(task: Stage1Task) -> Result<Stage1ChunkOut> {
    let Stage1Task {
        shared,
        lists,
        allow_masks,
    } = task;
    let mut entries = Vec::with_capacity(lists.len());
    let mut query_residual = if shared.metric == DistanceMetric::L2 {
        Vec::with_capacity(shared.query.len())
    } else {
        Vec::new()
    };

    for ((_, list), allow_mask) in lists.iter().zip(allow_masks) {
        let prepared = if shared.metric == DistanceMetric::L2 {
            query_residual.clear();
            for (&q, &c) in shared.query.iter().zip(list.centroid.iter()) {
                query_residual.push(q - c);
            }
            let mut local_prep = PreparedQuery::default();
            shared
                .rq
                .prepare_query_into(&query_residual, &mut local_prep)?;
            Some(local_prep)
        } else {
            None
        };
        let active_prepared = prepared.as_ref().unwrap_or(shared.shared_prepared.as_ref());
        let centroid_dot_q = simd::dot_f32(&shared.query, &list.centroid);
        let s1_ran = list.len() >= STAGE1_MIN_LIST_LEN && !list.rabitq1_codes.is_empty();
        if s1_ran {
            let mut s1_candidates = Vec::with_capacity(list.len());
            let mut s1_uppers = Vec::with_capacity(list.len());
            let list_query = CascadeListQuery {
                prepared: active_prepared,
                metric: shared.metric,
                query_norm_sq: shared.query_norm_sq,
                centroid_dot_q,
            };
            let screened = stage1_score_candidates(
                list,
                list_query,
                &shared.cos_table,
                |slot, _| {
                    (allow_mask[slot / FASTSCAN_BLOCK_LANES] >> (slot % FASTSCAN_BLOCK_LANES)) & 1
                        != 0
                },
                &mut s1_candidates,
                |u| s1_uppers.push(u),
            );
            entries.push(ParallelListStage1 {
                prepared,
                centroid_dot_q,
                s1_ran: true,
                screened,
                s1_uppers,
                s1_candidates,
                block_masks: Vec::new(),
            });
        } else {
            entries.push(ParallelListStage1 {
                prepared,
                centroid_dot_q,
                s1_ran: false,
                screened: 0,
                s1_uppers: Vec::new(),
                s1_candidates: Vec::new(),
                block_masks: allow_mask,
            });
        }
    }
    Ok(Stage1ChunkOut { lists, entries })
}

type DedupMap = IntHashMap<VectorRecordId, (u64, f32, PostingListId, usize)>;

struct Stage2Task {
    metric: DistanceMetric,
    query_norm_sq: f32,
    shared_prepared: Arc<PreparedQuery>,
    lists: Vec<(PostingListId, Arc<PostingList>)>,
    stage1: Vec<ParallelListStage1>,
}

struct Stage2WorkerOut {
    scored: usize,
    dedup_map: DedupMap,
}

fn run_stage2_task(task: Stage2Task) -> Stage2WorkerOut {
    let Stage2Task {
        metric,
        query_norm_sq,
        shared_prepared,
        lists,
        stage1,
    } = task;
    let total_cap: usize = lists.iter().map(|(_, l)| l.len()).sum();
    let mut dedup_map = int_hash_map_with_capacity(total_cap.min(4096));
    let mut scored = 0usize;
    let mut no_filter: Option<&mut fn(u64) -> bool> = None;

    for ((list_id, list), s1) in lists.iter().zip(stage1.iter()) {
        let active_prepared = s1.prepared.as_ref().unwrap_or(shared_prepared.as_ref());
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

fn restore_prepared(shared_prepared: Arc<PreparedQuery>, scratch: &mut SearchScratch) {
    if let Ok(prepared) = Arc::try_unwrap(shared_prepared) {
        scratch.query.prepared = prepared;
    }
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
    if ranges.is_empty() {
        return Ok(());
    }

    let shared_prepared = Arc::new(std::mem::take(&mut scratch.query.prepared));
    let cos_table = std::mem::take(&mut scratch.stage1.cos_table);
    let s1_shared = Arc::new(Stage1Shared {
        metric: ctx.metric,
        query: ctx.query.to_vec(),
        query_norm_sq: ctx.query_norm_sq,
        rq: Arc::clone(ctx.rq),
        shared_prepared: Arc::clone(&shared_prepared),
        cos_table,
    });

    let mut masks_iter = allow_masks.into_iter();
    let stage1_tasks: Vec<Stage1Task> = ranges
        .iter()
        .map(|range| {
            let len = range.len();
            Stage1Task {
                shared: Arc::clone(&s1_shared),
                lists: ctx.lists[range.clone()].to_vec(),
                allow_masks: masks_iter.by_ref().take(len).collect(),
            }
        })
        .collect();

    let stage1_map_res = global_fanout_pool().map(stage1_tasks, run_stage1_task);
    if let Ok(owned) = Arc::try_unwrap(s1_shared) {
        scratch.stage1.cos_table = owned.cos_table;
    }
    let stage1_raw = match stage1_map_res {
        Ok(raw) => raw,
        Err(err) => {
            restore_prepared(shared_prepared, scratch);
            return Err(err);
        }
    };

    let mut stage1_chunks = Vec::with_capacity(stage1_raw.len());
    for res in stage1_raw {
        match res {
            Ok(chunk) => stage1_chunks.push(chunk),
            Err(err) => {
                restore_prepared(shared_prepared, scratch);
                return Err(err);
            }
        }
    }

    // Replay Stage 1 upper-bound heap in exact list order so `s1_tau` and `block_masks`
    // match the single-threaded path bit-for-bit.
    for chunk in &mut stage1_chunks {
        for ((_, list), list_s1) in chunk.lists.iter().zip(chunk.entries.iter_mut()) {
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

    let stage2_tasks: Vec<Stage2Task> = stage1_chunks
        .into_iter()
        .map(|chunk| Stage2Task {
            metric: ctx.metric,
            query_norm_sq: ctx.query_norm_sq,
            shared_prepared: Arc::clone(&shared_prepared),
            lists: chunk.lists,
            stage1: chunk.entries,
        })
        .collect();

    let stage2_res = global_fanout_pool().map(stage2_tasks, run_stage2_task);
    restore_prepared(shared_prepared, scratch);
    let stage2_chunks = stage2_res?;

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
