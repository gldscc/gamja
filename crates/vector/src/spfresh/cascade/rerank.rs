//! RaBitQ4 shortlist lower-bound scoring and bounded Top-K early-stopping exact rerank.

#![forbid(unsafe_code)]

use std::{collections::BinaryHeap, sync::Arc};

use model::IntHashMap;

use super::{ApproxCandidate, RerankCandidate, ShortlistEntry, push_bounded};
use crate::{
    DistanceMetric, DistanceMetricExt, Error, PreparedQuery, Quantizer, RaBitQ4Quantizer, Result,
    fastscan::FASTSCAN_BLOCK_LANES,
    quantizer::read_f32_le,
    rabitq4::{RaBitQ4DistanceInput, exact_4bit_dot_and_norm_sq, rabitq4_distance_and_lower},
    simd,
    spfresh::{CentroidDirectory, PostingListId, VectorRecordId, list::PostingList, search},
};

/// Immutable query and index context for RaBitQ4 shortlist scoring and exact reranking.
pub(crate) struct RerankContext<'a> {
    pub(crate) dir: &'a CentroidDirectory,
    pub(crate) query: &'a [f32],
    pub(crate) query_norm_sq: f32,
    pub(crate) k: usize,
    pub(crate) candidate_cap: usize,
    pub(crate) max_batch_targets: usize,
    pub(crate) rabitq4: Option<&'a RaBitQ4Quantizer>,
    pub(crate) shared_prepared: &'a PreparedQuery,
    pub(crate) loaded_lists: &'a IntHashMap<PostingListId, Arc<PostingList>>,
}

/// Reusable mutable scratch buffers for [`rerank_with_early_stopping`].
pub(crate) struct RerankScratch<'a> {
    pub(crate) dedup_map: &'a mut IntHashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
    pub(crate) approx_heap: &'a mut BinaryHeap<ApproxCandidate>,
    pub(crate) shortlist: &'a mut Vec<ShortlistEntry>,
    pub(crate) rerank_targets: &'a mut Vec<(PostingListId, usize, VectorRecordId)>,
    pub(crate) rerank_vecs: &'a mut Vec<f32>,
    pub(crate) rerank_heap: &'a mut BinaryHeap<RerankCandidate>,
    pub(crate) query_residual: &'a mut Vec<f32>,
    pub(crate) temp_prepared: &'a mut PreparedQuery,
}

fn score_shortlist_4bit(
    ctx: &RerankContext<'_>,
    rq: &RaBitQ4Quantizer,
    scratch: &mut RerankScratch<'_>,
) -> Result<()> {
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
    Ok(())
}

fn eval_rerank_batch<R>(
    ctx: &RerankContext<'_>,
    rerank_targets: &[(PostingListId, usize, VectorRecordId)],
    rerank_vecs: &mut Vec<f32>,
    rerank_heap: &mut BinaryHeap<RerankCandidate>,
    rerank_fetch: &mut R,
) -> Result<usize>
where
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    let batch_len = rerank_targets.len();
    let dim = ctx.dir.config.dim;
    let vec_floats = batch_len.checked_mul(dim).ok_or_else(|| {
        crate::Error::InvalidArgument("SPFresh rerank batch size overflow".into())
    })?;
    rerank_vecs.resize(vec_floats, 0.0);
    rerank_fetch(rerank_targets, &mut rerank_vecs[..vec_floats])?;
    for (i, &(_, _, id)) in rerank_targets.iter().enumerate() {
        let exact_dist = ctx
            .dir
            .config
            .metric
            .distance(ctx.query, &rerank_vecs[i * dim..(i + 1) * dim]);
        push_bounded(
            rerank_heap,
            RerankCandidate {
                distance: exact_dist,
                id,
            },
            ctx.k,
        );
    }
    Ok(batch_len)
}

/// Computes `(d_approx_4bit, d_lower)` for shortlist candidates and executes bounded Top-K
/// exact reranking in ascending `d_approx` order with provable `d_lower > tau` early stopping.
pub(crate) fn rerank_with_early_stopping<R>(
    ctx: &RerankContext<'_>,
    scratch: &mut RerankScratch<'_>,
    rerank_fetch: &mut R,
) -> Result<(Vec<search::SearchHit>, usize, usize)>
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
        score_shortlist_4bit(ctx, rq, scratch)?;
    }

    scratch
        .shortlist
        .sort_by(|a, b| a.d_approx.total_cmp(&b.d_approx).then(a.id.cmp(&b.id)));

    let total = scratch.shortlist.len();
    let first_batch = ctx.k.min(total);
    scratch.rerank_heap.clear();
    let mut evaluated = 0usize;
    let mut early_stopped = 0usize;

    let batch_cap = ctx.max_batch_targets.max(1);
    if first_batch > 0 {
        for chunk in scratch.shortlist[..first_batch].chunks(batch_cap) {
            scratch.rerank_targets.clear();
            for entry in chunk {
                scratch
                    .rerank_targets
                    .push((entry.list_id, entry.slot, entry.id));
            }
            evaluated += eval_rerank_batch(
                ctx,
                scratch.rerank_targets,
                scratch.rerank_vecs,
                scratch.rerank_heap,
                rerank_fetch,
            )?;
        }
    }

    let mut pos = first_batch;
    let chunk_cap = ctx.k.clamp(4, 16).min(batch_cap);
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
            evaluated += eval_rerank_batch(
                ctx,
                scratch.rerank_targets,
                scratch.rerank_vecs,
                scratch.rerank_heap,
                rerank_fetch,
            )?;
        }
    }

    let mut hits: Vec<search::SearchHit> = scratch
        .rerank_heap
        .drain()
        .map(|c| search::SearchHit {
            id: c.id,
            distance: c.distance,
        })
        .collect();
    hits.sort_by(|a, b| a.distance.total_cmp(&b.distance).then(a.id.cmp(&b.id)));
    Ok((hits, evaluated, early_stopped))
}
