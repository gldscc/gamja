//! Bounded Top-K IVF search with reusable scratch buffers and exact SIMD reranking.

#![forbid(unsafe_code)]

use std::{cmp::Ordering, collections::BinaryHeap};

use crate::{
    DistanceMetric, Error, PreparedQuery, QuantizerKind, RawEncoding, Result,
    f16::decode_f16_le,
    fastscan::{FASTSCAN_BLOCK_LANES, FastScanBlock32, QueryLut4},
    quantizer::read_f32_le,
    segment::Segment,
    simd,
};

const COALESCE_MAX_GAP_BYTES: usize = 4096;

/// Search parameters for bounded Top-K IVF retrieval.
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
struct Candidate {
    distance: f32,
    ordinal: u64,
    id: u64,
}

impl PartialEq for Candidate {
    fn eq(&self, other: &Self) -> bool {
        self.distance.to_bits() == other.distance.to_bits() && self.id == other.id
    }
}

impl Eq for Candidate {}

impl Ord for Candidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.distance
            .total_cmp(&other.distance)
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Reusable per-worker search buffers eliminating per-query heap churn.
#[derive(Debug, Default)]
pub struct SearchScratch {
    centroid_dists: Vec<(f32, usize)>,
    posting_codes: Vec<u8>,
    posting_meta: Vec<u8>,
    fastscan_tail: Vec<u8>,
    prepared: PreparedQuery,
    query_residual: Vec<f32>,
    heap: BinaryHeap<Candidate>,
    candidates: Vec<Candidate>,
    raw_buf: Vec<u8>,
    rerank_vec: Vec<f32>,
    decode_scratch: Vec<f32>,
    reserved_bytes: usize,
}

impl SearchScratch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Total byte capacity currently accounted for by the reservation tracker.
    pub fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }

    fn current_capacity_bytes(&self) -> usize {
        self.centroid_dists.capacity() * std::mem::size_of::<(f32, usize)>()
            + self.posting_codes.capacity()
            + self.posting_meta.capacity()
            + self.fastscan_tail.capacity()
            + self.prepared.capacity_bytes()
            + self.query_residual.capacity() * 4
            + self.heap.capacity() * std::mem::size_of::<Candidate>()
            + self.candidates.capacity() * std::mem::size_of::<Candidate>()
            + self.raw_buf.capacity()
            + self.rerank_vec.capacity() * 4
            + self.decode_scratch.capacity() * 4
    }

    fn charge_growth<F>(&mut self, reserve: &mut F) -> Result<()>
    where
        F: FnMut(usize) -> Result<()>,
    {
        let current = self.current_capacity_bytes();
        if current > self.reserved_bytes {
            let delta = current - self.reserved_bytes;
            reserve(delta)?;
            self.reserved_bytes = current;
        }
        Ok(())
    }
}

impl Segment {
    /// Executes bounded Top-K IVF search using a fresh internal scratch buffer.
    pub fn search(&self, query: &[f32], params: SearchParams) -> Result<Vec<SearchHit>> {
        let mut scratch = SearchScratch::new();
        self.search_with_scratch(query, params, &mut scratch, |_| Ok(()))
    }

    /// Executes bounded Top-K IVF search with reusable [`SearchScratch`] and memory reservation callback.
    pub fn search_with_scratch<F>(
        &self,
        query: &[f32],
        params: SearchParams,
        scratch: &mut SearchScratch,
        reserve: F,
    ) -> Result<Vec<SearchHit>>
    where
        F: FnMut(usize) -> Result<()>,
    {
        self.search_filtered_with_scratch(query, params, None, |_| true, scratch, reserve)
    }

    /// Executes bounded Top-K IVF search restricted to optional `allowed_lists` and `allow_id`
    /// predicate while sharing the exact quantized scan, `RaBitQ4` FastScan32 residual scoring,
    /// and coalesced exact rerank pipeline.
    pub fn search_filtered_with_scratch<F, P>(
        &self,
        query: &[f32],
        params: SearchParams,
        allowed_lists: Option<&[u32]>,
        mut allow_id: P,
        scratch: &mut SearchScratch,
        mut reserve: F,
    ) -> Result<Vec<SearchHit>>
    where
        F: FnMut(usize) -> Result<()>,
        P: FnMut(u64) -> bool,
    {
        let dim = self.header.dim as usize;
        if query.len() != dim {
            return Err(Error::InvalidArgument("query dimension mismatch"));
        }
        if params.k == 0 || self.header.vector_count == 0 || self.header.nlist == 0 {
            return Ok(Vec::new());
        }
        if params.nprobe == 0 || params.oversample == 0 {
            return Err(Error::InvalidArgument("nprobe and oversample must be >= 1"));
        }
        let probe_count = match allowed_lists {
            Some(lists) => {
                if lists.is_empty() {
                    return Ok(Vec::new());
                }
                for &list_idx in lists {
                    if list_idx >= self.header.nlist {
                        return Err(Error::InvalidArgument(
                            "allowed posting index out of bounds",
                        ));
                    }
                }
                params.nprobe.min(lists.len())
            }
            None => params.nprobe.min(self.header.nlist as usize),
        };

        let candidate_cap = params.k.saturating_mul(params.oversample).max(params.k);

        precharge_scratch(self, dim, candidate_cap, scratch, &mut reserve)?;

        select_top_centroids(
            self,
            query,
            probe_count,
            allowed_lists,
            &mut scratch.centroid_dists,
        );

        scratch.heap.clear();
        let is_rabitq4 = self.header.quantizer_kind == QuantizerKind::RaBitQ4;
        if !is_rabitq4 || self.header.metric != DistanceMetric::L2 {
            self.quantizer
                .prepare_query_into(query, &mut scratch.prepared)?;
            scratch.charge_growth(&mut reserve)?;
        }

        let query_norm_sq = simd::dot_f32(query, query);
        let code_stride = self.header.code_bytes_per_vec as usize;
        let meta_stride = 8 + self.header.meta_bytes_per_vec as usize;

        for list_idx_pos in 0..probe_count {
            let list_idx = scratch.centroid_dists[list_idx_pos].1;
            let entry = self.posting_dir[list_idx];
            if entry.count == 0 {
                continue;
            }
            let count = entry.count as usize;
            let codes_len = count * code_stride;
            let meta_len = count * meta_stride;
            ensure_vec_len(&mut scratch.posting_codes, codes_len, &mut reserve)?;
            ensure_vec_len(&mut scratch.posting_meta, meta_len, &mut reserve)?;
            scratch.charge_growth(&mut reserve)?;

            self.read_posting(
                list_idx,
                &mut scratch.posting_codes[..codes_len],
                &mut scratch.posting_meta[..meta_len],
            )?;

            if is_rabitq4 {
                let centroid = self.centroid(list_idx);
                if self.header.metric == DistanceMetric::L2 {
                    scratch.query_residual.clear();
                    for (&q, &c) in query.iter().zip(centroid.iter()) {
                        scratch.query_residual.push(q - c);
                    }
                    self.quantizer
                        .prepare_query_into(&scratch.query_residual, &mut scratch.prepared)?;
                }
                let centroid_dot_q = simd::dot_f32(query, centroid);
                scratch.charge_growth(&mut reserve)?;

                let padded_dim = scratch.prepared.rabitq4_lut.luts().len();
                let block_bytes = FastScanBlock32::block_bytes(padded_dim);
                let full_blocks = count / FASTSCAN_BLOCK_LANES;
                let tail = count % FASTSCAN_BLOCK_LANES;
                let mut acc_u32 = [0u32; FASTSCAN_BLOCK_LANES];

                for b in 0..full_blocks {
                    let block_codes =
                        &scratch.posting_codes[b * block_bytes..(b + 1) * block_bytes];
                    simd::fastscan32_accumulate(
                        block_codes,
                        scratch.prepared.rabitq4_lut.luts(),
                        &mut acc_u32,
                    );
                    let base = b * FASTSCAN_BLOCK_LANES;
                    push_rabitq4_block_candidates(
                        &acc_u32,
                        FASTSCAN_BLOCK_LANES,
                        &scratch.posting_meta
                            [base * meta_stride..(base + FASTSCAN_BLOCK_LANES) * meta_stride],
                        meta_stride,
                        entry.start_ordinal + base as u64,
                        self.header.metric,
                        scratch.prepared.norm_sq,
                        query_norm_sq,
                        centroid_dot_q,
                        &scratch.prepared.rabitq4_lut,
                        &mut allow_id,
                        &mut scratch.heap,
                        candidate_cap,
                    );
                }

                if tail > 0 {
                    ensure_vec_len(&mut scratch.fastscan_tail, block_bytes, &mut reserve)?;
                    scratch.charge_growth(&mut reserve)?;
                    let tail_start = full_blocks * FASTSCAN_BLOCK_LANES;
                    let tail_codes =
                        &scratch.posting_codes[tail_start * code_stride..count * code_stride];
                    FastScanBlock32::pack_from_codes(
                        tail_codes,
                        tail,
                        padded_dim,
                        &mut scratch.fastscan_tail[..block_bytes],
                    )?;
                    simd::fastscan32_accumulate(
                        &scratch.fastscan_tail[..block_bytes],
                        scratch.prepared.rabitq4_lut.luts(),
                        &mut acc_u32,
                    );
                    push_rabitq4_block_candidates(
                        &acc_u32,
                        tail,
                        &scratch.posting_meta[tail_start * meta_stride..count * meta_stride],
                        meta_stride,
                        entry.start_ordinal + tail_start as u64,
                        self.header.metric,
                        scratch.prepared.norm_sq,
                        query_norm_sq,
                        centroid_dot_q,
                        &scratch.prepared.rabitq4_lut,
                        &mut allow_id,
                        &mut scratch.heap,
                        candidate_cap,
                    );
                }
            } else {
                for i in 0..count {
                    let m_slice = &scratch.posting_meta[i * meta_stride..(i + 1) * meta_stride];
                    let id = u64::from_le_bytes(m_slice[0..8].try_into().unwrap());
                    if !allow_id(id) {
                        continue;
                    }
                    let c_slice = &scratch.posting_codes[i * code_stride..(i + 1) * code_stride];
                    let approx_dist = self.quantizer.score_prepared(
                        &scratch.prepared,
                        self.header.metric,
                        c_slice,
                        &m_slice[8..],
                        &mut scratch.decode_scratch,
                    );
                    push_bounded(
                        &mut scratch.heap,
                        Candidate {
                            distance: approx_dist,
                            ordinal: entry.start_ordinal + i as u64,
                            id,
                        },
                        candidate_cap,
                    );
                }
            }
        }

        scratch.candidates.clear();
        scratch.candidates.extend(scratch.heap.drain());
        scratch.candidates.sort_unstable_by_key(|c| c.ordinal);

        rerank_candidates(self, query, params.k, scratch, &mut reserve)
    }
}

fn precharge_scratch<F>(
    seg: &Segment,
    dim: usize,
    candidate_cap: usize,
    scratch: &mut SearchScratch,
    reserve: &mut F,
) -> Result<()>
where
    F: FnMut(usize) -> Result<()>,
{
    let nlist = seg.header.nlist as usize;
    let raw_stride = seg.header.raw_bytes_per_vec as usize;
    let needed = nlist * std::mem::size_of::<(f32, usize)>()
        + candidate_cap * 2 * std::mem::size_of::<Candidate>()
        + dim * 4 * 3
        + raw_stride;
    if needed > scratch.reserved_bytes {
        reserve(needed - scratch.reserved_bytes)?;
        scratch.reserved_bytes = needed;
    }
    scratch
        .centroid_dists
        .reserve(nlist.saturating_sub(scratch.centroid_dists.capacity()));
    scratch
        .heap
        .reserve(candidate_cap.saturating_sub(scratch.heap.capacity()));
    scratch
        .candidates
        .reserve(candidate_cap.saturating_sub(scratch.candidates.capacity()));
    scratch
        .query_residual
        .reserve(dim.saturating_sub(scratch.query_residual.capacity()));
    scratch.rerank_vec.resize(dim, 0.0);
    scratch
        .decode_scratch
        .reserve(dim.saturating_sub(scratch.decode_scratch.capacity()));
    scratch.charge_growth(reserve)
}

fn ensure_vec_len<F>(buf: &mut Vec<u8>, needed: usize, reserve: &mut F) -> Result<()>
where
    F: FnMut(usize) -> Result<()>,
{
    if needed > buf.capacity() {
        let delta = needed - buf.capacity();
        reserve(delta)?;
        buf.reserve(needed - buf.len());
    }
    buf.resize(needed, 0);
    Ok(())
}

fn select_top_centroids(
    seg: &Segment,
    query: &[f32],
    probe_count: usize,
    allowed_lists: Option<&[u32]>,
    out: &mut Vec<(f32, usize)>,
) {
    out.clear();
    match allowed_lists {
        None => {
            let nlist = seg.header.nlist as usize;
            for list_idx in 0..nlist {
                let d = seg.header.metric.distance(query, seg.centroid(list_idx));
                out.push((d, list_idx));
            }
        }
        Some(lists) => {
            for &list_idx in lists {
                let idx = list_idx as usize;
                let d = seg.header.metric.distance(query, seg.centroid(idx));
                out.push((d, idx));
            }
        }
    }
    if probe_count < out.len() {
        out.select_nth_unstable_by(probe_count - 1, |a, b| {
            a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
        });
        out.truncate(probe_count);
    }
    out.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn push_rabitq4_block_candidates<P>(
    acc_u32: &[u32; FASTSCAN_BLOCK_LANES],
    lane_count: usize,
    meta_block: &[u8],
    meta_stride: usize,
    start_ordinal: u64,
    metric: DistanceMetric,
    prepared_norm_sq: f32,
    query_norm_sq: f32,
    centroid_dot_q: f32,
    lut: &QueryLut4,
    allow_id: &mut P,
    heap: &mut BinaryHeap<Candidate>,
    candidate_cap: usize,
) where
    P: FnMut(u64) -> bool,
{
    for (lane, &acc) in acc_u32[..lane_count].iter().enumerate() {
        let m_slice = &meta_block[lane * meta_stride..(lane + 1) * meta_stride];
        let id = u64::from_le_bytes(m_slice[0..8].try_into().unwrap());
        if !allow_id(id) {
            continue;
        }
        let res_norm_sq = read_f32_le(m_slice, 8);
        let vec_norm_sq = read_f32_le(m_slice, 12);
        let scale = read_f32_le(m_slice, 16);
        let offset = read_f32_le(m_slice, 20);
        let est_dot_res = lut.estimate_dot(acc, scale, offset);
        let approx_dist = match metric {
            DistanceMetric::L2 => (prepared_norm_sq + res_norm_sq - 2.0 * est_dot_res).max(0.0),
            DistanceMetric::Dot => -(centroid_dot_q + est_dot_res),
            DistanceMetric::Cosine => simd::finish_cosine_distance(
                centroid_dot_q + est_dot_res,
                query_norm_sq,
                vec_norm_sq,
            ),
        };
        push_bounded(
            heap,
            Candidate {
                distance: approx_dist,
                ordinal: start_ordinal + lane as u64,
                id,
            },
            candidate_cap,
        );
    }
}

#[inline]
fn push_bounded(heap: &mut BinaryHeap<Candidate>, item: Candidate, cap: usize) {
    if heap.len() < cap {
        heap.push(item);
    } else if let Some(worst) = heap.peek()
        && item < *worst
    {
        heap.pop();
        heap.push(item);
    }
}

fn rerank_candidates<F>(
    seg: &Segment,
    query: &[f32],
    k: usize,
    scratch: &mut SearchScratch,
    reserve: &mut F,
) -> Result<Vec<SearchHit>>
where
    F: FnMut(usize) -> Result<()>,
{
    let raw_stride = seg.header.raw_bytes_per_vec as usize;
    let max_gap_ordinals = (COALESCE_MAX_GAP_BYTES / raw_stride.max(1)) as u64;
    let total = scratch.candidates.len();
    scratch.heap.clear();

    let mut i = 0usize;
    while i < total {
        let batch_start_ord = scratch.candidates[i].ordinal;
        let mut batch_end_idx = i + 1;
        while batch_end_idx < total {
            let prev_ord = scratch.candidates[batch_end_idx - 1].ordinal;
            let next_ord = scratch.candidates[batch_end_idx].ordinal;
            if next_ord - prev_ord <= max_gap_ordinals + 1 {
                batch_end_idx += 1;
            } else {
                break;
            }
        }
        let batch_last_ord = scratch.candidates[batch_end_idx - 1].ordinal;
        let fetch_count = (batch_last_ord - batch_start_ord + 1) as usize;
        let fetch_bytes = fetch_count * raw_stride;
        ensure_vec_len(&mut scratch.raw_buf, fetch_bytes, reserve)?;
        scratch.charge_growth(reserve)?;

        seg.read_raw_range(
            batch_start_ord,
            fetch_count,
            &mut scratch.raw_buf[..fetch_bytes],
        )?;

        for c in &scratch.candidates[i..batch_end_idx] {
            let rel = (c.ordinal - batch_start_ord) as usize;
            let raw_slice = &scratch.raw_buf[rel * raw_stride..(rel + 1) * raw_stride];
            decode_raw_to_f32(seg.header.raw_encoding, raw_slice, &mut scratch.rerank_vec);
            let exact_dist = seg.header.metric.distance(query, &scratch.rerank_vec);
            push_bounded(
                &mut scratch.heap,
                Candidate {
                    distance: exact_dist,
                    ordinal: c.ordinal,
                    id: c.id,
                },
                k,
            );
        }
        i = batch_end_idx;
    }

    let mut hits: Vec<SearchHit> = scratch
        .heap
        .drain()
        .map(|c| SearchHit {
            id: c.id,
            distance: c.distance,
        })
        .collect();
    hits.sort_by(|a, b| a.distance.total_cmp(&b.distance).then(a.id.cmp(&b.id)));
    Ok(hits)
}

fn decode_raw_to_f32(encoding: RawEncoding, raw: &[u8], out: &mut [f32]) {
    match encoding {
        RawEncoding::Float32 => {
            let (chunks, _) = raw.as_chunks::<4>();
            for (src, dst) in chunks.iter().zip(out.iter_mut()) {
                *dst = f32::from_le_bytes(*src);
            }
        }
        RawEncoding::Float16 => decode_f16_le(raw, out),
    }
}
