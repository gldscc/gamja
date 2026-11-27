//! Sparse `PostingList` block mutation and Block-Max WAND query execution over `Arc<PostingList>`.

use model::{Error, Result};
use std::{
    cmp::{Ordering, Reverse},
    collections::{BTreeMap, BinaryHeap, HashMap},
};
use vector::sparse::{BLOCK_SIZE, Bm25Params, PostingBlock, PostingList, bm25_idf, bm25_tf};

const BOUND_EPSILON: f32 = 1.000_01;

#[derive(Debug, Clone, Copy)]
struct ScoredDoc {
    score: f32,
    doc_id: u64,
}

impl PartialEq for ScoredDoc {
    fn eq(&self, other: &Self) -> bool {
        self.score.to_bits() == other.score.to_bits() && self.doc_id == other.doc_id
    }
}

impl Eq for ScoredDoc {}

impl Ord for ScoredDoc {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| other.doc_id.cmp(&self.doc_id))
    }
}

impl PartialOrd for ScoredDoc {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy)]
pub enum SparseScoreMode<'a> {
    Bm25 {
        doc_lens: &'a HashMap<u64, u32>,
        avg_dl: f32,
        params: Bm25Params,
        num_docs: u64,
    },
    Dot,
}

fn new_block() -> PostingBlock {
    PostingBlock {
        max_doc_id: 0,
        block_max_score: 0.0,
        built_avg_dl: 0.0,
        max_tf: 0.0,
        min_doc_len: u32::MAX,
        doc_ids: Vec::new(),
        weights: Vec::new(),
    }
}

fn refresh_block_exact<F: FnMut(u64) -> Result<u32>>(
    blk: &mut PostingBlock,
    avg_dl: f32,
    params: Bm25Params,
    lookup_dl: &mut F,
) -> Result<()> {
    if blk.doc_ids.is_empty() {
        *blk = new_block();
        return Ok(());
    }
    blk.max_doc_id = blk.doc_ids[blk.doc_ids.len() - 1];
    let mut max_tf = 0.0f32;
    let mut min_dl = u32::MAX;
    let mut max_bm25 = 0.0f32;
    for (&doc_id, &w) in blk.doc_ids.iter().zip(blk.weights.iter()) {
        max_tf = max_tf.max(w);
        let dl = lookup_dl(doc_id)?;
        min_dl = min_dl.min(dl);
        max_bm25 = max_bm25.max(bm25_tf(w, dl as f32, avg_dl, params));
    }
    blk.max_tf = max_tf;
    blk.min_doc_len = min_dl;
    blk.built_avg_dl = avg_dl;
    blk.block_max_score = max_bm25;
    Ok(())
}

/// Inserts or updates `(doc_id, weight)` inside `list`, keeping 128-doc block invariants intact.
pub fn posting_list_upsert<F: FnMut(u64) -> Result<u32>>(
    list: &mut PostingList,
    doc_id: u64,
    weight: f32,
    doc_len: u32,
    avg_dl: f32,
    params: Bm25Params,
    lookup_dl: &mut F,
) -> Result<()> {
    if !weight.is_finite() || weight <= 0.0 {
        return Err(Error::InvalidArgument(
            "sparse posting weight must be finite and positive",
        ));
    }
    let dl = doc_len.max(1);
    if list.blocks.is_empty() {
        let mut blk = new_block();
        blk.doc_ids.push(doc_id);
        blk.weights.push(weight);
        blk.max_doc_id = doc_id;
        blk.max_tf = weight;
        blk.min_doc_len = dl;
        blk.built_avg_dl = avg_dl;
        blk.block_max_score = bm25_tf(weight, dl as f32, avg_dl, params);
        list.blocks.push(blk);
        list.doc_freq = 1;
        return Ok(());
    }

    let last_idx = list.blocks.len() - 1;
    if doc_id > list.blocks[last_idx].max_doc_id {
        if list.blocks[last_idx].len() < BLOCK_SIZE {
            let blk = &mut list.blocks[last_idx];
            blk.doc_ids.push(doc_id);
            blk.weights.push(weight);
            blk.max_doc_id = doc_id;
            blk.max_tf = blk.max_tf.max(weight);
            blk.min_doc_len = blk.min_doc_len.min(dl);
            blk.built_avg_dl = avg_dl;
            blk.block_max_score = bm25_tf(blk.max_tf, blk.min_doc_len as f32, avg_dl, params);
        } else {
            let mut blk = new_block();
            blk.doc_ids.push(doc_id);
            blk.weights.push(weight);
            blk.max_doc_id = doc_id;
            blk.max_tf = weight;
            blk.min_doc_len = dl;
            blk.built_avg_dl = avg_dl;
            blk.block_max_score = bm25_tf(weight, dl as f32, avg_dl, params);
            list.blocks.push(blk);
        }
        list.doc_freq = list.doc_freq.saturating_add(1);
        return Ok(());
    }

    let b_idx = list
        .blocks
        .partition_point(|b| b.max_doc_id < doc_id)
        .min(last_idx);
    let blk = &mut list.blocks[b_idx];
    match blk.doc_ids.binary_search(&doc_id) {
        Ok(pos) => {
            blk.weights[pos] = weight;
            refresh_block_exact(blk, avg_dl, params, lookup_dl)?;
        }
        Err(pos) => {
            blk.doc_ids.insert(pos, doc_id);
            blk.weights.insert(pos, weight);
            list.doc_freq = list.doc_freq.saturating_add(1);
            if blk.len() > BLOCK_SIZE {
                let mid = blk.len() / 2;
                let right_ids = blk.doc_ids.split_off(mid);
                let right_ws = blk.weights.split_off(mid);
                refresh_block_exact(blk, avg_dl, params, lookup_dl)?;

                let mut right = new_block();
                right.doc_ids = right_ids;
                right.weights = right_ws;
                refresh_block_exact(&mut right, avg_dl, params, lookup_dl)?;
                list.blocks.insert(b_idx + 1, right);
            } else {
                blk.max_doc_id = blk.doc_ids[blk.doc_ids.len() - 1];
                blk.max_tf = blk.max_tf.max(weight);
                blk.min_doc_len = blk.min_doc_len.min(dl);
                blk.built_avg_dl = avg_dl;
                blk.block_max_score = bm25_tf(blk.max_tf, blk.min_doc_len as f32, avg_dl, params);
            }
        }
    }
    Ok(())
}

/// Removes `doc_id` from `list`, returning `true` if `doc_id` was present.
pub fn posting_list_remove<F: FnMut(u64) -> Result<u32>>(
    list: &mut PostingList,
    doc_id: u64,
    avg_dl: f32,
    params: Bm25Params,
    lookup_dl: &mut F,
) -> Result<bool> {
    let b_idx = list.blocks.partition_point(|b| b.max_doc_id < doc_id);
    if b_idx >= list.blocks.len() {
        return Ok(false);
    }
    let Ok(pos) = list.blocks[b_idx].doc_ids.binary_search(&doc_id) else {
        return Ok(false);
    };
    list.blocks[b_idx].doc_ids.remove(pos);
    list.blocks[b_idx].weights.remove(pos);
    list.doc_freq = list.doc_freq.saturating_sub(1);
    if list.blocks[b_idx].is_empty() {
        list.blocks.remove(b_idx);
    } else {
        refresh_block_exact(&mut list.blocks[b_idx], avg_dl, params, lookup_dl)?;
    }
    Ok(true)
}

struct PostingCursor<'a> {
    blocks: &'a [PostingBlock],
    block_idx: usize,
    pos_in_block: usize,
    doc_id: u64,
    exhausted: bool,
    term_scale: f32,
    term_max_ub: f32,
}

impl<'a> PostingCursor<'a> {
    fn new(list: &'a PostingList, term_scale: f32, mode: SparseScoreMode<'_>) -> Option<Self> {
        let first_block = list.blocks.first()?;
        let first_doc = *first_block.doc_ids.first()?;
        let term_max_ub = list
            .blocks
            .iter()
            .map(|b| Self::eval_block_ub(b, term_scale, mode))
            .fold(0.0f32, f32::max);
        Some(Self {
            blocks: &list.blocks,
            block_idx: 0,
            pos_in_block: 0,
            doc_id: first_doc,
            exhausted: false,
            term_scale,
            term_max_ub,
        })
    }

    #[inline]
    fn eval_block_ub(block: &PostingBlock, term_scale: f32, mode: SparseScoreMode<'_>) -> f32 {
        match mode {
            SparseScoreMode::Bm25 { avg_dl, params, .. } => {
                term_scale * block.bm25_upper_bound(avg_dl, params)
            }
            SparseScoreMode::Dot => term_scale * block.dot_upper_bound(),
        }
    }

    #[inline]
    fn block_ub_covering(&self, target_doc: u64, mode: SparseScoreMode<'_>) -> (f32, u64) {
        if self.exhausted || self.block_idx >= self.blocks.len() {
            return (0.0, u64::MAX);
        }
        let rem = &self.blocks[self.block_idx..];
        let rel = rem.partition_point(|b| b.max_doc_id < target_doc);
        match rem.get(rel) {
            Some(blk) => (
                Self::eval_block_ub(blk, self.term_scale, mode),
                blk.max_doc_id,
            ),
            None => (0.0, u64::MAX),
        }
    }

    fn advance_to(&mut self, target_doc: u64) {
        if self.exhausted || self.doc_id >= target_doc {
            return;
        }
        let rem = &self.blocks[self.block_idx..];
        let skip = rem.partition_point(|b| b.max_doc_id < target_doc);
        if skip > 0 {
            self.block_idx += skip;
            self.pos_in_block = 0;
        }
        let Some(blk) = self.blocks.get(self.block_idx) else {
            self.exhausted = true;
            return;
        };
        let slice = &blk.doc_ids[self.pos_in_block..];
        let rel = slice.partition_point(|&id| id < target_doc);
        self.pos_in_block += rel;
        match blk.doc_ids.get(self.pos_in_block) {
            Some(&id) => self.doc_id = id,
            None => {
                self.block_idx += 1;
                self.pos_in_block = 0;
                if let Some(next_blk) = self.blocks.get(self.block_idx)
                    && let Some(&id) = next_blk.doc_ids.first()
                {
                    self.doc_id = id;
                } else {
                    self.exhausted = true;
                }
            }
        }
    }

    #[inline]
    fn current_score(&self, mode: SparseScoreMode<'_>) -> f32 {
        let blk = &self.blocks[self.block_idx];
        let w = blk.weights[self.pos_in_block];
        match mode {
            SparseScoreMode::Bm25 {
                doc_lens,
                avg_dl,
                params,
                ..
            } => {
                let dl = doc_lens.get(&self.doc_id).copied().unwrap_or(1) as f32;
                self.term_scale * bm25_tf(w, dl, avg_dl, params)
            }
            SparseScoreMode::Dot => self.term_scale * w,
        }
    }

    fn advance_next(&mut self) {
        if self.exhausted {
            return;
        }
        self.pos_in_block += 1;
        if let Some(blk) = self.blocks.get(self.block_idx)
            && let Some(&id) = blk.doc_ids.get(self.pos_in_block)
        {
            self.doc_id = id;
            return;
        }
        self.block_idx += 1;
        self.pos_in_block = 0;
        while let Some(blk) = self.blocks.get(self.block_idx) {
            if let Some(&id) = blk.doc_ids.first() {
                self.doc_id = id;
                return;
            }
            self.block_idx += 1;
        }
        self.exhausted = true;
    }
}

/// Executes Block-Max WAND over loaded per-term `PostingList`s (hot or Cold Tier 2).
pub fn wand_search_lists<F: FnMut(u64) -> bool>(
    query_lists: &[(f32, &PostingList)],
    mode: SparseScoreMode<'_>,
    top_k: usize,
    mut filter: F,
) -> Vec<(u64, f32)> {
    if top_k == 0 || query_lists.is_empty() {
        return Vec::new();
    }
    let mut cursors = Vec::with_capacity(query_lists.len());
    for &(qw, list) in query_lists {
        if !qw.is_finite() || qw <= 0.0 || list.blocks.is_empty() {
            continue;
        }
        let scale = match mode {
            SparseScoreMode::Bm25 { num_docs, .. } => qw * bm25_idf(list.doc_freq, num_docs),
            SparseScoreMode::Dot => qw,
        };
        if scale > 0.0
            && let Some(cur) = PostingCursor::new(list, scale, mode)
        {
            cursors.push(cur);
        }
    }
    if cursors.is_empty() {
        return Vec::new();
    }

    let mut heap: BinaryHeap<Reverse<ScoredDoc>> = BinaryHeap::with_capacity(top_k);
    loop {
        cursors.retain(|c| !c.exhausted);
        if cursors.is_empty() {
            break;
        }
        cursors.sort_unstable_by_key(|c| c.doc_id);

        let heap_full = heap.len() >= top_k;
        let threshold = if heap_full {
            heap.peek().map_or(0.0, |r| r.0.score)
        } else {
            0.0
        };

        let mut ub_sum = 0.0f32;
        let mut pivot_idx = None;
        for (idx, cur) in cursors.iter().enumerate() {
            ub_sum += cur.term_max_ub;
            if !heap_full || ub_sum * BOUND_EPSILON >= threshold {
                pivot_idx = Some(idx);
                break;
            }
        }
        let Some(mut p) = pivot_idx else {
            break;
        };
        let pivot_doc = cursors[p].doc_id;
        while p + 1 < cursors.len() && cursors[p + 1].doc_id == pivot_doc {
            p += 1;
        }

        if heap_full {
            let mut block_sum = 0.0f32;
            let mut min_block_end = u64::MAX;
            for cur in &cursors[..=p] {
                let (b_ub, b_end) = cur.block_ub_covering(pivot_doc, mode);
                block_sum += b_ub;
                min_block_end = min_block_end.min(b_end);
            }
            if block_sum < threshold {
                let next_other = cursors.get(p + 1).map_or(u64::MAX, |c| c.doc_id);
                let jump_target = min_block_end
                    .saturating_add(1)
                    .min(next_other)
                    .max(pivot_doc.saturating_add(1));
                for cur in &mut cursors[..=p] {
                    cur.advance_to(jump_target);
                }
                continue;
            }
        }

        if cursors[0].doc_id < pivot_doc {
            for cur in &mut cursors[..p] {
                cur.advance_to(pivot_doc);
            }
            continue;
        }

        if filter(pivot_doc) {
            let mut doc_score = 0.0f32;
            for cur in &cursors[..=p] {
                doc_score += cur.current_score(mode);
            }
            let cand = ScoredDoc {
                score: doc_score,
                doc_id: pivot_doc,
            };
            if heap.len() < top_k {
                heap.push(Reverse(cand));
            } else if let Some(Reverse(worst)) = heap.peek()
                && cand > *worst
            {
                heap.pop();
                heap.push(Reverse(cand));
            }
        }
        for cur in &mut cursors[..=p] {
            cur.advance_next();
        }
    }

    let mut out: Vec<ScoredDoc> = heap.into_iter().map(|r| r.0).collect();
    out.sort_by(|a, b| b.cmp(a));
    out.into_iter().map(|s| (s.doc_id, s.score)).collect()
}

/// Merges duplicate query term weights into strictly positive ascending `(term_id, weight)` pairs.
pub fn merge_query_weights(raw: impl IntoIterator<Item = (u32, f32)>) -> Result<Vec<(u32, f32)>> {
    let mut merged: BTreeMap<u32, f32> = BTreeMap::new();
    for (tid, w) in raw {
        if !w.is_finite() || w < 0.0 {
            return Err(Error::InvalidArgument(
                "sparse query weight must be finite and non-negative",
            ));
        }
        if w > 0.0 {
            *merged.entry(tid).or_insert(0.0) += w;
        }
    }
    Ok(merged.into_iter().collect())
}
