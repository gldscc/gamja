//! Block-Max WAND sparse retrieval engine (`search_bm25`, `search_sparse_dot`)
//! with 128-doc block skip-ahead pruning and exact brute-force parity.

#![forbid(unsafe_code)]

use std::{
    cmp::{Ordering, Reverse},
    collections::{BTreeMap, BinaryHeap, HashMap},
};

use super::bm25::{BOUND_EPSILON, Bm25Params, PostingBlock, PostingList, bm25_idf, bm25_tf};
use crate::{Error, Result};

/// Execution counters collected during Block-Max WAND search.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SearchStats {
    pub postings_visited: usize,
    pub blocks_skipped: usize,
    pub docs_scored: usize,
}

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
enum ScoreMode<'a> {
    Bm25 {
        doc_lens: &'a HashMap<u64, u32>,
        avg_dl: f32,
        params: Bm25Params,
    },
    Dot,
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
    fn new(list: &'a PostingList, term_scale: f32, mode: ScoreMode<'_>) -> Option<Self> {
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
    fn eval_block_ub(block: &PostingBlock, term_scale: f32, mode: ScoreMode<'_>) -> f32 {
        match mode {
            ScoreMode::Bm25 { avg_dl, params, .. } => {
                term_scale * block.bm25_upper_bound(avg_dl, params)
            }
            ScoreMode::Dot => term_scale * block.dot_upper_bound(),
        }
    }

    #[inline]
    fn block_ub_covering(&self, target_doc: u64, mode: ScoreMode<'_>) -> (f32, u64) {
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

    fn advance_to(&mut self, target_doc: u64, stats: &mut SearchStats) {
        if self.exhausted || self.doc_id >= target_doc {
            return;
        }
        let rem = &self.blocks[self.block_idx..];
        let skip = rem.partition_point(|b| b.max_doc_id < target_doc);
        if skip > 0 {
            stats.blocks_skipped += skip;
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
                if let Some(next_blk) = self.blocks.get(self.block_idx) {
                    if let Some(&id) = next_blk.doc_ids.first() {
                        self.doc_id = id;
                    } else {
                        self.exhausted = true;
                    }
                } else {
                    self.exhausted = true;
                }
            }
        }
    }

    #[inline]
    fn current_score(&self, mode: ScoreMode<'_>) -> f32 {
        let blk = &self.blocks[self.block_idx];
        let w = blk.weights[self.pos_in_block];
        match mode {
            ScoreMode::Bm25 {
                doc_lens,
                avg_dl,
                params,
            } => {
                let dl = doc_lens.get(&self.doc_id).copied().unwrap_or(1) as f32;
                self.term_scale * bm25_tf(w, dl, avg_dl, params)
            }
            ScoreMode::Dot => self.term_scale * w,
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

/// Block-Max WAND sparse index supporting BM25 and learned sparse (SPLADE) inner-product retrieval.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockMaxWandIndex {
    pub(crate) params: Bm25Params,
    pub(crate) lists: BTreeMap<u32, PostingList>,
    pub(crate) doc_lens: HashMap<u64, u32>,
    pub(crate) doc_terms: HashMap<u64, Vec<u32>>,
    pub(crate) total_doc_len: u64,
}

impl Default for BlockMaxWandIndex {
    fn default() -> Self {
        Self::with_default_bm25()
    }
}

impl BlockMaxWandIndex {
    /// Creates an empty [`BlockMaxWandIndex`] with validated BM25 parameters.
    pub fn new(params: Bm25Params) -> Result<Self> {
        params.validate()?;
        Ok(Self {
            params,
            lists: BTreeMap::new(),
            doc_lens: HashMap::new(),
            doc_terms: HashMap::new(),
            total_doc_len: 0,
        })
    }

    /// Creates an empty [`BlockMaxWandIndex`] using default BM25 parameters (`k1 = 1.2`, `b = 0.75`).
    pub fn with_default_bm25() -> Self {
        Self {
            params: Bm25Params::default(),
            lists: BTreeMap::new(),
            doc_lens: HashMap::new(),
            doc_terms: HashMap::new(),
            total_doc_len: 0,
        }
    }

    /// Returns configured BM25 parameters.
    pub fn params(&self) -> Bm25Params {
        self.params
    }

    /// Number of indexed documents.
    #[inline]
    pub fn num_docs(&self) -> usize {
        self.doc_lens.len()
    }

    /// Average indexed document length (at least `1.0`).
    #[inline]
    pub fn avg_doc_len(&self) -> f32 {
        if self.doc_lens.is_empty() {
            return 1.0;
        }
        (self.total_doc_len as f64 / self.doc_lens.len() as f64).max(1.0) as f32
    }

    /// Total number of postings across all inverted lists.
    pub fn total_postings(&self) -> usize {
        self.lists.values().map(PostingList::total_postings).sum()
    }

    /// Upserts a document with `(term_id, weight)` pairs and `doc_len`.
    /// Duplicate `term_id` entries in `sparse_terms` are summed before indexing.
    pub fn upsert_doc(
        &mut self,
        doc_id: u64,
        sparse_terms: &[(u32, f32)],
        doc_len: u32,
    ) -> Result<()> {
        let mut merged: BTreeMap<u32, f32> = BTreeMap::new();
        for &(tid, w) in sparse_terms {
            if !w.is_finite() || w < 0.0 {
                return Err(Error::InvalidArgument(
                    "sparse posting weight must be finite and non-negative",
                ));
            }
            if w > 0.0 {
                let entry = merged.entry(tid).or_insert(0.0);
                *entry += w;
            }
        }

        if self.doc_lens.contains_key(&doc_id) {
            self.remove_doc(doc_id);
        }

        let effective_dl = doc_len.max(1);
        self.doc_lens.insert(doc_id, effective_dl);
        self.total_doc_len = self.total_doc_len.saturating_add(effective_dl as u64);
        let avg_dl = self.avg_doc_len();

        let mut tids = Vec::with_capacity(merged.len());
        for (tid, weight) in merged {
            tids.push(tid);
            let list = self.lists.entry(tid).or_default();
            list.insert_or_update(doc_id, weight, &self.doc_lens, avg_dl, self.params);
        }
        self.doc_terms.insert(doc_id, tids);
        Ok(())
    }

    /// Convenience wrapper accepting integer `(term_id, tf)` pairs (e.g. from [`super::tokenizer::tokenize_for_bm25`]).
    pub fn upsert_bm25_doc(
        &mut self,
        doc_id: u64,
        term_freqs: &[(u32, u32)],
        doc_len: u32,
    ) -> Result<()> {
        let float_terms: Vec<(u32, f32)> = term_freqs
            .iter()
            .filter(|&&(_, tf)| tf > 0)
            .map(|&(tid, tf)| (tid, tf as f32))
            .collect();
        self.upsert_doc(doc_id, &float_terms, doc_len)
    }

    /// Removes `doc_id` from all posting lists and corpus length statistics.
    pub fn remove_doc(&mut self, doc_id: u64) -> bool {
        let Some(old_dl) = self.doc_lens.remove(&doc_id) else {
            return false;
        };
        self.total_doc_len = self.total_doc_len.saturating_sub(old_dl as u64);
        let avg_dl = self.avg_doc_len();
        if let Some(tids) = self.doc_terms.remove(&doc_id) {
            for tid in tids {
                let remove_list = if let Some(list) = self.lists.get_mut(&tid) {
                    list.remove_doc(doc_id, &self.doc_lens, avg_dl, self.params);
                    list.blocks.is_empty()
                } else {
                    false
                };
                if remove_list {
                    self.lists.remove(&tid);
                }
            }
        }
        true
    }

    /// Executes exact Top-K BM25 retrieval using Block-Max WAND.
    pub fn search_bm25<F: FnMut(u64) -> bool>(
        &self,
        query_terms: &[(u32, u32)],
        top_k: usize,
        filter: F,
    ) -> Result<Vec<(u64, f32)>> {
        let (hits, _) = self.search_bm25_with_stats(query_terms, top_k, filter)?;
        Ok(hits)
    }

    /// Executes exact Top-K BM25 retrieval using Block-Max WAND and returns execution stats.
    pub fn search_bm25_with_stats<F: FnMut(u64) -> bool>(
        &self,
        query_terms: &[(u32, u32)],
        top_k: usize,
        filter: F,
    ) -> Result<(Vec<(u64, f32)>, SearchStats)> {
        if top_k == 0 || self.doc_lens.is_empty() {
            return Ok((Vec::new(), SearchStats::default()));
        }
        let mut merged: BTreeMap<u32, u32> = BTreeMap::new();
        for &(tid, qtf) in query_terms {
            if qtf > 0 {
                let entry = merged.entry(tid).or_insert(0);
                *entry = entry.saturating_add(qtf);
            }
        }
        let n = self.doc_lens.len() as u64;
        let avg_dl = self.avg_doc_len();
        let mode = ScoreMode::Bm25 {
            doc_lens: &self.doc_lens,
            avg_dl,
            params: self.params,
        };

        let mut cursors = Vec::with_capacity(merged.len());
        for (tid, qtf) in merged {
            if let Some(list) = self.lists.get(&tid) {
                let idf = bm25_idf(list.doc_freq, n);
                let scale = idf * (qtf as f32);
                if scale > 0.0
                    && let Some(cur) = PostingCursor::new(list, scale, mode)
                {
                    cursors.push(cur);
                }
            }
        }
        Ok(run_wand(cursors, top_k, mode, filter))
    }

    /// Executes exact Top-K inner-product retrieval over sparse vectors using Block-Max WAND.
    pub fn search_sparse_dot<F: FnMut(u64) -> bool>(
        &self,
        query_sv: &[(u32, f32)],
        top_k: usize,
        filter: F,
    ) -> Result<Vec<(u64, f32)>> {
        let (hits, _) = self.search_sparse_dot_with_stats(query_sv, top_k, filter)?;
        Ok(hits)
    }

    /// Executes exact Top-K inner-product retrieval using Block-Max WAND and returns execution stats.
    pub fn search_sparse_dot_with_stats<F: FnMut(u64) -> bool>(
        &self,
        query_sv: &[(u32, f32)],
        top_k: usize,
        filter: F,
    ) -> Result<(Vec<(u64, f32)>, SearchStats)> {
        let mut merged: BTreeMap<u32, f32> = BTreeMap::new();
        for &(tid, qw) in query_sv {
            if !qw.is_finite() || qw < 0.0 {
                return Err(Error::InvalidArgument(
                    "sparse query weight must be finite and non-negative",
                ));
            }
            if qw > 0.0 {
                let entry = merged.entry(tid).or_insert(0.0);
                *entry += qw;
            }
        }
        if top_k == 0 || self.doc_lens.is_empty() {
            return Ok((Vec::new(), SearchStats::default()));
        }
        let mode = ScoreMode::Dot;
        let mut cursors = Vec::with_capacity(merged.len());
        for (tid, qw) in merged {
            if let Some(list) = self.lists.get(&tid)
                && let Some(cur) = PostingCursor::new(list, qw, mode)
            {
                cursors.push(cur);
            }
        }
        Ok(run_wand(cursors, top_k, mode, filter))
    }

    /// Reference exhaustive brute-force BM25 scorer (for verification/testing).
    pub fn brute_force_bm25<F: FnMut(u64) -> bool>(
        &self,
        query_terms: &[(u32, u32)],
        top_k: usize,
        mut filter: F,
    ) -> Result<Vec<(u64, f32)>> {
        if top_k == 0 || self.doc_lens.is_empty() {
            return Ok(Vec::new());
        }
        let mut merged: BTreeMap<u32, u32> = BTreeMap::new();
        for &(tid, qtf) in query_terms {
            if qtf > 0 {
                let entry = merged.entry(tid).or_insert(0);
                *entry = entry.saturating_add(qtf);
            }
        }
        let n = self.doc_lens.len() as u64;
        let avg_dl = self.avg_doc_len();
        let mut scores: HashMap<u64, f32> = HashMap::new();
        for (tid, qtf) in merged {
            let Some(list) = self.lists.get(&tid) else {
                continue;
            };
            let idf = bm25_idf(list.doc_freq, n);
            let scale = idf * (qtf as f32);
            if scale <= 0.0 {
                continue;
            }
            for blk in &list.blocks {
                for (&doc_id, &w) in blk.doc_ids.iter().zip(blk.weights.iter()) {
                    let dl = self.doc_lens.get(&doc_id).copied().unwrap_or(1) as f32;
                    let s = scale * bm25_tf(w, dl, avg_dl, self.params);
                    *scores.entry(doc_id).or_insert(0.0) += s;
                }
            }
        }
        Ok(collect_top_k(scores, top_k, &mut filter))
    }

    /// Reference exhaustive brute-force sparse inner-product scorer (for verification/testing).
    pub fn brute_force_sparse_dot<F: FnMut(u64) -> bool>(
        &self,
        query_sv: &[(u32, f32)],
        top_k: usize,
        mut filter: F,
    ) -> Result<Vec<(u64, f32)>> {
        let mut merged: BTreeMap<u32, f32> = BTreeMap::new();
        for &(tid, qw) in query_sv {
            if !qw.is_finite() || qw < 0.0 {
                return Err(Error::InvalidArgument(
                    "sparse query weight must be finite and non-negative",
                ));
            }
            if qw > 0.0 {
                *merged.entry(tid).or_insert(0.0) += qw;
            }
        }
        if top_k == 0 || self.doc_lens.is_empty() {
            return Ok(Vec::new());
        }
        let mut scores: HashMap<u64, f32> = HashMap::new();
        for (tid, qw) in merged {
            let Some(list) = self.lists.get(&tid) else {
                continue;
            };
            for blk in &list.blocks {
                for (&doc_id, &w) in blk.doc_ids.iter().zip(blk.weights.iter()) {
                    *scores.entry(doc_id).or_insert(0.0) += qw * w;
                }
            }
        }
        Ok(collect_top_k(scores, top_k, &mut filter))
    }
}

fn collect_top_k<F: FnMut(u64) -> bool>(
    scores: HashMap<u64, f32>,
    top_k: usize,
    filter: &mut F,
) -> Vec<(u64, f32)> {
    let mut ranked: Vec<ScoredDoc> = scores
        .into_iter()
        .filter(|(doc_id, _)| filter(*doc_id))
        .map(|(doc_id, score)| ScoredDoc { score, doc_id })
        .collect();
    ranked.sort_by(|a, b| b.cmp(a));
    ranked.truncate(top_k);
    ranked.into_iter().map(|s| (s.doc_id, s.score)).collect()
}

fn run_wand<F: FnMut(u64) -> bool>(
    mut cursors: Vec<PostingCursor<'_>>,
    top_k: usize,
    mode: ScoreMode<'_>,
    mut filter: F,
) -> (Vec<(u64, f32)>, SearchStats) {
    let mut stats = SearchStats::default();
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
                    cur.advance_to(jump_target, &mut stats);
                }
                continue;
            }
        }

        if cursors[0].doc_id < pivot_doc {
            for cur in &mut cursors[..p] {
                cur.advance_to(pivot_doc, &mut stats);
            }
            continue;
        }

        if filter(pivot_doc) {
            let mut doc_score = 0.0f32;
            for cur in &cursors[..=p] {
                stats.postings_visited += 1;
                doc_score += cur.current_score(mode);
            }
            stats.docs_scored += 1;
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
    (
        out.into_iter().map(|s| (s.doc_id, s.score)).collect(),
        stats,
    )
}
