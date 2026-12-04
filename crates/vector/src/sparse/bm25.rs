//! BM25 scoring primitives and 128-doc block-partitioned inverted posting lists.

#![forbid(unsafe_code)]

use model::IntHashMap;

use crate::{Error, Result};

/// Fixed maximum posting count per Block-Max WAND block.
pub const BLOCK_SIZE: usize = 128;

/// Small multiplicative slack (`1 + 1e-5`) ensuring floating-point rounding never
/// causes Block-Max WAND to falsely prune a boundary candidate.
pub(crate) const BOUND_EPSILON: f32 = 1.000_01;

/// Okapi BM25 tuning parameters (`k1`, `b`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bm25Params {
    pub k1: f32,
    pub b: f32,
}

impl Default for Bm25Params {
    fn default() -> Self {
        Self { k1: 1.2, b: 0.75 }
    }
}

impl Bm25Params {
    /// Constructs [`Bm25Params`] from milli-unit integers (`k1_millis / 1000`, `b_millis / 1000`).
    pub fn from_millis(k1_millis: u16, b_millis: u16) -> Result<Self> {
        let params = Self {
            k1: k1_millis as f32 / 1000.0,
            b: b_millis as f32 / 1000.0,
        };
        params.validate()?;
        Ok(params)
    }

    /// Validates parameter bounds fail-closed (`k1 >= 0`, `0 <= b <= 1`).
    pub fn validate(&self) -> Result<()> {
        if !self.k1.is_finite() || self.k1 < 0.0 {
            return Err(Error::InvalidArgument(
                "BM25 k1 must be finite and >= 0".into(),
            ));
        }
        if !self.b.is_finite() || !(0.0..=1.0).contains(&self.b) {
            return Err(Error::InvalidArgument("BM25 b must be in 0.0..=1.0".into()));
        }
        Ok(())
    }
}

/// Computes non-negative Lucene/Robertson-Sparck Jones BM25 IDF:
/// `ln(1 + (N - df + 0.5) / (df + 0.5))`.
#[inline]
pub fn bm25_idf(df: u64, num_docs: u64) -> f32 {
    if num_docs == 0 || df == 0 {
        return 0.0;
    }
    let n = num_docs as f64;
    let d = (df.min(num_docs)) as f64;
    (1.0 + (n - d + 0.5) / (d + 0.5)).ln().max(0.0) as f32
}

/// Computes the normalized BM25 TF component (without IDF or query term weight).
#[inline]
pub fn bm25_tf(tf: f32, doc_len: f32, avg_doc_len: f32, params: Bm25Params) -> f32 {
    if tf <= 0.0 {
        return 0.0;
    }
    let avg = avg_doc_len.max(1e-6);
    let dl = doc_len.max(0.0);
    let norm = 1.0 - params.b + params.b * (dl / avg);
    let denom = tf + params.k1 * norm;
    if denom <= 0.0 {
        return 0.0;
    }
    (tf * (params.k1 + 1.0)) / denom
}

/// Contiguous 128-doc block inside a sparse inverted posting list.
#[derive(Debug, Clone, PartialEq)]
pub struct PostingBlock {
    pub max_doc_id: u64,
    pub block_max_score: f32,
    pub built_avg_dl: f32,
    pub max_tf: f32,
    pub min_doc_len: u32,
    pub doc_ids: Vec<u64>,
    pub weights: Vec<f32>,
}

impl PostingBlock {
    pub(crate) fn new() -> Self {
        Self {
            max_doc_id: 0,
            block_max_score: 0.0,
            built_avg_dl: 0.0,
            max_tf: 0.0,
            min_doc_len: u32::MAX,
            doc_ids: Vec::new(),
            weights: Vec::new(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.doc_ids.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.doc_ids.is_empty()
    }

    /// Recomputes `max_doc_id`, `max_tf`, `min_doc_len`, and `block_max_score` over this block.
    pub(crate) fn refresh_metadata(
        &mut self,
        doc_lens: &IntHashMap<u64, u32>,
        avg_dl: f32,
        params: Bm25Params,
    ) {
        if self.doc_ids.is_empty() {
            self.max_doc_id = 0;
            self.block_max_score = 0.0;
            self.built_avg_dl = 0.0;
            self.max_tf = 0.0;
            self.min_doc_len = u32::MAX;
            return;
        }
        self.max_doc_id = self.doc_ids[self.doc_ids.len() - 1];
        let mut max_tf = 0.0f32;
        let mut min_dl = u32::MAX;
        let mut max_bm25 = 0.0f32;
        for (&doc_id, &w) in self.doc_ids.iter().zip(self.weights.iter()) {
            max_tf = max_tf.max(w);
            let dl = doc_lens.get(&doc_id).copied().unwrap_or(1);
            min_dl = min_dl.min(dl);
            max_bm25 = max_bm25.max(bm25_tf(w, dl as f32, avg_dl, params));
        }
        self.max_tf = max_tf;
        self.min_doc_len = min_dl;
        self.built_avg_dl = avg_dl;
        self.block_max_score = max_bm25;
    }

    /// Returns a guaranteed upper bound on `bm25_tf` for all documents in this block
    /// under `current_avg_dl`.
    #[inline]
    pub fn bm25_upper_bound(&self, current_avg_dl: f32, params: Bm25Params) -> f32 {
        let raw = if self.built_avg_dl > 0.0 && current_avg_dl <= self.built_avg_dl {
            self.block_max_score
        } else {
            bm25_tf(self.max_tf, self.min_doc_len as f32, current_avg_dl, params)
        };
        raw * BOUND_EPSILON
    }

    /// Returns a guaranteed upper bound on posting weight for inner-product scoring.
    #[inline]
    pub fn dot_upper_bound(&self) -> f32 {
        self.max_tf * BOUND_EPSILON
    }
}

/// Inverted posting list partitioned into blocks of up to [`BLOCK_SIZE`] (128) documents.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PostingList {
    pub blocks: Vec<PostingBlock>,
    pub doc_freq: u64,
}

impl PostingList {
    pub fn new() -> Self {
        Self::default()
    }

    /// Total number of postings stored across all blocks.
    pub fn total_postings(&self) -> usize {
        self.blocks.iter().map(PostingBlock::len).sum()
    }

    pub(crate) fn insert_or_update(
        &mut self,
        doc_id: u64,
        weight: f32,
        doc_lens: &IntHashMap<u64, u32>,
        avg_dl: f32,
        params: Bm25Params,
    ) {
        if self.blocks.is_empty() {
            let mut blk = PostingBlock::new();
            blk.doc_ids.push(doc_id);
            blk.weights.push(weight);
            blk.refresh_metadata(doc_lens, avg_dl, params);
            self.blocks.push(blk);
            self.doc_freq = 1;
            return;
        }

        let last_idx = self.blocks.len() - 1;
        if doc_id > self.blocks[last_idx].max_doc_id {
            if self.blocks[last_idx].len() < BLOCK_SIZE {
                let blk = &mut self.blocks[last_idx];
                blk.doc_ids.push(doc_id);
                blk.weights.push(weight);
                blk.refresh_metadata(doc_lens, avg_dl, params);
            } else {
                let mut blk = PostingBlock::new();
                blk.doc_ids.push(doc_id);
                blk.weights.push(weight);
                blk.refresh_metadata(doc_lens, avg_dl, params);
                self.blocks.push(blk);
            }
            self.doc_freq = self.doc_freq.saturating_add(1);
            return;
        }

        let b_idx = self
            .blocks
            .partition_point(|b| b.max_doc_id < doc_id)
            .min(last_idx);
        let blk = &mut self.blocks[b_idx];
        match blk.doc_ids.binary_search(&doc_id) {
            Ok(pos) => {
                blk.weights[pos] = weight;
                blk.refresh_metadata(doc_lens, avg_dl, params);
            }
            Err(pos) => {
                blk.doc_ids.insert(pos, doc_id);
                blk.weights.insert(pos, weight);
                self.doc_freq = self.doc_freq.saturating_add(1);
                if blk.len() > BLOCK_SIZE {
                    let mid = blk.len() / 2;
                    let right_ids = blk.doc_ids.split_off(mid);
                    let right_ws = blk.weights.split_off(mid);
                    blk.refresh_metadata(doc_lens, avg_dl, params);

                    let mut right = PostingBlock::new();
                    right.doc_ids = right_ids;
                    right.weights = right_ws;
                    right.refresh_metadata(doc_lens, avg_dl, params);
                    self.blocks.insert(b_idx + 1, right);
                } else {
                    blk.refresh_metadata(doc_lens, avg_dl, params);
                }
            }
        }
    }

    pub(crate) fn remove_doc(
        &mut self,
        doc_id: u64,
        doc_lens: &IntHashMap<u64, u32>,
        avg_dl: f32,
        params: Bm25Params,
    ) -> bool {
        let b_idx = self.blocks.partition_point(|b| b.max_doc_id < doc_id);
        if b_idx >= self.blocks.len() {
            return false;
        }
        let Ok(pos) = self.blocks[b_idx].doc_ids.binary_search(&doc_id) else {
            return false;
        };
        self.blocks[b_idx].doc_ids.remove(pos);
        self.blocks[b_idx].weights.remove(pos);
        self.doc_freq = self.doc_freq.saturating_sub(1);
        if self.blocks[b_idx].is_empty() {
            self.blocks.remove(b_idx);
        } else {
            self.blocks[b_idx].refresh_metadata(doc_lens, avg_dl, params);
        }
        true
    }
}
