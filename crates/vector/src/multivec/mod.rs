//! Multi-Vector & ColBERT late-interaction `MaxSim` index supporting both lossless
//! `ExactF32` token matrices and SIMD FastScan32-accelerated `RaBitQ4` tokens.

#![forbid(unsafe_code)]

pub mod maxsim;

use std::{
    cmp::{Ordering, Reverse},
    collections::{BinaryHeap, HashMap, HashSet},
};

pub use maxsim::{MultiVectorCompression, MultiVectorDoc, max_sim_exact, max_sim_metric_exact};

use crate::{
    DistanceMetric, Error, PreparedQuery, Quantizer, RaBitQ4Quantizer, Result, fwht::FwhtRotator,
};

#[derive(Debug, Clone, Copy)]
struct RankedDoc {
    score: f32,
    doc_id: u64,
}

impl PartialEq for RankedDoc {
    fn eq(&self, other: &Self) -> bool {
        self.score.to_bits() == other.score.to_bits() && self.doc_id == other.doc_id
    }
}

impl Eq for RankedDoc {}

impl Ord for RankedDoc {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| other.doc_id.cmp(&self.doc_id))
    }
}

impl PartialOrd for RankedDoc {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Multi-Vector ColBERT index supporting `ExactF32` and `RaBitQ4` token compression.
#[derive(Debug, Clone)]
pub struct MultiVectorIndex {
    dim: usize,
    compression: MultiVectorCompression,
    metric: DistanceMetric,
    rabitq4: Option<RaBitQ4Quantizer>,
    docs: HashMap<u64, MultiVectorDoc>,
}

impl MultiVectorIndex {
    /// Creates an empty [`MultiVectorIndex`] using inner-product (`Dot`) `MaxSim` similarity.
    pub fn new(dim: usize, compression: MultiVectorCompression) -> Result<Self> {
        Self::with_metric(dim, compression, DistanceMetric::Dot)
    }

    /// Creates an empty [`MultiVectorIndex`] with an explicit [`DistanceMetric`].
    pub fn with_metric(
        dim: usize,
        compression: MultiVectorCompression,
        metric: DistanceMetric,
    ) -> Result<Self> {
        Self::with_rotation_seed(dim, compression, metric, FwhtRotator::default_seed())
    }

    /// Creates an empty [`MultiVectorIndex`] with explicit [`DistanceMetric`] and FWHT seed.
    pub fn with_rotation_seed(
        dim: usize,
        compression: MultiVectorCompression,
        metric: DistanceMetric,
        rotation_seed: u64,
    ) -> Result<Self> {
        if dim == 0 {
            return Err(Error::InvalidArgument(
                "multi-vector dimension must be >= 1",
            ));
        }
        let rabitq4 = match compression {
            MultiVectorCompression::ExactF32 => None,
            MultiVectorCompression::RaBitQ4 => {
                Some(RaBitQ4Quantizer::with_seed(dim, rotation_seed))
            }
        };
        Ok(Self {
            dim,
            compression,
            metric,
            rabitq4,
            docs: HashMap::new(),
        })
    }

    /// Configured token embedding dimension.
    #[inline]
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// Configured compression mode.
    #[inline]
    pub fn compression(&self) -> MultiVectorCompression {
        self.compression
    }

    /// Configured similarity metric.
    #[inline]
    pub fn metric(&self) -> DistanceMetric {
        self.metric
    }

    /// Number of indexed documents.
    #[inline]
    pub fn len(&self) -> usize {
        self.docs.len()
    }

    /// Returns `true` if no documents are indexed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.docs.is_empty()
    }

    /// Retrieves a stored [`MultiVectorDoc`] by `doc_id`.
    pub fn get(&self, doc_id: u64) -> Option<&MultiVectorDoc> {
        self.docs.get(&doc_id)
    }

    /// Inserts or replaces `doc_id` with its token embedding matrix.
    pub fn upsert_doc(&mut self, doc_id: u64, tokens: &[&[f32]]) -> Result<()> {
        let doc = match &self.rabitq4 {
            None => MultiVectorDoc::from_f32_tokens(self.dim, tokens)?,
            Some(rq) => MultiVectorDoc::from_rabitq4_tokens(rq, tokens)?,
        };
        self.docs.insert(doc_id, doc);
        Ok(())
    }

    /// Convenience wrapper for `&[Vec<f32>]` token matrices.
    pub fn upsert_doc_vecs(&mut self, doc_id: u64, tokens: &[Vec<f32>]) -> Result<()> {
        let refs: Vec<&[f32]> = tokens.iter().map(Vec::as_slice).collect();
        self.upsert_doc(doc_id, &refs)
    }

    /// Removes `doc_id` from the index, returning `true` if present.
    pub fn remove_doc(&mut self, doc_id: u64) -> bool {
        self.docs.remove(&doc_id).is_some()
    }

    /// Searches for the Top-K documents maximizing `MaxSim`, optionally restricted to `allowed_docs`.
    pub fn search(
        &self,
        query_tokens: &[&[f32]],
        top_k: usize,
        allowed_docs: Option<&HashSet<u64>>,
    ) -> Result<Vec<(u64, f32)>> {
        match allowed_docs {
            Some(allow) => self.search_with_set(query_tokens, top_k, allow),
            None => self.search_filtered(query_tokens, top_k, |_| true),
        }
    }

    /// Searches for the Top-K documents maximizing `MaxSim` passing predicate `allow_doc`.
    pub fn search_filtered<F: FnMut(u64) -> bool>(
        &self,
        query_tokens: &[&[f32]],
        top_k: usize,
        mut allow_doc: F,
    ) -> Result<Vec<(u64, f32)>> {
        let prepared = self.validate_and_prepare_query(query_tokens)?;
        if top_k == 0 || query_tokens.is_empty() || self.docs.is_empty() {
            return Ok(Vec::new());
        }
        let mut heap: BinaryHeap<Reverse<RankedDoc>> = BinaryHeap::with_capacity(top_k);
        for (&doc_id, doc) in &self.docs {
            if !allow_doc(doc_id) {
                continue;
            }
            let score = self.score_doc(doc, query_tokens, prepared.as_deref())?;
            push_top_k(&mut heap, top_k, RankedDoc { score, doc_id });
        }
        Ok(drain_sorted(heap))
    }

    fn search_with_set(
        &self,
        query_tokens: &[&[f32]],
        top_k: usize,
        allowed: &HashSet<u64>,
    ) -> Result<Vec<(u64, f32)>> {
        let prepared = self.validate_and_prepare_query(query_tokens)?;
        if top_k == 0 || query_tokens.is_empty() || self.docs.is_empty() || allowed.is_empty() {
            return Ok(Vec::new());
        }
        let mut heap: BinaryHeap<Reverse<RankedDoc>> = BinaryHeap::with_capacity(top_k);
        if allowed.len() < self.docs.len() {
            for &doc_id in allowed {
                if let Some(doc) = self.docs.get(&doc_id) {
                    let score = self.score_doc(doc, query_tokens, prepared.as_deref())?;
                    push_top_k(&mut heap, top_k, RankedDoc { score, doc_id });
                }
            }
        } else {
            for (&doc_id, doc) in &self.docs {
                if allowed.contains(&doc_id) {
                    let score = self.score_doc(doc, query_tokens, prepared.as_deref())?;
                    push_top_k(&mut heap, top_k, RankedDoc { score, doc_id });
                }
            }
        }
        Ok(drain_sorted(heap))
    }

    fn validate_and_prepare_query(
        &self,
        query_tokens: &[&[f32]],
    ) -> Result<Option<Vec<PreparedQuery>>> {
        for q in query_tokens {
            if q.len() != self.dim {
                return Err(Error::InvalidArgument("query token dimension mismatch"));
            }
            if q.iter().any(|v| !v.is_finite()) {
                return Err(Error::InvalidArgument(
                    "query token contains non-finite value",
                ));
            }
        }
        let Some(rq) = &self.rabitq4 else {
            return Ok(None);
        };
        let mut prepared = Vec::with_capacity(query_tokens.len());
        for q in query_tokens {
            prepared.push(rq.prepare_query(q)?);
        }
        Ok(Some(prepared))
    }

    fn score_doc(
        &self,
        doc: &MultiVectorDoc,
        query_tokens: &[&[f32]],
        prepared: Option<&[PreparedQuery]>,
    ) -> Result<f32> {
        match prepared {
            None => doc.score_exact(query_tokens, self.metric),
            Some(pq) => doc.score_rabitq4_prepared(pq, self.metric),
        }
    }
}

fn push_top_k(heap: &mut BinaryHeap<Reverse<RankedDoc>>, top_k: usize, cand: RankedDoc) {
    if heap.len() < top_k {
        heap.push(Reverse(cand));
    } else if let Some(Reverse(worst)) = heap.peek()
        && cand > *worst
    {
        heap.pop();
        heap.push(Reverse(cand));
    }
}

fn drain_sorted(heap: BinaryHeap<Reverse<RankedDoc>>) -> Vec<(u64, f32)> {
    let mut ranked: Vec<RankedDoc> = heap.into_iter().map(|r| r.0).collect();
    ranked.sort_by(|a, b| b.cmp(a));
    ranked.into_iter().map(|r| (r.doc_id, r.score)).collect()
}
