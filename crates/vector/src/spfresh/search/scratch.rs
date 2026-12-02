//! SPFresh search query parameters, hit records, and reusable per-worker scratch buffers.

#![forbid(unsafe_code)]

use std::{collections::BinaryHeap, sync::Arc};

use model::{IntHashMap, IntHashSet};

use super::super::{
    PostingListId, VectorRecordId,
    cascade::{ApproxCandidate, OrderedF32, RerankCandidate, ShortlistEntry},
    list::PostingList,
};
use crate::PreparedQuery;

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

/// Reusable query preparation and coarse centroid buffers.
#[derive(Debug, Default)]
pub(crate) struct QueryScratch {
    pub(crate) centroid_dists: Vec<(f32, PostingListId)>,
    pub(crate) seen_list_ids: IntHashSet<PostingListId>,
    pub(crate) prepared: PreparedQuery,
    pub(crate) temp_prepared: PreparedQuery,
    pub(crate) query_residual: Vec<f32>,
}

/// Reusable Stage 1 binary Hamming screening buffers.
#[derive(Debug, Default)]
pub(crate) struct Stage1Buffer {
    pub(crate) cos_table: Vec<f32>,
    pub(crate) upper_heap: BinaryHeap<OrderedF32>,
    pub(crate) candidates: Vec<(f32, usize)>,
    pub(crate) block_masks: Vec<u32>,
}

/// Reusable Stage 2 candidate deduplication and exact rerank buffers.
#[derive(Debug, Default)]
pub(crate) struct RerankBuffer {
    pub(crate) loaded_lists: IntHashMap<PostingListId, Arc<PostingList>>,
    pub(crate) dedup_map: IntHashMap<VectorRecordId, (u64, f32, PostingListId, usize)>,
    pub(crate) approx_heap: BinaryHeap<ApproxCandidate>,
    pub(crate) shortlist: Vec<ShortlistEntry>,
    pub(crate) rerank_heap: BinaryHeap<RerankCandidate>,
    pub(crate) rerank_targets: Vec<(PostingListId, usize, VectorRecordId)>,
    pub(crate) rerank_vecs: Vec<f32>,
    pub(crate) decode_scratch: Vec<f32>,
}

/// Reusable per-worker search buffers eliminating per-query heap churn.
#[derive(Debug, Default)]
pub struct SearchScratch {
    pub(crate) query: QueryScratch,
    pub(crate) stage1: Stage1Buffer,
    pub(crate) rerank: RerankBuffer,
    pub(crate) reserved_bytes: usize,
}

impl SearchScratch {
    /// Creates an empty [`SearchScratch`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Total byte capacity currently accounted for across reusable scratch buffers.
    pub fn reserved_bytes(&self) -> usize {
        self.query.centroid_dists.capacity() * std::mem::size_of::<(f32, PostingListId)>()
            + self.query.prepared.capacity_bytes()
            + self.query.query_residual.capacity() * 4
            + self.rerank.dedup_map.capacity()
                * std::mem::size_of::<(VectorRecordId, (u64, f32, PostingListId, usize))>()
            + self.rerank.approx_heap.capacity() * std::mem::size_of::<ApproxCandidate>()
            + self.rerank.rerank_heap.capacity() * std::mem::size_of::<RerankCandidate>()
            + self.rerank.rerank_targets.capacity()
                * std::mem::size_of::<(PostingListId, usize, VectorRecordId)>()
            + self.rerank.rerank_vecs.capacity() * 4
            + self.rerank.decode_scratch.capacity() * 4
    }
}
