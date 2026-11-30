//! Bounded Top-K SPFresh search with RaBitQ 1-bit -> 4-bit FastScan cascade,
//! version deduplication, and provable error-bound early-stopping rerank.

#![forbid(unsafe_code)]

mod exec;
mod parallel;
mod scratch;

#[cfg(test)]
pub(crate) use exec::search_spfresh_with_cascade_serial;
pub(crate) use exec::select_candidate_centroids;
pub use exec::{
    SpfreshSearchCtx, search_spfresh, search_spfresh_cascade, search_spfresh_with_cascade,
    search_spfresh_with_rerank,
};
pub use scratch::{SearchHit, SearchParams, SearchScratch};
