//! Bounded Top-K SPFresh search with RaBitQ 1-bit -> 4-bit FastScan cascade,
//! version deduplication, and provable error-bound early-stopping rerank.

#![forbid(unsafe_code)]

mod exec;
mod parallel;
mod scratch;

use super::{CentroidDirectory, PostingListId};
use crate::{DistanceMetricExt, Error, Result};

#[cfg(test)]
pub(crate) use exec::search_spfresh_with_cascade_serial;
pub use exec::{
    SpfreshSearchCtx, search_spfresh, search_spfresh_cascade, search_spfresh_with_cascade,
    search_spfresh_with_rerank,
};
#[cfg(test)]
pub(crate) use scratch::bounded_rerank_buffer_lens;
pub use scratch::{
    MAX_RERANK_BUFFER_BYTES, MAX_RERANK_CANDIDATES, SearchHit, SearchParams, SearchScratch,
};
pub(crate) use scratch::{bounded_candidate_cap, prepare_rerank_buffers};

pub(crate) fn select_candidate_centroids(
    dir: &CentroidDirectory,
    query: &[f32],
    nprobe: usize,
    candidate_lists: Option<&[PostingListId]>,
    centroid_dists: &mut Vec<(f32, PostingListId)>,
    seen_list_ids: &mut model::IntHashSet<PostingListId>,
) -> Result<()> {
    match candidate_lists {
        None => {
            dir.top_nprobe(query, nprobe, centroid_dists);
            Ok(())
        }
        Some(lists) => {
            centroid_dists.clear();
            seen_list_ids.clear();
            if lists.is_empty() {
                return Ok(());
            }
            for &list_id in lists {
                if !seen_list_ids.insert(list_id) {
                    continue;
                }
                let entry = dir.entry(list_id).ok_or(Error::InvalidArgument(
                    "candidate posting list id not found in directory".into(),
                ))?;
                let d = dir.config.metric.distance(query, &entry.centroid);
                centroid_dists.push((d, list_id));
            }
            let probe = nprobe.min(centroid_dists.len());
            if probe < centroid_dists.len() {
                centroid_dists.select_nth_unstable_by(probe - 1, |a, b| {
                    a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
                });
                centroid_dists.truncate(probe);
            }
            centroid_dists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            Ok(())
        }
    }
}
