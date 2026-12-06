//! Online slab compaction trigger hook for `OnlineGcEngine`.

use super::engine::OnlineGcEngine;
use crate::gc::{Stats, mark::OnlineMarks};
pub(crate) use model::BandwidthBucket as TokenBucket;
use model::Result;
use std::{collections::BTreeSet, time::Instant};
use volume::{SegmentRef, Snapshot};

#[derive(Default)]
pub(super) struct CompactStats {
    pub(super) gc: Stats,
    pub(super) skipped: u64,
}

pub(super) struct RelocateRequest<'a> {
    pub(super) candidate_set: &'a BTreeSet<SegmentRef>,
    pub(super) max_batch_bytes: usize,
    pub(super) deadline: Instant,
    pub(super) check: &'a dyn Fn() -> Result<()>,
}

pub(super) fn relocate_candidates(
    engine: &OnlineGcEngine,
    _snap_mark: &Snapshot,
    _marks: &mut OnlineMarks,
    _bucket: &mut TokenBucket,
    req: RelocateRequest<'_>,
) -> Result<CompactStats> {
    let _ = req.candidate_set;
    let _ = req.max_batch_bytes;
    let _ = req.deadline;
    (req.check)()?;
    if let Some(blob) = &engine.blob {
        let _ = blob.slab().compact_eligible_slabs()?;
    }
    Ok(CompactStats::default())
}
