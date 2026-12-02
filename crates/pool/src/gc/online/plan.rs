//! Phase 1 online candidate segment selection and Phase 3 reachability verification.

use crate::gc::{
    for_each_native_locator,
    mark::{self, MarkRead, OnlineMarks},
    trace::{max_pinned_generation, segment_relocation_stats},
};
use model::Result;
use std::collections::BTreeMap;
use volume::{SegmentRef, Snapshot, tree::Tree};

#[derive(Clone, Copy, Debug)]
pub(super) struct CandidateSegment {
    pub(super) segment: SegmentRef,
    live_bytes: u64,
    total_bytes: u64,
}

impl CandidateSegment {
    fn live_ratio_key(&self) -> (u128, SegmentRef) {
        // Order by exact rational `live / total` ascending (most garbage first), tie-breaking by SegmentRef.
        let scaled = if self.total_bytes == 0 {
            u128::MAX
        } else {
            (u128::from(self.live_bytes) * 1_000_000) / u128::from(self.total_bytes)
        };
        (scaled, self.segment)
    }
}

pub(super) struct CandidateSelectRequest<'a> {
    pub(super) g_mark: u64,
    pub(super) active_cursors: &'a [SegmentRef],
    pub(super) threshold_pct: u8,
    pub(super) has_block_pins: bool,
    pub(super) limit: usize,
    pub(super) check: &'a dyn Fn() -> Result<()>,
}

/// Select up to `limit` closed payload segments strictly below `threshold_pct` live ratio,
/// ranked lowest live ratio first in bounded `O(limit)` memory.
pub(super) fn select_candidates(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    req: CandidateSelectRequest<'_>,
) -> Result<Vec<CandidateSegment>> {
    let CandidateSelectRequest {
        g_mark,
        active_cursors,
        threshold_pct,
        has_block_pins,
        limit,
        check,
    } = req;
    if threshold_pct == 0 || limit == 0 {
        return Ok(Vec::new());
    }
    let max_pin = max_pinned_generation(source)?;
    let mut best: BTreeMap<SegmentRef, CandidateSegment> = BTreeMap::new();
    for_each_native_locator(source, 256, check, |dataset, handle, loc| {
        if volume::journal::is_segment_address(loc.address) {
            return Ok(());
        }
        let seg = SegmentRef::from_address(loc.address);
        // Conservatively retain segments >= G_mark, active write cursors, and live B+Tree pages.
        if seg.generation >= g_mark
            || active_cursors
                .iter()
                .any(|c| c.device == seg.device && c.segment == seg.segment)
            || best.contains_key(&seg)
            || marks.get_mark(&mark::tree_segment(loc.address))?.is_some()
        {
            return Ok(());
        }
        let require_live = marks.get_mark(&mark::chunk(dataset, handle))?.is_some();
        let Some((live_bytes, total_bytes)) = segment_relocation_stats(
            marks,
            loc.address,
            threshold_pct,
            max_pin,
            has_block_pins,
            require_live,
        )?
        else {
            return Ok(());
        };
        let candidate = CandidateSegment {
            segment: seg,
            live_bytes,
            total_bytes,
        };
        if best.len() < limit {
            best.insert(seg, candidate);
        } else if let Some((&worst_seg, worst)) =
            best.iter().max_by_key(|(_, entry)| entry.live_ratio_key())
            && candidate.live_ratio_key() < worst.live_ratio_key()
        {
            best.remove(&worst_seg);
            best.insert(seg, candidate);
        }
        Ok(())
    })?;
    let mut ranked: Vec<CandidateSegment> = best.into_values().collect();
    ranked.sort_by_key(CandidateSegment::live_ratio_key);
    Ok(ranked)
}

/// Verify remaining closed segments against a fresh snapshot before Phase 3 retirement.
pub(super) fn find_unreachable_segments(
    snap_verify: &Snapshot,
    closed: Vec<SegmentRef>,
    verify_cursors: &[SegmentRef],
    check: &dyn Fn() -> Result<()>,
) -> Result<(Vec<SegmentRef>, u64)> {
    if closed.is_empty() {
        return Ok((Vec::new(), verify_cursors.len() as u64));
    }
    let mut live_flags = vec![false; closed.len()];
    if let Some(max_branch_pin) = max_pinned_generation(snap_verify)? {
        for (idx, seg) in closed.iter().enumerate() {
            if seg.generation <= max_branch_pin {
                live_flags[idx] = true;
            }
        }
    }
    Tree::new(snap_verify.root()).visit_pages(snap_verify, &mut |addr| {
        check()?;
        if let Ok(idx) = closed.binary_search(&SegmentRef::from_address(addr)) {
            live_flags[idx] = true;
        }
        Ok(())
    })?;
    crate::gc::visit_group_payloads_checked(
        snap_verify,
        snap_verify.root(),
        check,
        &mut |addr, _| {
            if !volume::journal::is_segment_address(addr)
                && let Ok(idx) = closed.binary_search(&SegmentRef::from_address(addr))
            {
                live_flags[idx] = true;
            }
            Ok(())
        },
    )?;
    let mut unreachable = Vec::new();
    let mut retained = verify_cursors.len() as u64;
    for (seg, is_live) in closed.into_iter().zip(live_flags) {
        if is_live {
            retained = retained.saturating_add(1);
        } else {
            unreachable.push(seg);
        }
    }
    Ok((unreachable, retained))
}
