//! Phase 3 closed-segment reachability verification.

use crate::gc::trace::max_pinned_generation;
use model::Result;
use volume::{SegmentRef, Snapshot, tree::Tree};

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
