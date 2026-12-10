#![forbid(unsafe_code)]
//! Online/offline GC root marking and generation pin inspection for active COW branches.

use super::keys as pool_keys;
use crate::{
    roots::{PinBounds, RootReason, RootReference, visit_pinned_stage_receipts},
    scan_prefix_paged,
};
use branch::keys::{self, OverlayEntry, OverlayHistoryEntry};
use model::Result;
use volume::Snapshot;

/// Return the highest `base_generation` pinned by any active branch (`\x82branch_pin/`).
///
/// Uses `PrefixFilter::may_contain_prefix` for an `O(1)` 0-page-read fast path when no branches exist.
pub fn max_active_pin_generation(source: &Snapshot) -> Result<Option<u64>> {
    let mut max_gen: Option<u64> = None;
    scan_prefix_paged(source, keys::PIN).visit(|key, _| {
        let (gen_num, _) = keys::decode_branch_pin_key(key)?;
        max_gen = Some(max_gen.map_or(gen_num, |cur| cur.max(gen_num)));
        Ok(())
    })?;
    Ok(max_gen)
}

/// Count active branch pin entries (`\x82branch_pin/`), `O(1)` when no branches exist.
pub fn active_pin_count(source: &Snapshot) -> Result<u64> {
    let mut count = 0u64;
    scan_prefix_paged(source, keys::PIN).visit(|key, _| {
        keys::decode_branch_pin_key(key)?;
        count = count.saturating_add(1);
        Ok(())
    })?;
    Ok(count)
}

/// Count branch overlay entries (`\x82br/`), `O(1)` when no overlays exist.
pub fn overlay_entry_count(source: &Snapshot) -> Result<u64> {
    let mut count = 0u64;
    scan_prefix_paged(source, keys::OVERLAY).visit(|_, _| {
        count = count.saturating_add(1);
        Ok(())
    })?;
    Ok(count)
}

/// Emit every `PreparedReceipt` referenced by active branch overlays (`\x82br/`) and every
/// pinned base-generation receipt retained by active branch pins (`\x82branch_pin/`).
pub fn visit_branch_live_receipts(
    source: &Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    let pins = PinBounds::branch(source)?;
    visit_branch_owned_receipts(source, pins.branch.is_some(), emit)?;
    visit_pinned_stage_receipts(source, pins, emit)
}

/// Emit receipts owned by branch keyspaces only: `\x82br/` overlays always, and
/// `\x82branch_hist/` / `\x82branch_ohist/` history while any branch pin is active.
///
/// Pinned committed base stages are classified by [`crate::roots::visit_pinned_committed_stages`].
pub(crate) fn visit_branch_owned_receipts(
    source: &Snapshot,
    pinned: bool,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    visit_overlay_receipts(source, keys::OVERLAY, emit)?;
    if pinned {
        visit_overlay_receipts(source, keys::HIST, emit)?;
        visit_overlay_receipts(source, keys::OHIST, emit)?;
    }
    Ok(())
}

/// Emit any checkpointed block journal segment addresses inside `\x82br/` overlays.
pub fn visit_branch_block_references(
    source: &Snapshot,
    emit: &mut dyn FnMut(volume::Address) -> Result<()>,
) -> Result<()> {
    scan_prefix_paged(source, keys::OVERLAY).visit(|key, value| {
        let (_, user_key) = keys::decode_branch_overlay_key(key)?;
        if let OverlayEntry::Live(bytes) = keys::decode_overlay_value(value)?
            && let Some(addr) = crate::block::approval::checkpointed_reference(user_key, bytes)?
        {
            emit(addr)?;
        }
        Ok(())
    })
}

fn visit_overlay_receipts(
    source: &Snapshot,
    prefix: &[u8],
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    scan_prefix_paged(source, prefix).visit(|_, value| {
        if let OverlayHistoryEntry::Live(payload) = keys::decode_overlay_history_value(value)?
            && let Some((receipt, _)) = pool_keys::decode_receipt_payload(payload)?
        {
            emit(RootReference {
                receipt,
                reason: RootReason::Live,
            })?;
        }
        Ok(())
    })
}
