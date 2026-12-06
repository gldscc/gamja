#![forbid(unsafe_code)]
//! Online/offline GC root marking and generation pin inspection for active COW branches.

use super::keys as pool_keys;
use crate::{
    SCAN_PAGE,
    blob::{format as blob_format, keys as blob_keys},
    roots::{RootReason, RootReference},
};
use branch::keys::{self, OverlayEntry, OverlayHistoryEntry};
use model::Result;
use volume::{Snapshot, extent::ExtentRef};

/// Return the highest `base_generation` pinned by any active branch (`\x82branch_pin/`).
///
/// Uses `PrefixFilter::may_contain_prefix` for an `O(1)` 0-page-read fast path when no branches exist.
pub fn max_active_pin_generation(source: &Snapshot) -> Result<Option<u64>> {
    if !source.may_contain_prefix(keys::PIN) {
        return Ok(None);
    }
    let mut max_gen: Option<u64> = None;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = source.scan_prefix(keys::PIN, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, _) in &page.entries {
            if !key.starts_with(keys::PIN) {
                return Ok(max_gen);
            }
            let (gen_num, _) = keys::decode_branch_pin_key(key)?;
            max_gen = Some(max_gen.map_or(gen_num, |cur| cur.max(gen_num)));
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(max_gen)
}

/// Count active branch pin entries (`\x82branch_pin/`), `O(1)` when no branches exist.
pub fn active_pin_count(source: &Snapshot) -> Result<u64> {
    if !source.may_contain_prefix(keys::PIN) {
        return Ok(0);
    }
    let mut count = 0u64;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = source.scan_prefix(keys::PIN, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, _) in &page.entries {
            if !key.starts_with(keys::PIN) {
                return Ok(count);
            }
            keys::decode_branch_pin_key(key)?;
            count = count.saturating_add(1);
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(count)
}

/// Count branch overlay entries (`\x82br/`), `O(1)` when no overlays exist.
pub fn overlay_entry_count(source: &Snapshot) -> Result<u64> {
    if !source.may_contain_prefix(keys::OVERLAY) {
        return Ok(0);
    }
    let mut count = 0u64;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = source.scan_prefix(keys::OVERLAY, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, _) in &page.entries {
            if !key.starts_with(keys::OVERLAY) {
                return Ok(count);
            }
            count = count.saturating_add(1);
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(count)
}

/// Emit every `PreparedReceipt` referenced by active branch overlays (`\x82br/`) and every
/// pinned base-generation receipt retained by active branch pins (`\x82branch_pin/`).
pub fn visit_branch_live_receipts(
    source: &Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    // 1. Mark all receipts referenced inside `\x82br/<branch_id>\0*` overlays.
    visit_overlay_receipts(source, keys::OVERLAY, emit)?;

    // 2. If active branch pins exist, protect `\x82branch_hist/` receipts and base-gen stages.
    let Some(max_pin) = max_active_pin_generation(source)? else {
        return Ok(());
    };
    visit_overlay_receipts(source, keys::HIST, emit)?;
    visit_overlay_receipts(source, keys::OHIST, emit)?;
    visit_pinned_base_stages(source, max_pin, emit)?;
    Ok(())
}

/// Emit every physical [`ExtentRef`] stored inside active branch overlays (`\x82br/`) and
/// parent-overlay pre-images (`\x82branch_ohist/`).
pub fn visit_branch_live_extents(
    source: &Snapshot,
    emit: &mut dyn FnMut(ExtentRef) -> Result<()>,
) -> Result<()> {
    for prefix in [keys::OVERLAY, keys::OHIST] {
        if !source.may_contain_prefix(prefix) {
            continue;
        }
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = source.scan_prefix(prefix, cursor.as_deref(), SCAN_PAGE)?;
            if page.entries.is_empty() {
                break;
            }
            for (key, value) in &page.entries {
                if !key.starts_with(prefix) {
                    break;
                }
                let user_key = if prefix == keys::OVERLAY {
                    keys::decode_branch_overlay_key(key)?.1
                } else {
                    keys::decode_branch_ohist_key(key)?.1
                };
                if user_key.starts_with(volume::extent::EXTENT_REF_PREFIX)
                    && let OverlayHistoryEntry::Live(bytes) =
                        keys::decode_overlay_history_value(value)?
                {
                    emit(ExtentRef::decode(bytes)?)?;
                }
            }
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }
    }
    Ok(())
}

/// Emit any checkpointed block journal segment addresses inside `\x82br/` overlays.
pub fn visit_branch_block_references(
    source: &Snapshot,
    emit: &mut dyn FnMut(volume::Address) -> Result<()>,
) -> Result<()> {
    if !source.may_contain_prefix(keys::OVERLAY) {
        return Ok(());
    }
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = source.scan_prefix(keys::OVERLAY, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, value) in &page.entries {
            if !key.starts_with(keys::OVERLAY) {
                return Ok(());
            }
            let (_, user_key) = keys::decode_branch_overlay_key(key)?;
            if let OverlayEntry::Live(bytes) = keys::decode_overlay_value(value)?
                && let Some(addr) = crate::block::approval::checkpointed_reference(user_key, bytes)?
            {
                emit(addr)?;
            }
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(())
}

fn visit_overlay_receipts(
    source: &Snapshot,
    prefix: &[u8],
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    if !source.may_contain_prefix(prefix) {
        return Ok(());
    }
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = source.scan_prefix(prefix, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, value) in &page.entries {
            if !key.starts_with(prefix) {
                return Ok(());
            }
            if let OverlayHistoryEntry::Live(payload) = keys::decode_overlay_history_value(value)?
                && let Some((receipt, _)) = pool_keys::decode_receipt_payload(payload)?
            {
                emit(RootReference {
                    receipt,
                    reason: RootReason::Live,
                })?;
            }
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(())
}

pub(crate) fn visit_pinned_base_stages(
    source: &Snapshot,
    max_pin_gen: u64,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    let stage_prefix = blob_keys::kind_prefix(blob_keys::STAGE);
    if !source.may_contain_prefix(&stage_prefix) {
        return Ok(());
    }
    let mut rows = source.try_clone()?.export(Some(&stage_prefix))?;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&stage_prefix) {
            break;
        }
        let (dataset, op) = blob_keys::decode_stage(row.key())?;
        let stage = blob_format::Stage::decode(row.value())?;
        if stage.kind != blob_format::StageKind::Committed {
            continue;
        }
        if crate::blob::gc::retired(source, dataset, op)?.is_some() {
            continue;
        }
        if stage_pinned_at_or_before(source, dataset, op, &stage, max_pin_gen)? {
            emit(RootReference {
                receipt: stage.receipt(dataset, op)?,
                reason: RootReason::Live,
            })?;
        }
    }
    Ok(())
}

fn stage_pinned_at_or_before(
    source: &Snapshot,
    dataset: model::DatasetId,
    op: model::OperationId,
    stage: &blob_format::Stage,
    max_pin_gen: u64,
) -> Result<bool> {
    if stage.logical == 0 {
        return Ok(false);
    }
    let body = stage.manifest_id(op);
    let first_manifest_key = blob_keys::manifest(dataset, body, 0);
    let Some(block_bytes) = source.get(&first_manifest_key)? else {
        return Ok(false);
    };
    let block = blob_format::Block::decode(&block_bytes)?;
    if block.count == 0 {
        return Ok(false);
    }
    let handle = block.entries[0].handle;
    let Some(loc_bytes) = source.get(&blob_keys::locator(dataset, handle))? else {
        return Ok(false);
    };
    let loc = blob_format::Locator::decode(dataset, handle, &loc_bytes)?;
    Ok(loc.address.generation <= max_pin_gen)
}
