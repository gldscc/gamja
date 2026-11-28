#![forbid(unsafe_code)]
//! Online/offline GC root protection for active cross-protocol zero-copy projections.

use super::keys;
use crate::roots::{RootReason, RootReference};
use model::Result;
use std::collections::HashSet;
use volume::Snapshot;

const SCAN_PAGE: usize = volume::tree::MAX_SCAN;

/// Emit every `PreparedReceipt` referenced by active mounted projections (`\x82proj_inode/`).
///
/// Uses `PrefixFilter::may_contain_prefix` for an `O(1)` 0-page-read fast path when no
/// projections are mounted. Overlay write receipts inside `\x82br/` are covered separately by
/// [`crate::branch::visit_branch_live_receipts`].
pub fn visit_projection_live_receipts(
    source: &Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    if !source.may_contain_prefix(keys::PROJ_INODE_PREFIX) {
        return Ok(());
    }
    let mut seen_ops: HashSet<(u64, u128)> = HashSet::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = source.scan_prefix(keys::PROJ_INODE_PREFIX, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, value) in &page.entries {
            if !key.starts_with(keys::PROJ_INODE_PREFIX) {
                return Ok(());
            }
            if !keys::is_inode_record_key(key) {
                continue;
            }
            let inode = keys::decode_inode(value)?;
            for span in &inode.spans {
                let (receipt, _) = span.decode_receipt()?;
                if seen_ops.insert((receipt.dataset_id.0, receipt.operation_id.0)) {
                    emit(RootReference {
                        receipt,
                        reason: RootReason::Live,
                    })?;
                }
            }
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(())
}
