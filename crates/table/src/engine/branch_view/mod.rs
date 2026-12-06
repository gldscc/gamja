//! Table-specific branch row decoding, `TableBranchContext` helpers, and transactional overlay writes.

mod tx;

pub(crate) use tx::{apply_branch_transition, require_writable_branch};

use crate::engine::codec::{
    ROW_TAG_INLINE, ROW_TAG_OVERFLOW, ROW_TAG_SLAB, decode_item_bytes, parse_overflow_ptr,
};
use branch::View;
use contracts::{
    branch::{BranchSelector, MAIN_BRANCH},
    slab::{ExtentPtr, SlabPort},
    table::{Item, TableBranchContext},
};
use model::{Error, Result};
use volume::Snapshot;

/// Convert a [`TableBranchContext`] into a [`BranchSelector`].
pub fn selector_from_context(ctx: &TableBranchContext) -> BranchSelector {
    BranchSelector {
        branch_name: ctx.branch_name.clone(),
        as_of_ms: ctx.as_of_ms,
    }
}

/// Returns `true` when `ctx` targets the live `"main"` trunk (`0ns` fast path).
#[inline]
pub fn is_main_latest_context(ctx: Option<&TableBranchContext>) -> bool {
    ctx.is_none_or(|c| {
        c.as_of_ms.is_none()
            && c.branch_name
                .as_deref()
                .is_none_or(|name| name == MAIN_BRANCH)
    })
}

/// Table-specific row decoding extension for [`branch::View`].
pub(crate) trait TableBranchViewExt {
    fn decode_row(&self, snap: &Snapshot, slab: &dyn SlabPort, raw: &[u8]) -> Result<Item>;
}

impl TableBranchViewExt for View {
    fn decode_row(&self, snap: &Snapshot, slab: &dyn SlabPort, raw: &[u8]) -> Result<Item> {
        let (&tag, rest) = raw
            .split_first()
            .ok_or_else(|| Error::corruption("empty stored branch row"))?;
        match tag {
            ROW_TAG_INLINE => decode_item_bytes(rest),
            ROW_TAG_OVERFLOW => {
                let (addr, len) = parse_overflow_ptr(rest)?;
                let mut buf = vec![0u8; len];
                snap.read_bytes(addr, &mut buf)?;
                decode_item_bytes(&buf)
            }
            ROW_TAG_SLAB => {
                let ptr = ExtentPtr::decode(rest)?;
                let bytes = slab.get_extent(&ptr)?;
                decode_item_bytes(&bytes)
            }
            _ => Err(Error::corruption("unknown stored branch row tag")),
        }
    }
}

#[cfg(test)]
mod tests;
