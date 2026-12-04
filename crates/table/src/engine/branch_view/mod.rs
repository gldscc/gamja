//! Table-specific branch row decoding, `TableBranchContext` helpers, and transactional overlay writes.

mod tx;

pub(crate) use tx::{
    apply_branch_transition, decode_row_in_tx, get_key_in_tx, require_writable_branch,
};

use crate::{
    engine::codec::{
        ROW_TAG_CHUNKED, ROW_TAG_INLINE, ROW_TAG_OVERFLOW, decode_item_bytes, parse_overflow_ptr,
    },
    keys,
};
use branch::View;
use bytes::Bytes;
use contracts::{
    branch::{BranchSelector, MAIN_BRANCH},
    table::{Item, TableBranchContext, TableId},
};
use model::Error;
use model::Result;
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
    fn decode_row(&self, snap: &Snapshot, raw: &[u8]) -> Result<Item>;
}

impl TableBranchViewExt for View {
    fn decode_row(&self, snap: &Snapshot, raw: &[u8]) -> Result<Item> {
        decode_branch_row(
            &mut (self, snap),
            raw,
            |(_, snap), addr, buf| snap.read_bytes(addr, buf),
            |(view, snap), ckey| view.get_key(snap, ckey),
        )
    }
}

pub(super) fn branch_blob_chunk_key(
    table_id: TableId,
    key_hash: &[u8; 32],
    idx: u32,
) -> Result<Vec<u8>> {
    let mut out = keys::table_prefix(table_id)?;
    out.extend_from_slice(b"/blob/");
    out.extend_from_slice(key_hash);
    out.push(b'/');
    out.extend_from_slice(&idx.to_be_bytes());
    Ok(out)
}

pub(super) fn decode_branch_row<C: ?Sized>(
    ctx: &mut C,
    raw: &[u8],
    read_overflow: impl FnOnce(&mut C, volume::Address, &mut [u8]) -> Result<()>,
    mut get_chunk: impl FnMut(&mut C, &[u8]) -> Result<Option<Bytes>>,
) -> Result<Item> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| Error::corruption("empty stored branch row"))?;
    match tag {
        ROW_TAG_INLINE => decode_item_bytes(rest),
        ROW_TAG_OVERFLOW => {
            let (addr, len) = parse_overflow_ptr(rest)?;
            let mut buf = vec![0u8; len];
            read_overflow(ctx, addr, &mut buf)?;
            decode_item_bytes(&buf)
        }
        ROW_TAG_CHUNKED => decode_chunked_branch_row(ctx, rest, &mut get_chunk),
        _ => Err(Error::corruption("unknown stored branch row tag")),
    }
}

fn decode_chunked_branch_row<C: ?Sized>(
    ctx: &mut C,
    rest: &[u8],
    get_chunk: &mut impl FnMut(&mut C, &[u8]) -> Result<Option<Bytes>>,
) -> Result<Item> {
    if rest.len() < 48 {
        return Err(Error::corruption("invalid chunked branch row pointer"));
    }
    let table_id = TableId(model::binary::read_u64_be(&rest[..8])?);
    let total_len = model::binary::read_u32_be(&rest[8..12])? as usize;
    let chunk_count = model::binary::read_u32_be(&rest[12..16])?;
    let mut key_hash = [0u8; 32];
    key_hash.copy_from_slice(&rest[16..48]);
    let mut buf = Vec::with_capacity(total_len);
    for idx in 0..chunk_count {
        let ckey = branch_blob_chunk_key(table_id, &key_hash, idx)?;
        let chunk =
            get_chunk(ctx, &ckey)?.ok_or_else(|| Error::corruption("missing branch blob chunk"))?;
        buf.extend_from_slice(&chunk);
    }
    if buf.len() != total_len {
        return Err(Error::corruption("branch chunked row length mismatch"));
    }
    decode_item_bytes(&buf)
}

#[cfg(test)]
mod tests;
