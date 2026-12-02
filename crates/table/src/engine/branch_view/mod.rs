//! Core `\x82br/<id>\0` COW branch overlay & `\x82branch_hist/` time-travel resolution.

mod history_iter;
mod keys;
mod merge_iter;
mod tx;

#[cfg(test)]
pub(crate) use keys::encode_branch_ref;
pub(crate) use keys::{
    BRANCH_PIN_PREFIX, BRANCH_TS_PREFIX, OVERLAY_TOMBSTONE, branch_hist_key, branch_meta_key,
    branch_overlay_key, branch_ts_key, decode_branch_ref, decode_overlay_value,
    encode_live_overlay, resolve_as_of_snap,
};
pub use keys::{is_main_latest_context, is_main_latest_selector, selector_from_context};
pub(crate) use tx::{
    apply_branch_transition, decode_row_in_tx, get_key_in_tx, require_writable_branch,
};

use crate::engine::codec::{
    ROW_TAG_CHUNKED, ROW_TAG_INLINE, ROW_TAG_OVERFLOW, corrupt, decode_item_bytes,
    parse_overflow_ptr,
};
use bytes::Bytes;
use contracts::{
    branch::{AsOfPoint, BranchId, BranchSelector, BranchStatus},
    table::{Item, TableId},
};
use history_iter::HistoryRangeScanner;
use keys::{
    BRANCH_HIST_PREFIX, branch_blob_chunk_key, branch_hist_prefix, decode_overlay_value_owner,
};
use merge_iter::{BaseRangeScanner, MergeLayer, OverlayRangeScanner, ScanRange};
use model::{Error, Result};
use volume::Snapshot;

const MAX_BRANCH_DEPTH: usize = 16;

#[derive(Clone)]
pub(crate) struct ResolvedBranchView {
    pub chain: Vec<BranchId>,
    pub as_of_gen: u64,
}

impl ResolvedBranchView {
    pub(crate) fn open(snap: &Snapshot, selector: &BranchSelector) -> Result<Self> {
        selector.validate()?;
        let branch_id = selector.branch_id()?.unwrap_or_else(BranchId::main);
        if branch_id.is_main() {
            let as_of_gen = resolve_as_of_snap(snap, selector.as_of_point())?;
            return Ok(Self {
                chain: Vec::new(),
                as_of_gen,
            });
        }
        let mut chain = Vec::new();
        let mut cur = branch_id;
        let mut root_base_gen = snap.generation();
        for depth in 0..MAX_BRANCH_DEPTH {
            let raw = snap.get(&branch_meta_key(&cur))?.ok_or(Error::NotFound)?;
            let meta = decode_branch_ref(&raw)?;
            if meta.status == BranchStatus::Deleted {
                return Err(Error::NotFound);
            }
            if depth == 0 {
                root_base_gen = meta.base_generation;
            }
            chain.push(meta.branch_id);
            match meta.parent_branch {
                Some(parent) if !parent.is_main() => cur = parent,
                _ => break,
            }
            if depth + 1 == MAX_BRANCH_DEPTH {
                return Err(Error::InvalidArgument(
                    "branch parent chain exceeds maximum nesting depth",
                ));
            }
        }
        let as_of_gen = match selector.as_of_ms {
            Some(ts) => resolve_as_of_snap(snap, AsOfPoint::TimestampMs(ts))?,
            None => root_base_gen,
        };
        Ok(Self { chain, as_of_gen })
    }

    pub(crate) fn get_key(&self, snap: &Snapshot, user_key: &[u8]) -> Result<Option<Bytes>> {
        for bid in &self.chain {
            let okey = branch_overlay_key(bid, user_key)?;
            if let Some(raw) = snap.get(&okey)? {
                return decode_overlay_value_owner(raw);
            }
        }
        read_base_at(snap, self.as_of_gen, user_key)
    }

    pub(crate) fn decode_row(&self, snap: &Snapshot, raw: &[u8]) -> Result<Item> {
        decode_branch_row(
            &mut (self, snap),
            raw,
            |(_, snap), addr, buf| snap.read_bytes(addr, buf),
            |(view, snap), ckey| view.get_key(snap, ckey),
        )
    }

    pub(crate) fn scan_merged_range(
        &self,
        snap: &Snapshot,
        start_inclusive: &[u8],
        end_exclusive: Option<&[u8]>,
        after_exclusive: Option<&[u8]>,
        forward: bool,
        mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let range = ScanRange {
            start_inclusive,
            end_exclusive,
            after_exclusive,
            forward,
        };
        if range.is_empty() {
            return Ok(());
        }

        // Ordered from highest precedence (`chain[0]`) to lowest (`base`).
        let mut layers: Vec<MergeLayer<'_>> = Vec::with_capacity(self.chain.len() + 2);
        for bid in &self.chain {
            let scanner = OverlayRangeScanner::new(snap, bid, range)?;
            if !scanner.is_exhausted() {
                layers.push(MergeLayer::Overlay(scanner));
            }
        }
        if snap.generation() != self.as_of_gen && snap.may_contain_prefix(BRANCH_HIST_PREFIX) {
            let scanner = HistoryRangeScanner::new(snap, self.as_of_gen, range)?;
            if !scanner.is_exhausted() {
                layers.push(MergeLayer::History(scanner));
            }
        }
        let base = BaseRangeScanner::new(snap, range)?;
        if !base.is_exhausted() {
            layers.push(MergeLayer::Base(base));
        }

        loop {
            for layer in &mut layers {
                layer.ensure_buffered()?;
            }
            let mut best_idx: Option<usize> = None;
            let mut best_key: Option<&[u8]> = None;
            for (idx, layer) in layers.iter().enumerate() {
                let Some(k) = layer.head_key() else {
                    continue;
                };
                let is_better = match best_key {
                    None => true,
                    Some(bk) => {
                        if forward {
                            k < bk
                        } else {
                            k > bk
                        }
                    }
                };
                if is_better {
                    best_idx = Some(idx);
                    best_key = Some(k);
                }
            }
            let Some(chosen_idx) = best_idx else {
                break;
            };
            let (left, right) = layers.split_at_mut(chosen_idx + 1);
            let chosen = &mut left[chosen_idx];
            let should_continue = {
                let Some((chosen_key, resolved_val)) = chosen.head_entry() else {
                    break;
                };
                for layer in right {
                    if layer.head_key() == Some(chosen_key) {
                        layer.discard_head();
                    }
                }
                match resolved_val {
                    Some(live_val) => visit(chosen_key, live_val)?,
                    None => true,
                }
            };
            chosen.discard_head();
            if !should_continue {
                break;
            }
        }
        Ok(())
    }
}

pub(super) fn decode_branch_row<C: ?Sized>(
    ctx: &mut C,
    raw: &[u8],
    read_overflow: impl FnOnce(&mut C, volume::Address, &mut [u8]) -> Result<()>,
    mut get_chunk: impl FnMut(&mut C, &[u8]) -> Result<Option<Bytes>>,
) -> Result<Item> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| corrupt("empty stored branch row"))?;
    match tag {
        ROW_TAG_INLINE => decode_item_bytes(rest),
        ROW_TAG_OVERFLOW => {
            let (addr, len) = parse_overflow_ptr(rest)?;
            let mut buf = vec![0u8; len];
            read_overflow(ctx, addr, &mut buf)?;
            decode_item_bytes(&buf)
        }
        ROW_TAG_CHUNKED => decode_chunked_branch_row(ctx, rest, &mut get_chunk),
        _ => Err(corrupt("unknown stored branch row tag")),
    }
}

fn decode_chunked_branch_row<C: ?Sized>(
    ctx: &mut C,
    rest: &[u8],
    get_chunk: &mut impl FnMut(&mut C, &[u8]) -> Result<Option<Bytes>>,
) -> Result<Item> {
    if rest.len() < 48 {
        return Err(corrupt("invalid chunked branch row pointer"));
    }
    let table_id = TableId(model::binary::read_u64_be(&rest[..8])?);
    let total_len = model::binary::read_u32_be(&rest[8..12])? as usize;
    let chunk_count = model::binary::read_u32_be(&rest[12..16])?;
    let mut key_hash = [0u8; 32];
    key_hash.copy_from_slice(&rest[16..48]);
    let mut buf = Vec::with_capacity(total_len);
    for idx in 0..chunk_count {
        let ckey = branch_blob_chunk_key(table_id, &key_hash, idx)?;
        let chunk = get_chunk(ctx, &ckey)?.ok_or_else(|| corrupt("missing branch blob chunk"))?;
        buf.extend_from_slice(&chunk);
    }
    if buf.len() != total_len {
        return Err(corrupt("branch chunked row length mismatch"));
    }
    decode_item_bytes(&buf)
}

fn read_base_at(snap: &Snapshot, as_of_gen: u64, key: &[u8]) -> Result<Option<Bytes>> {
    if snap.generation() == as_of_gen {
        return Ok(snap.get(key)?.map(Bytes::from_owner));
    }
    if snap.may_contain_prefix(BRANCH_HIST_PREFIX) {
        let hist_pfx = branch_hist_prefix(key)?;
        let after = branch_hist_key(key, as_of_gen)?;
        let page = snap.scan_prefix(&hist_pfx, Some(&after), 1)?;
        if let Some((hkey, hval)) = page.entries.first()
            && hkey.starts_with(&hist_pfx)
        {
            return Ok(decode_overlay_value(hval)?.map(Bytes::copy_from_slice));
        }
    }
    Ok(snap.get(key)?.map(Bytes::from_owner))
}

#[cfg(test)]
mod tests;
