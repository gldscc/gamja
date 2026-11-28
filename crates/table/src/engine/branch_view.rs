//! Core `\x82br/<id>\0` COW branch overlay & `\x82branch_hist/` time-travel resolution.

use crate::{
    engine::codec::{
        INLINE_ROW_LIMIT, ROW_TAG_CHUNKED, ROW_TAG_INLINE, ROW_TAG_OVERFLOW, corrupt,
        decode_item_bytes, encode_lsi_value, parse_overflow_ptr,
    },
    keys,
};
use contracts::{
    branch::{AsOfPoint, BranchId, BranchRef, BranchSelector, BranchStatus, MAIN_BRANCH},
    table::{Item, TableBranchContext, TableId, TableKey, TableSchema, encode_item_into},
};
use model::{Error, Result};
use volume::{
    Snapshot, Transaction,
    tree::{MAX_KEY_BYTES, MAX_SCAN},
};

pub(crate) const BRANCH_PREFIX: &[u8] = b"\x82branch/";
pub(crate) const BRANCH_PIN_PREFIX: &[u8] = b"\x82branch_pin/";
pub(crate) const BRANCH_TS_PREFIX: &[u8] = b"\x82branch_ts/";
pub(crate) const BRANCH_OVERLAY_PREFIX: &[u8] = b"\x82br/";
pub(crate) const BRANCH_HIST_PREFIX: &[u8] = b"\x82branch_hist/";
pub(crate) const BRANCH_STATE_PREFIX: &[u8] = b"\x82branch_state/";
pub(crate) const OVERLAY_TOMBSTONE: u8 = 0x00;
const OVERLAY_LIVE: u8 = 0x01;
const MAX_BRANCH_DEPTH: usize = 16;
const BLOB_CHUNK_BYTES: usize = 48 * 1024;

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

/// Returns `true` when `selector` targets the live `"main"` trunk (`0ns` fast path).
#[inline]
pub fn is_main_latest_selector(selector: Option<&BranchSelector>) -> bool {
    selector.is_none_or(BranchSelector::is_main_latest)
}

pub(crate) fn branch_meta_key(branch_id: &BranchId) -> Vec<u8> {
    let mut k = Vec::with_capacity(BRANCH_PREFIX.len() + branch_id.as_bytes().len());
    k.extend_from_slice(BRANCH_PREFIX);
    k.extend_from_slice(branch_id.as_bytes());
    k
}

fn branch_state_key(branch_id: &BranchId) -> Vec<u8> {
    let mut k = Vec::with_capacity(BRANCH_STATE_PREFIX.len() + branch_id.as_bytes().len());
    k.extend_from_slice(BRANCH_STATE_PREFIX);
    k.extend_from_slice(branch_id.as_bytes());
    k
}

pub(crate) fn branch_overlay_prefix(branch_id: &BranchId) -> Vec<u8> {
    let mut p = Vec::with_capacity(BRANCH_OVERLAY_PREFIX.len() + branch_id.as_bytes().len() + 1);
    p.extend_from_slice(BRANCH_OVERLAY_PREFIX);
    p.extend_from_slice(branch_id.as_bytes());
    p.push(0);
    p
}

pub(crate) fn branch_overlay_key(branch_id: &BranchId, user_key: &[u8]) -> Result<Vec<u8>> {
    let prefix = branch_overlay_prefix(branch_id);
    if prefix.len() + user_key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "branch overlay key exceeds volume max key bytes",
        ));
    }
    let mut k = Vec::with_capacity(prefix.len() + user_key.len());
    k.extend_from_slice(&prefix);
    k.extend_from_slice(user_key);
    Ok(k)
}

pub(crate) fn branch_ts_key(timestamp_ms: u64, generation: u64) -> [u8; 27] {
    let mut key = [0u8; 27];
    key[..BRANCH_TS_PREFIX.len()].copy_from_slice(BRANCH_TS_PREFIX);
    key[BRANCH_TS_PREFIX.len()..BRANCH_TS_PREFIX.len() + 8]
        .copy_from_slice(&timestamp_ms.to_be_bytes());
    key[BRANCH_TS_PREFIX.len() + 8..].copy_from_slice(&generation.to_be_bytes());
    key
}

fn branch_ts_upper_bound(timestamp_ms: u64) -> [u8; 28] {
    let mut key = [0u8; 28];
    key[..27].copy_from_slice(&branch_ts_key(timestamp_ms, u64::MAX));
    key[27] = 0x00;
    key
}

fn branch_hist_prefix(user_key: &[u8]) -> Result<Vec<u8>> {
    let total = BRANCH_HIST_PREFIX.len() + user_key.len() + 9;
    if total > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "branch history key exceeds volume max key bytes",
        ));
    }
    let mut k = Vec::with_capacity(total - 8);
    k.extend_from_slice(BRANCH_HIST_PREFIX);
    k.extend_from_slice(user_key);
    k.push(0);
    Ok(k)
}

pub(crate) fn branch_hist_key(user_key: &[u8], write_gen: u64) -> Result<Vec<u8>> {
    let mut k = branch_hist_prefix(user_key)?;
    k.extend_from_slice(&write_gen.to_be_bytes());
    Ok(k)
}

fn decode_branch_hist_key(key: &[u8]) -> Result<(&[u8], u64)> {
    let rest = key
        .strip_prefix(BRANCH_HIST_PREFIX)
        .ok_or_else(|| corrupt("invalid branch history key prefix"))?;
    if rest.len() < 9 || rest[rest.len() - 9] != 0 {
        return Err(corrupt("invalid branch history key suffix"));
    }
    let user_key = &rest[..rest.len() - 9];
    let write_gen = model::binary::read_u64_be(&rest[rest.len() - 8..])?;
    Ok((user_key, write_gen))
}

pub(crate) fn decode_overlay_value(raw: &[u8]) -> Result<Option<&[u8]>> {
    let Some((&tag, rest)) = raw.split_first() else {
        return Err(corrupt("empty branch overlay entry"));
    };
    match tag {
        OVERLAY_TOMBSTONE => {
            if !rest.is_empty() {
                return Err(corrupt("invalid branch tombstone payload"));
            }
            Ok(None)
        }
        OVERLAY_LIVE => Ok(Some(rest)),
        _ => Err(corrupt("unknown branch overlay entry tag")),
    }
}

pub(crate) fn encode_live_overlay(val: &[u8]) -> Result<Vec<u8>> {
    let total = 1usize
        .checked_add(val.len())
        .filter(|&n| n <= volume::tree::MAX_VALUE_BYTES)
        .ok_or(Error::InvalidArgument("branch overlay value exceeds limit"))?;
    let mut out = Vec::with_capacity(total);
    out.push(OVERLAY_LIVE);
    out.extend_from_slice(val);
    Ok(out)
}

pub(crate) fn resolve_as_of_snap(snap: &Snapshot, as_of: AsOfPoint) -> Result<u64> {
    let current_gen = snap.generation();
    match as_of {
        AsOfPoint::Latest => Ok(current_gen),
        AsOfPoint::Generation(g) => {
            if g > current_gen {
                return Err(Error::NotFound);
            }
            Ok(g)
        }
        AsOfPoint::TimestampMs(ts) => {
            if !snap.may_contain_prefix(BRANCH_TS_PREFIX) {
                return Err(Error::NotFound);
            }
            let bound = branch_ts_upper_bound(ts);
            let page = snap.scan_reverse(Some(&bound), 1)?;
            let Some((key, _)) = page.entries.first() else {
                return Err(Error::NotFound);
            };
            let Some(rest) = key.strip_prefix(BRANCH_TS_PREFIX) else {
                return Err(Error::NotFound);
            };
            if rest.len() != 16 {
                return Err(corrupt("invalid branch timestamp key"));
            }
            let entry_ts = model::binary::read_u64_be(&rest[..8])?;
            let entry_gen = model::binary::read_u64_be(&rest[8..])?;
            if entry_ts > ts {
                return Err(Error::NotFound);
            }
            Ok(entry_gen)
        }
    }
}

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
            let meta: BranchRef =
                serde_json::from_slice(&raw).map_err(|e| Error::Backend(Box::new(e)))?;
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

    pub(crate) fn get_key(&self, snap: &Snapshot, user_key: &[u8]) -> Result<Option<Vec<u8>>> {
        for bid in &self.chain {
            let okey = branch_overlay_key(bid, user_key)?;
            if let Some(raw) = snap.get(&okey)? {
                return Ok(decode_overlay_value(&raw)?.map(<[u8]>::to_vec));
            }
        }
        read_base_at(snap, self.as_of_gen, user_key)
    }

    pub(crate) fn decode_row(&self, snap: &Snapshot, raw: &[u8]) -> Result<Item> {
        let (&tag, rest) = raw
            .split_first()
            .ok_or_else(|| corrupt("empty stored branch row"))?;
        match tag {
            ROW_TAG_INLINE => decode_item_bytes(rest),
            ROW_TAG_OVERFLOW => {
                let (addr, len) = parse_overflow_ptr(rest)?;
                let mut buf = vec![0u8; len];
                snap.read_bytes(addr, &mut buf)?;
                decode_item_bytes(&buf)
            }
            ROW_TAG_CHUNKED => {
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
                    let chunk = self
                        .get_key(snap, &ckey)?
                        .ok_or_else(|| corrupt("missing branch blob chunk"))?;
                    buf.extend_from_slice(&chunk);
                }
                if buf.len() != total_len {
                    return Err(corrupt("branch chunked row length mismatch"));
                }
                decode_item_bytes(&buf)
            }
            _ => Err(corrupt("unknown stored branch row tag")),
        }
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
            let (chosen_key, resolved_val) = layers[chosen_idx].take_head();
            for layer in &mut layers[chosen_idx + 1..] {
                if layer.head_key() == Some(chosen_key.as_slice()) {
                    layer.discard_head();
                }
            }
            if let Some(live_val) = resolved_val
                && !visit(&chosen_key, &live_val)?
            {
                break;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ScanRange<'a> {
    start_inclusive: &'a [u8],
    end_exclusive: Option<&'a [u8]>,
    after_exclusive: Option<&'a [u8]>,
    forward: bool,
}

impl<'a> ScanRange<'a> {
    fn is_empty(&self) -> bool {
        if self
            .end_exclusive
            .is_some_and(|e| self.start_inclusive >= e)
        {
            return true;
        }
        if self.forward {
            self.after_exclusive
                .is_some_and(|a| self.end_exclusive.is_some_and(|e| a >= e))
        } else {
            self.after_exclusive
                .is_some_and(|a| a <= self.start_inclusive)
        }
    }

    fn reverse_upper_bound(&self) -> Option<&'a [u8]> {
        match (self.end_exclusive, self.after_exclusive) {
            (Some(e), Some(a)) => Some(if e < a { e } else { a }),
            (Some(e), None) => Some(e),
            (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }
}

fn clamp_forward_cursor(key: &[u8]) -> Vec<u8> {
    if key.len() <= MAX_KEY_BYTES {
        key.to_vec()
    } else {
        key[..MAX_KEY_BYTES].to_vec()
    }
}

fn clamp_reverse_cursor(key: &[u8]) -> Option<Vec<u8>> {
    if key.len() <= MAX_KEY_BYTES {
        Some(key.to_vec())
    } else {
        keys::prefix_end(&key[..MAX_KEY_BYTES])
    }
}

enum MergeLayer<'a> {
    Overlay(OverlayRangeScanner<'a>),
    History(HistoryRangeScanner<'a>),
    Base(BaseRangeScanner<'a>),
}

impl MergeLayer<'_> {
    fn ensure_buffered(&mut self) -> Result<()> {
        match self {
            Self::Overlay(s) => s.ensure_buffered(),
            Self::History(s) => s.ensure_buffered(),
            Self::Base(s) => s.ensure_buffered(),
        }
    }

    fn head_key(&self) -> Option<&[u8]> {
        match self {
            Self::Overlay(s) => s.head_key(),
            Self::History(s) => s.head_key(),
            Self::Base(s) => s.head_key(),
        }
    }

    fn take_head(&mut self) -> (Vec<u8>, Option<Vec<u8>>) {
        match self {
            Self::Overlay(s) => s.take_head(),
            Self::History(s) => s.take_head(),
            Self::Base(s) => s.take_head(),
        }
    }

    fn discard_head(&mut self) {
        match self {
            Self::Overlay(s) => s.discard_head(),
            Self::History(s) => s.discard_head(),
            Self::Base(s) => s.discard_head(),
        }
    }
}

struct OverlayRangeScanner<'a> {
    snap: &'a Snapshot,
    branch_prefix: Vec<u8>,
    start_inclusive: Vec<u8>,
    end_exclusive: Option<Vec<u8>>,
    after_exclusive: Option<Vec<u8>>,
    forward: bool,
    cursor: Option<Vec<u8>>,
    exhausted: bool,
    buf: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pos: usize,
}

impl<'a> OverlayRangeScanner<'a> {
    fn new(snap: &'a Snapshot, branch_id: &BranchId, range: ScanRange<'_>) -> Result<Self> {
        let branch_prefix = branch_overlay_prefix(branch_id);
        let mut buf = Vec::new();
        let mut cursor = None;
        let mut exhausted = !snap.may_contain_prefix(&branch_prefix) || range.is_empty();

        if !exhausted {
            if range.forward {
                match range.after_exclusive {
                    Some(a) if a >= range.start_inclusive => {
                        let mut o_after = Vec::with_capacity(branch_prefix.len() + a.len());
                        o_after.extend_from_slice(&branch_prefix);
                        o_after.extend_from_slice(a);
                        cursor = Some(clamp_forward_cursor(&o_after));
                    }
                    _ => {
                        let mut o_start =
                            Vec::with_capacity(branch_prefix.len() + range.start_inclusive.len());
                        o_start.extend_from_slice(&branch_prefix);
                        o_start.extend_from_slice(range.start_inclusive);
                        if o_start.len() <= MAX_KEY_BYTES
                            && let Some(raw) = snap.get(&o_start)?
                        {
                            buf.push((
                                range.start_inclusive.to_vec(),
                                decode_overlay_value(&raw)?.map(<[u8]>::to_vec),
                            ));
                        }
                        cursor = Some(clamp_forward_cursor(&o_start));
                    }
                }
            } else {
                let eff_end = range.reverse_upper_bound();
                if eff_end.is_some_and(|e| e <= range.start_inclusive) {
                    exhausted = true;
                } else {
                    cursor = match eff_end {
                        Some(e) => {
                            let mut o_end = Vec::with_capacity(branch_prefix.len() + e.len());
                            o_end.extend_from_slice(&branch_prefix);
                            o_end.extend_from_slice(e);
                            clamp_reverse_cursor(&o_end)
                                .or_else(|| keys::prefix_end(&branch_prefix))
                        }
                        None => keys::prefix_end(&branch_prefix),
                    };
                }
            }
        }

        Ok(Self {
            snap,
            branch_prefix,
            start_inclusive: range.start_inclusive.to_vec(),
            end_exclusive: range.end_exclusive.map(<[u8]>::to_vec),
            after_exclusive: range.after_exclusive.map(<[u8]>::to_vec),
            forward: range.forward,
            cursor,
            exhausted,
            buf,
            pos: 0,
        })
    }

    const fn is_exhausted(&self) -> bool {
        self.exhausted && self.pos >= self.buf.len()
    }

    fn ensure_buffered(&mut self) -> Result<()> {
        while self.pos >= self.buf.len() && !self.exhausted {
            self.buf.clear();
            self.pos = 0;
            let page = if self.forward {
                self.snap.scan(self.cursor.as_deref(), MAX_SCAN)?
            } else {
                self.snap.scan_reverse(self.cursor.as_deref(), MAX_SCAN)?
            };
            if page.entries.is_empty() {
                self.exhausted = true;
                break;
            }
            for (ok, ov) in &page.entries {
                let Some(uk) = ok.strip_prefix(self.branch_prefix.as_slice()) else {
                    self.exhausted = true;
                    break;
                };
                if self.forward {
                    if self.end_exclusive.as_deref().is_some_and(|e| uk >= e) {
                        self.exhausted = true;
                        break;
                    }
                    if uk < self.start_inclusive.as_slice()
                        || self.after_exclusive.as_deref().is_some_and(|a| uk <= a)
                    {
                        continue;
                    }
                } else {
                    if uk < self.start_inclusive.as_slice() {
                        self.exhausted = true;
                        break;
                    }
                    if self.end_exclusive.as_deref().is_some_and(|e| uk >= e)
                        || self.after_exclusive.as_deref().is_some_and(|a| uk >= a)
                    {
                        continue;
                    }
                }
                self.buf
                    .push((uk.to_vec(), decode_overlay_value(ov)?.map(<[u8]>::to_vec)));
            }
            if !self.exhausted {
                match page.next_cursor.as_deref() {
                    Some(next) => self.cursor = Some(next.to_vec()),
                    None => self.exhausted = true,
                }
            }
        }
        Ok(())
    }

    fn head_key(&self) -> Option<&[u8]> {
        self.buf.get(self.pos).map(|(k, _)| k.as_slice())
    }

    fn take_head(&mut self) -> (Vec<u8>, Option<Vec<u8>>) {
        let entry = std::mem::take(&mut self.buf[self.pos]);
        self.pos += 1;
        entry
    }

    fn discard_head(&mut self) {
        self.pos += 1;
    }
}

struct HistoryRangeScanner<'a> {
    snap: &'a Snapshot,
    as_of_gen: u64,
    start_inclusive: Vec<u8>,
    end_exclusive: Option<Vec<u8>>,
    after_exclusive: Option<Vec<u8>>,
    hist_start: Vec<u8>,
    hist_end: Option<Vec<u8>>,
    forward: bool,
    cursor: Option<Vec<u8>>,
    exhausted: bool,
    current_uk: Option<Vec<u8>>,
    current_emitted: bool,
    pending_val: Option<Option<Vec<u8>>>,
    buf: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pos: usize,
}

impl<'a> HistoryRangeScanner<'a> {
    fn new(snap: &'a Snapshot, as_of_gen: u64, range: ScanRange<'_>) -> Result<Self> {
        let mut hist_start =
            Vec::with_capacity(BRANCH_HIST_PREFIX.len() + range.start_inclusive.len());
        hist_start.extend_from_slice(BRANCH_HIST_PREFIX);
        hist_start.extend_from_slice(range.start_inclusive);

        let hist_end = range.end_exclusive.map(|e| {
            let mut v = Vec::with_capacity(BRANCH_HIST_PREFIX.len() + e.len());
            v.extend_from_slice(BRANCH_HIST_PREFIX);
            v.extend_from_slice(e);
            v
        });

        let mut exhausted = range.is_empty();
        let mut cursor = None;
        if !exhausted {
            if range.forward {
                let seek = match range.after_exclusive {
                    Some(a) if a >= range.start_inclusive => {
                        let mut v = Vec::with_capacity(BRANCH_HIST_PREFIX.len() + a.len());
                        v.extend_from_slice(BRANCH_HIST_PREFIX);
                        v.extend_from_slice(a);
                        clamp_forward_cursor(&v)
                    }
                    _ => clamp_forward_cursor(&hist_start),
                };
                cursor = Some(seek);
            } else {
                let eff_end = range.reverse_upper_bound();
                if eff_end.is_some_and(|e| e <= range.start_inclusive) {
                    exhausted = true;
                } else {
                    cursor = match eff_end {
                        Some(e) => {
                            let mut v = Vec::with_capacity(BRANCH_HIST_PREFIX.len() + e.len());
                            v.extend_from_slice(BRANCH_HIST_PREFIX);
                            v.extend_from_slice(e);
                            clamp_reverse_cursor(&v)
                                .or_else(|| keys::prefix_end(BRANCH_HIST_PREFIX))
                        }
                        None => keys::prefix_end(BRANCH_HIST_PREFIX),
                    };
                }
            }
        }

        Ok(Self {
            snap,
            as_of_gen,
            start_inclusive: range.start_inclusive.to_vec(),
            end_exclusive: range.end_exclusive.map(<[u8]>::to_vec),
            after_exclusive: range.after_exclusive.map(<[u8]>::to_vec),
            hist_start,
            hist_end,
            forward: range.forward,
            cursor,
            exhausted,
            current_uk: None,
            current_emitted: false,
            pending_val: None,
            buf: Vec::new(),
            pos: 0,
        })
    }

    const fn is_exhausted(&self) -> bool {
        self.exhausted && self.pos >= self.buf.len()
    }

    fn flush_reverse_pending(&mut self) {
        if let (Some(uk), Some(val_opt)) = (self.current_uk.take(), self.pending_val.take()) {
            self.buf.push((uk, val_opt));
        }
    }

    fn ensure_buffered(&mut self) -> Result<()> {
        while self.pos >= self.buf.len() && !self.exhausted {
            self.buf.clear();
            self.pos = 0;
            let page = if self.forward {
                self.snap.scan(self.cursor.as_deref(), MAX_SCAN)?
            } else {
                self.snap.scan_reverse(self.cursor.as_deref(), MAX_SCAN)?
            };
            if page.entries.is_empty() {
                self.exhausted = true;
                if !self.forward {
                    self.flush_reverse_pending();
                }
                break;
            }
            for (hk, hv) in &page.entries {
                if self.forward {
                    if !hk.starts_with(BRANCH_HIST_PREFIX)
                        || self
                            .hist_end
                            .as_deref()
                            .is_some_and(|he| hk.as_slice() >= he)
                    {
                        self.exhausted = true;
                        break;
                    }
                    let (uk, wgen) = decode_branch_hist_key(hk)?;
                    if uk < self.start_inclusive.as_slice()
                        || self.end_exclusive.as_deref().is_some_and(|e| uk >= e)
                        || self.after_exclusive.as_deref().is_some_and(|a| uk <= a)
                    {
                        continue;
                    }
                    if self.current_uk.as_deref() != Some(uk) {
                        self.current_uk = Some(uk.to_vec());
                        self.current_emitted = false;
                    }
                    if !self.current_emitted && wgen > self.as_of_gen {
                        self.buf
                            .push((uk.to_vec(), decode_overlay_value(hv)?.map(<[u8]>::to_vec)));
                        self.current_emitted = true;
                    }
                } else {
                    if !hk.starts_with(BRANCH_HIST_PREFIX)
                        || hk.as_slice() < self.hist_start.as_slice()
                    {
                        self.exhausted = true;
                        break;
                    }
                    let (uk, wgen) = decode_branch_hist_key(hk)?;
                    if uk < self.start_inclusive.as_slice()
                        || self.end_exclusive.as_deref().is_some_and(|e| uk >= e)
                        || self.after_exclusive.as_deref().is_some_and(|a| uk >= a)
                    {
                        continue;
                    }
                    if self.current_uk.as_deref() != Some(uk) {
                        self.flush_reverse_pending();
                        self.current_uk = Some(uk.to_vec());
                        self.pending_val = None;
                    }
                    if wgen > self.as_of_gen {
                        self.pending_val = Some(decode_overlay_value(hv)?.map(<[u8]>::to_vec));
                    }
                }
            }
            if !self.exhausted {
                match page.next_cursor.as_deref() {
                    Some(next) => self.cursor = Some(next.to_vec()),
                    None => self.exhausted = true,
                }
            }
            if !self.forward && self.exhausted {
                self.flush_reverse_pending();
            }
        }
        Ok(())
    }

    fn head_key(&self) -> Option<&[u8]> {
        self.buf.get(self.pos).map(|(k, _)| k.as_slice())
    }

    fn take_head(&mut self) -> (Vec<u8>, Option<Vec<u8>>) {
        let entry = std::mem::take(&mut self.buf[self.pos]);
        self.pos += 1;
        entry
    }

    fn discard_head(&mut self) {
        self.pos += 1;
    }
}

struct BaseRangeScanner<'a> {
    snap: &'a Snapshot,
    start_inclusive: Vec<u8>,
    end_exclusive: Option<Vec<u8>>,
    after_exclusive: Option<Vec<u8>>,
    forward: bool,
    cursor: Option<Vec<u8>>,
    exhausted: bool,
    buf: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pos: usize,
}

impl<'a> BaseRangeScanner<'a> {
    fn new(snap: &'a Snapshot, range: ScanRange<'_>) -> Result<Self> {
        let mut buf = Vec::new();
        let mut cursor = None;
        let mut exhausted = range.is_empty();

        if !exhausted {
            if range.forward {
                match range.after_exclusive {
                    Some(a) if a >= range.start_inclusive => {
                        cursor = Some(clamp_forward_cursor(a));
                    }
                    _ => {
                        if !is_internal_branch_key(range.start_inclusive)
                            && range.start_inclusive.len() <= MAX_KEY_BYTES
                            && let Some(val) = snap.get(range.start_inclusive)?
                        {
                            buf.push((
                                range.start_inclusive.to_vec(),
                                Some(val.as_slice().to_vec()),
                            ));
                        }
                        cursor = Some(clamp_forward_cursor(range.start_inclusive));
                    }
                }
            } else {
                let eff_end = range.reverse_upper_bound();
                if eff_end.is_some_and(|e| e <= range.start_inclusive) {
                    exhausted = true;
                } else {
                    cursor = eff_end.and_then(clamp_reverse_cursor);
                }
            }
        }

        Ok(Self {
            snap,
            start_inclusive: range.start_inclusive.to_vec(),
            end_exclusive: range.end_exclusive.map(<[u8]>::to_vec),
            after_exclusive: range.after_exclusive.map(<[u8]>::to_vec),
            forward: range.forward,
            cursor,
            exhausted,
            buf,
            pos: 0,
        })
    }

    const fn is_exhausted(&self) -> bool {
        self.exhausted && self.pos >= self.buf.len()
    }

    fn ensure_buffered(&mut self) -> Result<()> {
        while self.pos >= self.buf.len() && !self.exhausted {
            self.buf.clear();
            self.pos = 0;
            let page = if self.forward {
                self.snap.scan(self.cursor.as_deref(), MAX_SCAN)?
            } else {
                self.snap.scan_reverse(self.cursor.as_deref(), MAX_SCAN)?
            };
            if page.entries.is_empty() {
                self.exhausted = true;
                break;
            }
            for (k, v) in &page.entries {
                if self.forward {
                    if self
                        .end_exclusive
                        .as_deref()
                        .is_some_and(|e| k.as_slice() >= e)
                    {
                        self.exhausted = true;
                        break;
                    }
                    if k.as_slice() < self.start_inclusive.as_slice()
                        || self
                            .after_exclusive
                            .as_deref()
                            .is_some_and(|a| k.as_slice() <= a)
                    {
                        continue;
                    }
                } else {
                    if k.as_slice() < self.start_inclusive.as_slice() {
                        self.exhausted = true;
                        break;
                    }
                    if self
                        .end_exclusive
                        .as_deref()
                        .is_some_and(|e| k.as_slice() >= e)
                        || self
                            .after_exclusive
                            .as_deref()
                            .is_some_and(|a| k.as_slice() >= a)
                    {
                        continue;
                    }
                }
                if !is_internal_branch_key(k) {
                    self.buf.push((k.clone(), Some(v.clone())));
                }
            }
            if !self.exhausted {
                match page.next_cursor.as_deref() {
                    Some(next) => self.cursor = Some(next.to_vec()),
                    None => self.exhausted = true,
                }
            }
        }
        Ok(())
    }

    fn head_key(&self) -> Option<&[u8]> {
        self.buf.get(self.pos).map(|(k, _)| k.as_slice())
    }

    fn take_head(&mut self) -> (Vec<u8>, Option<Vec<u8>>) {
        let entry = std::mem::take(&mut self.buf[self.pos]);
        self.pos += 1;
        entry
    }

    fn discard_head(&mut self) {
        self.pos += 1;
    }
}

fn read_base_at(snap: &Snapshot, as_of_gen: u64, key: &[u8]) -> Result<Option<Vec<u8>>> {
    if snap.generation() == as_of_gen {
        return Ok(snap.get(key)?.map(|v| v.as_slice().to_vec()));
    }
    if snap.may_contain_prefix(BRANCH_HIST_PREFIX) {
        let hist_pfx = branch_hist_prefix(key)?;
        let after = branch_hist_key(key, as_of_gen)?;
        let page = snap.scan_prefix(&hist_pfx, Some(&after), 1)?;
        if let Some((hkey, hval)) = page.entries.first()
            && hkey.starts_with(&hist_pfx)
        {
            return Ok(decode_overlay_value(hval)?.map(<[u8]>::to_vec));
        }
    }
    Ok(snap.get(key)?.map(|v| v.as_slice().to_vec()))
}

fn branch_blob_chunk_key(table_id: TableId, key_hash: &[u8; 32], idx: u32) -> Result<Vec<u8>> {
    let mut out = keys::table_prefix(table_id)?;
    out.extend_from_slice(b"/blob/");
    out.extend_from_slice(key_hash);
    out.push(b'/');
    out.extend_from_slice(&idx.to_be_bytes());
    Ok(out)
}

fn is_internal_branch_key(key: &[u8]) -> bool {
    key.starts_with(BRANCH_PREFIX)
        || key.starts_with(BRANCH_PIN_PREFIX)
        || key.starts_with(BRANCH_TS_PREFIX)
        || key.starts_with(BRANCH_OVERLAY_PREFIX)
        || key.starts_with(BRANCH_HIST_PREFIX)
        || key.starts_with(BRANCH_STATE_PREFIX)
        || key == b"\x82branch_main/last_write_gen"
}

pub(crate) fn require_writable_branch(selector: &BranchSelector) -> Result<BranchId> {
    selector.validate()?;
    if selector.as_of_ms.is_some() {
        return Err(Error::InvalidArgument(
            "cannot mutate historical as_of branch view",
        ));
    }
    let bid = selector.branch_id()?.unwrap_or_else(BranchId::main);
    if bid.is_main() {
        return Err(Error::InvalidArgument(
            "cannot write branch overlay on reserved 'main' branch",
        ));
    }
    Ok(bid)
}

pub(crate) fn get_key_in_tx(
    tx: &mut Transaction<'_>,
    chain: &[BranchId],
    as_of_gen: u64,
    user_key: &[u8],
) -> Result<Option<Vec<u8>>> {
    for bid in chain {
        let okey = branch_overlay_key(bid, user_key)?;
        if let Some(raw) = tx.get(&okey)? {
            return Ok(decode_overlay_value(&raw)?.map(<[u8]>::to_vec));
        }
    }
    if tx.generation() == as_of_gen {
        return Ok(tx.get(user_key)?.map(|v| v.as_slice().to_vec()));
    }
    let hist_pfx = branch_hist_prefix(user_key)?;
    let mut cursor = branch_hist_key(user_key, as_of_gen)?;
    let page = tx.scan(Some(&cursor), 2)?;
    for (hk, hv) in &page.entries {
        if hk.starts_with(&hist_pfx) && hk.as_slice() > cursor.as_slice() {
            return Ok(decode_overlay_value(hv)?.map(<[u8]>::to_vec));
        }
        cursor.clear();
        cursor.extend_from_slice(hk);
    }
    Ok(tx.get(user_key)?.map(|v| v.as_slice().to_vec()))
}

pub(crate) fn decode_row_in_tx(
    tx: &mut Transaction<'_>,
    chain: &[BranchId],
    as_of_gen: u64,
    raw: &[u8],
) -> Result<Item> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| corrupt("empty stored branch row"))?;
    match tag {
        ROW_TAG_INLINE => decode_item_bytes(rest),
        ROW_TAG_OVERFLOW => {
            let (addr, len) = parse_overflow_ptr(rest)?;
            let mut buf = vec![0u8; len];
            tx.read_bytes(addr, &mut buf)?;
            decode_item_bytes(&buf)
        }
        ROW_TAG_CHUNKED => {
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
                let chunk = get_key_in_tx(tx, chain, as_of_gen, &ckey)?
                    .ok_or_else(|| corrupt("missing branch blob chunk"))?;
                buf.extend_from_slice(&chunk);
            }
            if buf.len() != total_len {
                return Err(corrupt("branch chunked row length mismatch"));
            }
            decode_item_bytes(&buf)
        }
        _ => Err(corrupt("unknown stored branch row tag")),
    }
}

fn write_overlay_kv(
    tx: &mut Transaction<'_>,
    branch_id: &BranchId,
    user_key: &[u8],
    val_opt: Option<&[u8]>,
    added_keys: &mut u64,
) -> Result<()> {
    let okey = branch_overlay_key(branch_id, user_key)?;
    if tx.get(&okey)?.is_none() {
        *added_keys = added_keys.saturating_add(1);
    }
    match val_opt {
        Some(v) => tx.put(&okey, &encode_live_overlay(v)?)?,
        None => tx.put(&okey, &[OVERLAY_TOMBSTONE])?,
    }
    Ok(())
}

pub(crate) fn apply_branch_transition(
    tx: &mut Transaction<'_>,
    branch_id: &BranchId,
    schema: &TableSchema,
    key: &TableKey,
    old_item: Option<&Item>,
    new_item: Option<&Item>,
) -> Result<()> {
    let meta_raw = tx
        .get(&branch_meta_key(branch_id))?
        .ok_or(Error::NotFound)?;
    let mut meta: BranchRef =
        serde_json::from_slice(&meta_raw).map_err(|e| Error::Backend(Box::new(e)))?;
    if meta.status != BranchStatus::Active {
        return Err(Error::Conflict(format!(
            "branch '{}' is not active",
            branch_id
        )));
    }
    let write_gen = tx.generation().saturating_add(1);
    let mut added = 0u64;
    let r_key = keys::row_key(schema.id, key)?;

    if let Some(item) = new_item {
        let extracted = TableKey::from_item(item, &schema.key_schema)?;
        if &extracted != key {
            return Err(Error::InvalidArgument(
                "item primary key attributes do not match target key",
            ));
        }
        let mut encoded = Vec::with_capacity(256);
        encoded.push(ROW_TAG_INLINE);
        encode_item_into(item, &mut encoded)?;
        if encoded.len() - 1 <= INLINE_ROW_LIMIT {
            write_overlay_kv(tx, branch_id, &r_key, Some(&encoded), &mut added)?;
        } else {
            let payload = &encoded[1..];
            let key_hash = *blake3::hash(&r_key).as_bytes();
            let chunk_count = u32::try_from(payload.chunks(BLOB_CHUNK_BYTES).len())
                .map_err(|_| Error::InvalidArgument("branch row chunks exceed u32"))?;
            for (idx, chunk) in payload.chunks(BLOB_CHUNK_BYTES).enumerate() {
                let ckey = branch_blob_chunk_key(schema.id, &key_hash, idx as u32)?;
                write_overlay_kv(tx, branch_id, &ckey, Some(chunk), &mut added)?;
            }
            let mut ptr = Vec::with_capacity(49);
            ptr.push(ROW_TAG_CHUNKED);
            ptr.extend_from_slice(&schema.id.get().to_be_bytes());
            ptr.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            ptr.extend_from_slice(&chunk_count.to_be_bytes());
            ptr.extend_from_slice(&key_hash);
            write_overlay_kv(tx, branch_id, &r_key, Some(&ptr), &mut added)?;
        }
    } else if old_item.is_some() {
        write_overlay_kv(tx, branch_id, &r_key, None, &mut added)?;
    }

    if !schema.lsis.is_empty() {
        let base_sk = key
            .sk
            .as_ref()
            .ok_or_else(|| Error::InvalidArgument("table with LSIs requires a base sort key"))?;
        for lsi in &schema.lsis {
            let lsi_id = keys::deterministic_index_id(&lsi.name);
            let old_sk = old_item
                .and_then(|item| item.get(&lsi.sort_key.name))
                .and_then(|v| v.as_key_scalar(lsi.sort_key.kind).ok());
            let new_sk = new_item
                .and_then(|item| item.get(&lsi.sort_key.name))
                .map(|v| v.as_key_scalar(lsi.sort_key.kind))
                .transpose()?;
            let old_k = old_sk
                .as_ref()
                .map(|sk| keys::lsi_key(schema.id, lsi_id, &key.pk, sk, base_sk))
                .transpose()?;
            let new_k = new_sk
                .as_ref()
                .map(|sk| keys::lsi_key(schema.id, lsi_id, &key.pk, sk, base_sk))
                .transpose()?;
            if let Some(ok) = &old_k
                && new_k.as_ref() != Some(ok)
            {
                write_overlay_kv(tx, branch_id, ok, None, &mut added)?;
            }
            if let (Some(nk), Some(item)) = (&new_k, new_item) {
                let enc = encode_lsi_value(item)?;
                write_overlay_kv(tx, branch_id, nk, Some(&enc), &mut added)?;
            }
        }
    }

    meta.overlay_key_count = meta.overlay_key_count.saturating_add(added);
    let encoded_meta = serde_json::to_vec(&meta).map_err(|e| Error::Backend(Box::new(e)))?;
    tx.put(&branch_meta_key(branch_id), &encoded_meta)?;
    let state_key = branch_state_key(branch_id);
    let mut state_bytes = [0u8; 24];
    if let Some(existing) = tx.get(&state_key)?
        && existing.len() == 24
    {
        state_bytes.copy_from_slice(&existing);
    }
    state_bytes[16..].copy_from_slice(&write_gen.to_be_bytes());
    tx.put(&state_key, &state_bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::branch::BranchScope;
    use std::{collections::BTreeMap, sync::Arc, time::Duration};
    use volume::{Limits, Store, device::Group};

    fn open_test_store() -> (tempfile::TempDir, Arc<Store>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let group =
            Group::create_image(dir.path().join("branch_view.img"), 32 << 20).expect("image");
        let store = Arc::new(Store::new(group, Limits::default()).expect("store"));
        (dir, store)
    }

    fn write_branch_meta(
        store: &Store,
        name: &str,
        parent: Option<&str>,
        base_gen: u64,
    ) -> BranchId {
        let bid = BranchId::parse(name).expect("valid branch id");
        let parent_id = parent.map(|p| BranchId::parse(p).expect("valid parent id"));
        store
            .transaction_wait(Duration::from_secs(5), |tx| {
                let meta = BranchRef {
                    branch_id: bid.clone(),
                    parent_branch: parent_id.clone(),
                    scope: BranchScope::Table("t".to_owned()),
                    base_generation: base_gen,
                    base_timestamp_ms: 1_000,
                    created_at_ms: 1_000,
                    overlay_key_count: 0,
                    status: BranchStatus::Active,
                };
                let json = serde_json::to_vec(&meta).expect("serialize BranchRef");
                tx.put(&branch_meta_key(&bid), &json)?;
                let mut pin_key = Vec::from(BRANCH_PIN_PREFIX);
                pin_key.extend_from_slice(bid.as_bytes());
                tx.put(&pin_key, &base_gen.to_be_bytes())?;
                Ok(())
            })
            .expect("write branch meta");
        bid
    }

    #[test]
    fn scan_merged_range_matches_reference_across_tombstones_history_and_after_exclusive() {
        let (_dir, store) = open_test_store();

        // Populate base keys + an internal branch key that must never appear.
        store
            .transaction_wait(Duration::from_secs(5), |tx| {
                for (k, v) in [
                    (b"u/01".as_slice(), b"base-01".as_slice()),
                    (b"u/02", b"base-02"),
                    (b"u/03", b"base-03"),
                    (b"u/04", b"base-04"),
                    (b"u/05", b"base-05"),
                    (b"u/06", b"base-06"),
                    (b"u/07", b"base-07"),
                    (b"u/08", b"base-08"),
                    (b"\x82branch/ignored", b"internal"),
                ] {
                    tx.put(k, v)?;
                }
                Ok(())
            })
            .expect("write base");

        let as_of_gen = store.generation().expect("generation");
        let parent = write_branch_meta(&store, "parent", None, as_of_gen);
        let child = write_branch_meta(&store, "child", Some("parent"), as_of_gen);

        // Write history pre-images (wgen <= as_of_gen ignored; smallest wgen > as_of_gen wins).
        store
            .transaction_wait(Duration::from_secs(5), |tx| {
                // u/02 was tombstoned at as_of_gen via pre-image at as_of_gen+1 (and overwritten at +2).
                tx.put(
                    &branch_hist_key(b"u/02", as_of_gen)?,
                    &encode_live_overlay(b"stale-hist")?,
                )?;
                tx.put(
                    &branch_hist_key(b"u/02", as_of_gen + 1)?,
                    &[OVERLAY_TOMBSTONE],
                )?;
                tx.put(
                    &branch_hist_key(b"u/02", as_of_gen + 2)?,
                    &encode_live_overlay(b"newer-hist")?,
                )?;
                // u/03 had historical value at as_of_gen+1.
                tx.put(
                    &branch_hist_key(b"u/03", as_of_gen + 1)?,
                    &encode_live_overlay(b"hist-03")?,
                )?;
                tx.put(
                    &branch_hist_key(b"u/03", as_of_gen + 3)?,
                    &encode_live_overlay(b"later-03")?,
                )?;
                // u/07 was absent at as_of_gen (tombstone pre-image), then inserted later into base.
                tx.put(
                    &branch_hist_key(b"u/07", as_of_gen + 1)?,
                    &[OVERLAY_TOMBSTONE],
                )?;
                Ok(())
            })
            .expect("write history");

        // Parent overlay: sets u/02 (resurrecting over hist tombstone), u/04, tombstones u/05, adds u/09.
        store
            .transaction_wait(Duration::from_secs(5), |tx| {
                tx.put(
                    &branch_overlay_key(&parent, b"u/02")?,
                    &encode_live_overlay(b"parent-02")?,
                )?;
                tx.put(
                    &branch_overlay_key(&parent, b"u/04")?,
                    &encode_live_overlay(b"parent-04")?,
                )?;
                tx.put(&branch_overlay_key(&parent, b"u/05")?, &[OVERLAY_TOMBSTONE])?;
                tx.put(
                    &branch_overlay_key(&parent, b"u/09")?,
                    &encode_live_overlay(b"parent-09")?,
                )?;
                Ok(())
            })
            .expect("write parent overlay");

        // Child overlay: tombstones u/04 (hiding parent+base), overrides u/06, resurrects u/07.
        store
            .transaction_wait(Duration::from_secs(5), |tx| {
                tx.put(&branch_overlay_key(&child, b"u/04")?, &[OVERLAY_TOMBSTONE])?;
                tx.put(
                    &branch_overlay_key(&child, b"u/06")?,
                    &encode_live_overlay(b"child-06")?,
                )?;
                tx.put(
                    &branch_overlay_key(&child, b"u/07")?,
                    &encode_live_overlay(b"child-07")?,
                )?;
                Ok(())
            })
            .expect("write child overlay");

        let snap = store.snapshot().expect("snapshot");
        let view = ResolvedBranchView::open(
            &snap,
            &BranchSelector {
                branch_name: Some("child".to_owned()),
                as_of_ms: None,
            },
        )
        .expect("open child view");

        let reference: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::from([
            (b"u/01".to_vec(), b"base-01".to_vec()),
            (b"u/02".to_vec(), b"parent-02".to_vec()),
            (b"u/03".to_vec(), b"hist-03".to_vec()),
            (b"u/06".to_vec(), b"child-06".to_vec()),
            (b"u/07".to_vec(), b"child-07".to_vec()),
            (b"u/08".to_vec(), b"base-08".to_vec()),
            (b"u/09".to_vec(), b"parent-09".to_vec()),
        ]);

        let collect_streaming =
            |start: &[u8], end: Option<&[u8]>, after: Option<&[u8]>, forward: bool| {
                let mut out = Vec::new();
                view.scan_merged_range(&snap, start, end, after, forward, |k, v| {
                    out.push((k.to_vec(), v.to_vec()));
                    Ok(true)
                })
                .expect("scan_merged_range");
                out
            };

        let expected_slice =
            |start: &[u8], end: Option<&[u8]>, after: Option<&[u8]>, forward: bool| {
                let mut rows: Vec<(Vec<u8>, Vec<u8>)> = reference
                    .iter()
                    .filter(|(k, _)| {
                        k.as_slice() >= start
                            && end.is_none_or(|e| k.as_slice() < e)
                            && match after {
                                Some(a) if forward => k.as_slice() > a,
                                Some(a) => k.as_slice() < a,
                                None => true,
                            }
                    })
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                if !forward {
                    rows.reverse();
                }
                rows
            };

        for (start, end, after, forward) in [
            (b"u/01".as_slice(), Some(b"u/99".as_slice()), None, true),
            (
                b"u/01".as_slice(),
                Some(b"u/99".as_slice()),
                Some(b"u/04".as_slice()),
                true,
            ),
            (
                b"u/02".as_slice(),
                Some(b"u/08".as_slice()),
                Some(b"u/01".as_slice()),
                true,
            ),
            (b"u/01".as_slice(), Some(b"u/99".as_slice()), None, false),
            (
                b"u/01".as_slice(),
                Some(b"u/99".as_slice()),
                Some(b"u/06".as_slice()),
                false,
            ),
            (
                b"u/02".as_slice(),
                Some(b"u/08".as_slice()),
                Some(b"u/09".as_slice()),
                false,
            ),
        ] {
            assert_eq!(
                collect_streaming(start, end, after, forward),
                expected_slice(start, end, after, forward),
                "mismatch for start={start:?}, end={end:?}, after={after:?}, forward={forward}"
            );
        }
    }

    #[test]
    fn scan_merged_range_early_exit_stops_visiting_further_keys() {
        let (_dir, store) = open_test_store();
        store
            .transaction_wait(Duration::from_secs(5), |tx| {
                for i in 0u32..160 {
                    let key = format!("k/{i:04}");
                    let val = format!("base-{i:04}");
                    tx.put(key.as_bytes(), val.as_bytes())?;
                }
                Ok(())
            })
            .expect("seed base");

        let base_gen = store.generation().expect("generation");
        let feat = write_branch_meta(&store, "early-exit", None, base_gen);
        store
            .transaction_wait(Duration::from_secs(5), |tx| {
                tx.put(
                    &branch_overlay_key(&feat, b"k/0001")?,
                    &encode_live_overlay(b"ov-1")?,
                )?;
                tx.put(&branch_overlay_key(&feat, b"k/0002")?, &[OVERLAY_TOMBSTONE])?;
                Ok(())
            })
            .expect("seed overlay");

        let snap = store.snapshot().expect("snapshot");
        let view = ResolvedBranchView::open(
            &snap,
            &BranchSelector {
                branch_name: Some("early-exit".to_owned()),
                as_of_ms: None,
            },
        )
        .expect("open view");

        let mut fwd_visited = Vec::new();
        view.scan_merged_range(&snap, b"k/", Some(b"k0"), None, true, |k, v| {
            fwd_visited.push((k.to_vec(), v.to_vec()));
            Ok(fwd_visited.len() < 3)
        })
        .expect("forward early exit");
        assert_eq!(
            fwd_visited,
            vec![
                (b"k/0000".to_vec(), b"base-0000".to_vec()),
                (b"k/0001".to_vec(), b"ov-1".to_vec()),
                (b"k/0003".to_vec(), b"base-0003".to_vec()),
            ]
        );

        let mut rev_visited = Vec::new();
        view.scan_merged_range(&snap, b"k/", Some(b"k0"), None, false, |k, v| {
            rev_visited.push((k.to_vec(), v.to_vec()));
            Ok(rev_visited.len() < 2)
        })
        .expect("reverse early exit");
        assert_eq!(
            rev_visited,
            vec![
                (b"k/0159".to_vec(), b"base-0159".to_vec()),
                (b"k/0158".to_vec(), b"base-0158".to_vec()),
            ]
        );
    }
}
