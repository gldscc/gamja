#![forbid(unsafe_code)]
//! Streaming k-way overlay, COW pre-image history, and base snapshot range scanners.

use crate::keys::{
    self, BRANCH_HIST_PREFIX, OverlayEntry, decode_branch_hist_key, decode_overlay_value,
    decode_overlay_value_owner, is_internal_branch_key,
};
use bytes::Bytes;
use contracts::branch::BranchId;
use model::Result;
use volume::{
    Scan, Snapshot,
    tree::{MAX_KEY_BYTES, MAX_SCAN},
};

/// Inclusive-start / exclusive-end scan window with optional cursor (`after_exclusive`).
#[derive(Clone, Copy, Debug)]
pub struct ScanRange<'a> {
    pub start_inclusive: &'a [u8],
    pub end_exclusive: Option<&'a [u8]>,
    pub after_exclusive: Option<&'a [u8]>,
    pub forward: bool,
}

impl<'a> ScanRange<'a> {
    /// Returns `true` when no key can satisfy this range window.
    pub fn is_empty(&self) -> bool {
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

    /// Tightest exclusive upper bound for reverse scans.
    pub fn reverse_upper_bound(&self) -> Option<&'a [u8]> {
        match (self.end_exclusive, self.after_exclusive) {
            (Some(e), Some(a)) => Some(if e < a { e } else { a }),
            (Some(e), None) => Some(e),
            (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RangeStep {
    Accept,
    Skip,
    Stop,
}

fn classify_range_step(range: &ScanRange<'_>, user_key: &[u8]) -> RangeStep {
    if range.forward {
        if range.end_exclusive.is_some_and(|e| user_key >= e) {
            return RangeStep::Stop;
        }
        if user_key < range.start_inclusive || range.after_exclusive.is_some_and(|a| user_key <= a)
        {
            return RangeStep::Skip;
        }
    } else {
        if user_key < range.start_inclusive {
            return RangeStep::Stop;
        }
        if range.end_exclusive.is_some_and(|e| user_key >= e)
            || range.after_exclusive.is_some_and(|a| user_key >= a)
        {
            return RangeStep::Skip;
        }
    }
    RangeStep::Accept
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

fn update_cursor(cursor: &mut Option<Vec<u8>>, next: &[u8]) {
    match cursor {
        Some(buf) => {
            buf.clear();
            buf.extend_from_slice(next);
        }
        None => *cursor = Some(next.to_vec()),
    }
}

fn prefixed_key(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + suffix.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(suffix);
    out
}

/// Shared cursor + page buffer state for prefix-backed B+Tree range scanners.
struct PagedCursor<'a> {
    snap: &'a Snapshot,
    range: ScanRange<'a>,
    cursor: Option<Vec<u8>>,
    exhausted: bool,
    page: Option<Scan>,
    pos: usize,
}

impl<'a> PagedCursor<'a> {
    fn init(
        snap: &'a Snapshot,
        key_prefix: &[u8],
        range: ScanRange<'a>,
        pre_exhausted: bool,
    ) -> Result<(Self, Option<volume::Value>)> {
        let mut initial = None;
        let mut cursor = None;
        let mut exhausted = pre_exhausted || range.is_empty();

        if !exhausted {
            if range.forward {
                match range.after_exclusive {
                    Some(a) if a >= range.start_inclusive => {
                        let sought = prefixed_key(key_prefix, a);
                        cursor = Some(clamp_forward_cursor(&sought));
                    }
                    _ => {
                        let start_key = prefixed_key(key_prefix, range.start_inclusive);
                        if start_key.len() <= MAX_KEY_BYTES
                            && (!key_prefix.is_empty() || !is_internal_branch_key(&start_key))
                        {
                            initial = snap.get(&start_key)?;
                        }
                        cursor = Some(clamp_forward_cursor(&start_key));
                    }
                }
            } else {
                let eff_end = range.reverse_upper_bound();
                if eff_end.is_some_and(|e| e <= range.start_inclusive) {
                    exhausted = true;
                } else {
                    let fallback = (!key_prefix.is_empty())
                        .then(|| keys::prefix_end(key_prefix))
                        .flatten();
                    cursor = match eff_end {
                        Some(e) => {
                            let end_key = prefixed_key(key_prefix, e);
                            clamp_reverse_cursor(&end_key).or(fallback)
                        }
                        None => fallback,
                    };
                }
            }
        }

        Ok((
            Self {
                snap,
                range,
                cursor,
                exhausted,
                page: None,
                pos: 0,
            },
            initial,
        ))
    }

    fn is_exhausted(&self, has_initial: bool) -> bool {
        self.exhausted
            && !has_initial
            && self
                .page
                .as_ref()
                .is_none_or(|p| self.pos >= p.entries.len())
    }

    fn stop_scan(&mut self) {
        self.exhausted = true;
        self.page = None;
        self.pos = 0;
    }

    fn refill_matching(
        &mut self,
        mut inspect: impl FnMut(&[u8], &[u8]) -> Result<Option<RangeStep>>,
    ) -> Result<()> {
        loop {
            if let Some(page) = &self.page {
                while self.pos < page.entries.len() {
                    let (k, v) = &page.entries[self.pos];
                    let Some(step) = inspect(k, v)? else {
                        self.stop_scan();
                        return Ok(());
                    };
                    match step {
                        RangeStep::Stop => {
                            self.stop_scan();
                            return Ok(());
                        }
                        RangeStep::Skip => self.pos += 1,
                        RangeStep::Accept => return Ok(()),
                    }
                }
                match page.next_cursor.as_deref() {
                    Some(next) => update_cursor(&mut self.cursor, next),
                    None => self.exhausted = true,
                }
                self.page = None;
                self.pos = 0;
            }
            if self.exhausted {
                return Ok(());
            }
            let page = if self.range.forward {
                self.snap.scan(self.cursor.as_deref(), MAX_SCAN)?
            } else {
                self.snap.scan_reverse(self.cursor.as_deref(), MAX_SCAN)?
            };
            if page.entries.is_empty() {
                self.exhausted = true;
                return Ok(());
            }
            self.page = Some(page);
            self.pos = 0;
        }
    }

    fn current_entry(&self) -> Option<&(Vec<u8>, Vec<u8>)> {
        self.page.as_ref()?.entries.get(self.pos)
    }
}

/// Streaming scanner over a single branch's `\x82br/<branch_id>\0` overlay entries.
pub struct OverlayRangeScanner<'a> {
    branch_prefix: Vec<u8>,
    pager: PagedCursor<'a>,
    initial: Option<Option<Bytes>>,
}

impl<'a> OverlayRangeScanner<'a> {
    /// Open a streaming overlay scanner for `branch_id` across `range`.
    pub fn new(snap: &'a Snapshot, branch_id: &BranchId, range: ScanRange<'a>) -> Result<Self> {
        let branch_prefix = keys::branch_overlay_prefix(branch_id);
        let pre_exhausted = branch_id.is_main() || !snap.may_contain_prefix(&branch_prefix);
        let (pager, initial_raw) = PagedCursor::init(snap, &branch_prefix, range, pre_exhausted)?;
        let initial = initial_raw.map(decode_overlay_value_owner).transpose()?;
        Ok(Self {
            branch_prefix,
            pager,
            initial,
        })
    }

    /// Returns `true` when no further overlay entries remain in `range`.
    pub fn is_exhausted(&self) -> bool {
        self.pager.is_exhausted(self.initial.is_some())
    }

    /// Advance the internal page buffer until a matching entry is ready or the scanner is exhausted.
    pub fn ensure_buffered(&mut self) -> Result<()> {
        if self.initial.is_some() {
            return Ok(());
        }
        let branch_prefix = &self.branch_prefix;
        let range = self.pager.range;
        self.pager.refill_matching(|ok, ov| {
            let Some(uk) = ok.strip_prefix(branch_prefix.as_slice()) else {
                return Ok(None);
            };
            let step = classify_range_step(&range, uk);
            if step == RangeStep::Accept {
                let _ = decode_overlay_value(ov)?;
            }
            Ok(Some(step))
        })
    }

    /// Peek the current user key without advancing.
    pub fn head_key(&self) -> Option<&[u8]> {
        if self.initial.is_some() {
            return Some(self.pager.range.start_inclusive);
        }
        let (ok, _) = self.pager.current_entry()?;
        ok.strip_prefix(self.branch_prefix.as_slice())
    }

    /// Peek the current `(user_key, Some(live_bytes) | None /* tombstone */)` without advancing.
    pub fn head_entry(&self) -> Option<(&[u8], Option<&[u8]>)> {
        if let Some(val_opt) = &self.initial {
            return Some((self.pager.range.start_inclusive, val_opt.as_deref()));
        }
        let (ok, ov) = self.pager.current_entry()?;
        let uk = ok.strip_prefix(self.branch_prefix.as_slice())?;
        let val = match decode_overlay_value(ov).ok()? {
            OverlayEntry::Live(bytes) => Some(bytes),
            OverlayEntry::Tombstone => None,
        };
        Some((uk, val))
    }

    /// Consume the current head entry.
    pub fn discard_head(&mut self) {
        if self.initial.take().is_some() {
            return;
        }
        self.pager.pos += 1;
    }
}

/// Streaming `\x82branch_hist/` scanner resolving pre-image values for historical `as_of` reads.
pub struct HistoryIter<'a> {
    snap: &'a Snapshot,
    as_of_gen: u64,
    range: ScanRange<'a>,
    hist_start: Vec<u8>,
    hist_end: Option<Vec<u8>>,
    cursor: Option<Vec<u8>>,
    exhausted: bool,
    current_uk: Option<Vec<u8>>,
    current_emitted: bool,
    pending_val: Option<Option<Vec<u8>>>,
    buf: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pos: usize,
}

impl<'a> HistoryIter<'a> {
    /// Open a streaming COW pre-image history scanner pinned to `as_of_gen`.
    pub fn new(snap: &'a Snapshot, as_of_gen: u64, range: ScanRange<'a>) -> Result<Self> {
        let hist_start = prefixed_key(BRANCH_HIST_PREFIX, range.start_inclusive);
        let hist_end = range
            .end_exclusive
            .map(|e| prefixed_key(BRANCH_HIST_PREFIX, e));

        let mut exhausted = range.is_empty() || !snap.may_contain_prefix(BRANCH_HIST_PREFIX);
        let mut cursor = None;
        if !exhausted {
            if range.forward {
                let seek = match range.after_exclusive {
                    Some(a) if a >= range.start_inclusive => {
                        let v = prefixed_key(BRANCH_HIST_PREFIX, a);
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
                            let v = prefixed_key(BRANCH_HIST_PREFIX, e);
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
            range,
            hist_start,
            hist_end,
            cursor,
            exhausted,
            current_uk: None,
            current_emitted: false,
            pending_val: None,
            buf: Vec::new(),
            pos: 0,
        })
    }

    /// Returns `true` when no further historical pre-images remain in `range`.
    pub const fn is_exhausted(&self) -> bool {
        self.exhausted && self.pos >= self.buf.len()
    }

    fn flush_reverse_pending(&mut self) {
        if let (Some(uk), Some(val_opt)) = (self.current_uk.take(), self.pending_val.take()) {
            self.buf.push((uk, val_opt));
        }
    }

    /// Advance the internal pre-image buffer until an entry is ready or the scanner is exhausted.
    pub fn ensure_buffered(&mut self) -> Result<()> {
        while self.pos >= self.buf.len() && !self.exhausted {
            self.buf.clear();
            self.pos = 0;
            let page = if self.range.forward {
                self.snap.scan(self.cursor.as_deref(), MAX_SCAN)?
            } else {
                self.snap.scan_reverse(self.cursor.as_deref(), MAX_SCAN)?
            };
            if page.entries.is_empty() {
                self.exhausted = true;
                if !self.range.forward {
                    self.flush_reverse_pending();
                }
                break;
            }
            for (hk, hv) in &page.entries {
                if self.range.forward {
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
                    if classify_range_step(&self.range, uk) != RangeStep::Accept {
                        continue;
                    }
                    if self.current_uk.as_deref() != Some(uk) {
                        update_cursor(&mut self.current_uk, uk);
                        self.current_emitted = false;
                    }
                    if !self.current_emitted && wgen > self.as_of_gen {
                        let val_opt = match decode_overlay_value(hv)? {
                            OverlayEntry::Live(bytes) => Some(bytes.to_vec()),
                            OverlayEntry::Tombstone => None,
                        };
                        self.buf.push((uk.to_vec(), val_opt));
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
                    if classify_range_step(&self.range, uk) != RangeStep::Accept {
                        continue;
                    }
                    if self.current_uk.as_deref() != Some(uk) {
                        self.flush_reverse_pending();
                        update_cursor(&mut self.current_uk, uk);
                        self.pending_val = None;
                    }
                    if wgen > self.as_of_gen {
                        let val_opt = match decode_overlay_value(hv)? {
                            OverlayEntry::Live(bytes) => Some(bytes.to_vec()),
                            OverlayEntry::Tombstone => None,
                        };
                        self.pending_val = Some(val_opt);
                    }
                }
            }
            if !self.exhausted {
                match page.next_cursor.as_deref() {
                    Some(next) => update_cursor(&mut self.cursor, next),
                    None => self.exhausted = true,
                }
            }
            if !self.range.forward && self.exhausted {
                self.flush_reverse_pending();
            }
        }
        Ok(())
    }

    /// Peek the current user key without advancing.
    pub fn head_key(&self) -> Option<&[u8]> {
        self.buf.get(self.pos).map(|(k, _)| k.as_slice())
    }

    /// Peek the current `(user_key, Some(live_bytes) | None /* tombstone */)` without advancing.
    pub fn head_entry(&self) -> Option<(&[u8], Option<&[u8]>)> {
        let (k, v) = self.buf.get(self.pos)?;
        Some((k.as_slice(), v.as_deref()))
    }

    /// Consume the current head entry.
    pub fn discard_head(&mut self) {
        self.pos += 1;
    }
}

/// Streaming scanner over the base `volume::Snapshot`, skipping internal `\x82branch*`/`\x82br/` keys.
pub struct BaseRangeScanner<'a> {
    pager: PagedCursor<'a>,
    initial: Option<Bytes>,
}

impl<'a> BaseRangeScanner<'a> {
    /// Open a streaming base-snapshot scanner across `range`.
    pub fn new(snap: &'a Snapshot, range: ScanRange<'a>) -> Result<Self> {
        let (pager, initial_raw) = PagedCursor::init(snap, &[], range, false)?;
        Ok(Self {
            pager,
            initial: initial_raw.map(Bytes::from_owner),
        })
    }

    /// Returns `true` when no further base keys remain in `range`.
    pub fn is_exhausted(&self) -> bool {
        self.pager.is_exhausted(self.initial.is_some())
    }

    /// Advance the internal page buffer until a non-internal key is ready or exhausted.
    pub fn ensure_buffered(&mut self) -> Result<()> {
        if self.initial.is_some() {
            return Ok(());
        }
        let range = self.pager.range;
        self.pager.refill_matching(|k, _| {
            let step = classify_range_step(&range, k);
            if step == RangeStep::Accept && is_internal_branch_key(k) {
                return Ok(Some(RangeStep::Skip));
            }
            Ok(Some(step))
        })
    }

    /// Peek the current user key without advancing.
    pub fn head_key(&self) -> Option<&[u8]> {
        if self.initial.is_some() {
            return Some(self.pager.range.start_inclusive);
        }
        self.pager.current_entry().map(|(k, _)| k.as_slice())
    }

    /// Peek the current `(user_key, Some(value))` without advancing.
    pub fn head_entry(&self) -> Option<(&[u8], Option<&[u8]>)> {
        if let Some(val) = &self.initial {
            return Some((self.pager.range.start_inclusive, Some(val.as_ref())));
        }
        let (k, v) = self.pager.current_entry()?;
        Some((k.as_slice(), Some(v.as_slice())))
    }

    /// Consume the current head entry.
    pub fn discard_head(&mut self) {
        if self.initial.take().is_some() {
            return;
        }
        self.pager.pos += 1;
    }
}

enum MergeLayer<'a> {
    Overlay(OverlayRangeScanner<'a>),
    History(HistoryIter<'a>),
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

    fn head_entry(&self) -> Option<(&[u8], Option<&[u8]>)> {
        match self {
            Self::Overlay(s) => s.head_entry(),
            Self::History(s) => s.head_entry(),
            Self::Base(s) => s.head_entry(),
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

/// Execute a k-way merged scan across `chain` overlays, optional `as_of_gen` history, and base snapshot.
pub(crate) fn scan_merged_layers(
    snap: &Snapshot,
    base_snapshot: Option<&Snapshot>,
    chain: &[BranchId],
    as_of_gen: u64,
    range: ScanRange<'_>,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    if range.is_empty() {
        return Ok(());
    }

    // Ordered from highest precedence (`chain[0]`) to lowest (`base`).
    let mut layers: Vec<MergeLayer<'_>> = Vec::with_capacity(chain.len() + 2);
    for bid in chain {
        let scanner = OverlayRangeScanner::new(snap, bid, range)?;
        if !scanner.is_exhausted() {
            layers.push(MergeLayer::Overlay(scanner));
        }
    }

    let pinned_base = base_snapshot.filter(|b| b.generation() == as_of_gen);
    if pinned_base.is_none()
        && snap.generation() != as_of_gen
        && snap.may_contain_prefix(BRANCH_HIST_PREFIX)
    {
        let history = HistoryIter::new(snap, as_of_gen, range)?;
        if !history.is_exhausted() {
            layers.push(MergeLayer::History(history));
        }
    }
    let base_snap = pinned_base.unwrap_or(snap);
    let base = BaseRangeScanner::new(base_snap, range)?;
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
                    if range.forward {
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
