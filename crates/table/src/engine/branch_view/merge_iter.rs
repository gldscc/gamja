//! Streaming multi-layer merge scanners for `ResolvedBranchView::scan_merged_range`.

use super::{
    history_iter::HistoryRangeScanner,
    keys::{branch_overlay_prefix, decode_overlay_value, is_internal_branch_key},
};
use crate::keys;
use contracts::branch::BranchId;
use model::Result;
use volume::{
    Snapshot,
    tree::{MAX_KEY_BYTES, MAX_SCAN},
};

#[derive(Clone, Copy)]
pub(super) struct ScanRange<'a> {
    pub(super) start_inclusive: &'a [u8],
    pub(super) end_exclusive: Option<&'a [u8]>,
    pub(super) after_exclusive: Option<&'a [u8]>,
    pub(super) forward: bool,
}

impl<'a> ScanRange<'a> {
    pub(super) fn is_empty(&self) -> bool {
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

    pub(super) fn reverse_upper_bound(&self) -> Option<&'a [u8]> {
        match (self.end_exclusive, self.after_exclusive) {
            (Some(e), Some(a)) => Some(if e < a { e } else { a }),
            (Some(e), None) => Some(e),
            (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }
}

pub(super) fn clamp_forward_cursor(key: &[u8]) -> Vec<u8> {
    if key.len() <= MAX_KEY_BYTES {
        key.to_vec()
    } else {
        key[..MAX_KEY_BYTES].to_vec()
    }
}

pub(super) fn clamp_reverse_cursor(key: &[u8]) -> Option<Vec<u8>> {
    if key.len() <= MAX_KEY_BYTES {
        Some(key.to_vec())
    } else {
        keys::prefix_end(&key[..MAX_KEY_BYTES])
    }
}

pub(super) enum MergeLayer<'a> {
    Overlay(OverlayRangeScanner<'a>),
    History(HistoryRangeScanner<'a>),
    Base(BaseRangeScanner<'a>),
}

impl MergeLayer<'_> {
    pub(super) fn ensure_buffered(&mut self) -> Result<()> {
        match self {
            Self::Overlay(s) => s.ensure_buffered(),
            Self::History(s) => s.ensure_buffered(),
            Self::Base(s) => s.ensure_buffered(),
        }
    }

    pub(super) fn head_key(&self) -> Option<&[u8]> {
        match self {
            Self::Overlay(s) => s.head_key(),
            Self::History(s) => s.head_key(),
            Self::Base(s) => s.head_key(),
        }
    }

    pub(super) fn take_head(&mut self) -> (Vec<u8>, Option<Vec<u8>>) {
        match self {
            Self::Overlay(s) => s.take_head(),
            Self::History(s) => s.take_head(),
            Self::Base(s) => s.take_head(),
        }
    }

    pub(super) fn discard_head(&mut self) {
        match self {
            Self::Overlay(s) => s.discard_head(),
            Self::History(s) => s.discard_head(),
            Self::Base(s) => s.discard_head(),
        }
    }
}

pub(super) struct OverlayRangeScanner<'a> {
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
    pub(super) fn new(
        snap: &'a Snapshot,
        branch_id: &BranchId,
        range: ScanRange<'_>,
    ) -> Result<Self> {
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

    pub(super) const fn is_exhausted(&self) -> bool {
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

pub(super) struct BaseRangeScanner<'a> {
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
    pub(super) fn new(snap: &'a Snapshot, range: ScanRange<'_>) -> Result<Self> {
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

    pub(super) const fn is_exhausted(&self) -> bool {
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
