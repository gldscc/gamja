//! Streaming multi-layer merge scanners for `ResolvedBranchView::scan_merged_range`.

use super::{
    history_iter::HistoryRangeScanner,
    keys::{
        branch_overlay_prefix, decode_overlay_value, decode_overlay_value_owner,
        is_internal_branch_key,
    },
};
use crate::keys;
use bytes::Bytes;
use contracts::branch::BranchId;
use model::Result;
use volume::{
    Scan, Snapshot,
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

pub(super) fn update_cursor(cursor: &mut Option<Vec<u8>>, next: &[u8]) {
    match cursor {
        Some(buf) => {
            buf.clear();
            buf.extend_from_slice(next);
        }
        None => *cursor = Some(next.to_vec()),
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

    pub(super) fn head_entry(&self) -> Option<(&[u8], Option<&[u8]>)> {
        match self {
            Self::Overlay(s) => s.head_entry(),
            Self::History(s) => s.head_entry(),
            Self::Base(s) => s.head_entry(),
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
    range: ScanRange<'a>,
    cursor: Option<Vec<u8>>,
    exhausted: bool,
    initial: Option<Option<Bytes>>,
    page: Option<Scan>,
    pos: usize,
}

impl<'a> OverlayRangeScanner<'a> {
    pub(super) fn new(
        snap: &'a Snapshot,
        branch_id: &BranchId,
        range: ScanRange<'a>,
    ) -> Result<Self> {
        let branch_prefix = branch_overlay_prefix(branch_id);
        let mut initial = None;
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
                            initial = Some(decode_overlay_value_owner(raw)?);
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
            range,
            cursor,
            exhausted,
            initial,
            page: None,
            pos: 0,
        })
    }

    pub(super) fn is_exhausted(&self) -> bool {
        self.exhausted
            && self.initial.is_none()
            && self
                .page
                .as_ref()
                .is_none_or(|p| self.pos >= p.entries.len())
    }

    fn ensure_buffered(&mut self) -> Result<()> {
        if self.initial.is_some() {
            return Ok(());
        }
        loop {
            if let Some(page) = &self.page {
                while self.pos < page.entries.len() {
                    let (ok, ov) = &page.entries[self.pos];
                    let Some(uk) = ok.strip_prefix(self.branch_prefix.as_slice()) else {
                        self.exhausted = true;
                        self.page = None;
                        self.pos = 0;
                        return Ok(());
                    };
                    if self.range.forward {
                        if self.range.end_exclusive.is_some_and(|e| uk >= e) {
                            self.exhausted = true;
                            self.page = None;
                            self.pos = 0;
                            return Ok(());
                        }
                        if uk < self.range.start_inclusive
                            || self.range.after_exclusive.is_some_and(|a| uk <= a)
                        {
                            self.pos += 1;
                            continue;
                        }
                    } else {
                        if uk < self.range.start_inclusive {
                            self.exhausted = true;
                            self.page = None;
                            self.pos = 0;
                            return Ok(());
                        }
                        if self.range.end_exclusive.is_some_and(|e| uk >= e)
                            || self.range.after_exclusive.is_some_and(|a| uk >= a)
                        {
                            self.pos += 1;
                            continue;
                        }
                    }
                    let _ = decode_overlay_value(ov)?;
                    return Ok(());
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

    fn head_key(&self) -> Option<&[u8]> {
        if self.initial.is_some() {
            return Some(self.range.start_inclusive);
        }
        let page = self.page.as_ref()?;
        let (ok, _) = page.entries.get(self.pos)?;
        ok.strip_prefix(self.branch_prefix.as_slice())
    }

    fn head_entry(&self) -> Option<(&[u8], Option<&[u8]>)> {
        if let Some(val_opt) = &self.initial {
            return Some((self.range.start_inclusive, val_opt.as_deref()));
        }
        let page = self.page.as_ref()?;
        let (ok, ov) = page.entries.get(self.pos)?;
        let uk = ok.strip_prefix(self.branch_prefix.as_slice())?;
        let val = decode_overlay_value(ov).ok()?;
        Some((uk, val))
    }

    fn discard_head(&mut self) {
        if self.initial.take().is_some() {
            return;
        }
        self.pos += 1;
    }
}

pub(super) struct BaseRangeScanner<'a> {
    snap: &'a Snapshot,
    range: ScanRange<'a>,
    cursor: Option<Vec<u8>>,
    exhausted: bool,
    initial: Option<Bytes>,
    page: Option<Scan>,
    pos: usize,
}

impl<'a> BaseRangeScanner<'a> {
    pub(super) fn new(snap: &'a Snapshot, range: ScanRange<'a>) -> Result<Self> {
        let mut initial = None;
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
                            initial = Some(Bytes::from_owner(val));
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
            range,
            cursor,
            exhausted,
            initial,
            page: None,
            pos: 0,
        })
    }

    pub(super) fn is_exhausted(&self) -> bool {
        self.exhausted
            && self.initial.is_none()
            && self
                .page
                .as_ref()
                .is_none_or(|p| self.pos >= p.entries.len())
    }

    fn ensure_buffered(&mut self) -> Result<()> {
        if self.initial.is_some() {
            return Ok(());
        }
        loop {
            if let Some(page) = &self.page {
                while self.pos < page.entries.len() {
                    let (k, _) = &page.entries[self.pos];
                    if self.range.forward {
                        if self.range.end_exclusive.is_some_and(|e| k.as_slice() >= e) {
                            self.exhausted = true;
                            self.page = None;
                            self.pos = 0;
                            return Ok(());
                        }
                        if k.as_slice() < self.range.start_inclusive
                            || self
                                .range
                                .after_exclusive
                                .is_some_and(|a| k.as_slice() <= a)
                        {
                            self.pos += 1;
                            continue;
                        }
                    } else {
                        if k.as_slice() < self.range.start_inclusive {
                            self.exhausted = true;
                            self.page = None;
                            self.pos = 0;
                            return Ok(());
                        }
                        if self.range.end_exclusive.is_some_and(|e| k.as_slice() >= e)
                            || self
                                .range
                                .after_exclusive
                                .is_some_and(|a| k.as_slice() >= a)
                        {
                            self.pos += 1;
                            continue;
                        }
                    }
                    if is_internal_branch_key(k) {
                        self.pos += 1;
                        continue;
                    }
                    return Ok(());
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

    fn head_key(&self) -> Option<&[u8]> {
        if self.initial.is_some() {
            return Some(self.range.start_inclusive);
        }
        let page = self.page.as_ref()?;
        page.entries.get(self.pos).map(|(k, _)| k.as_slice())
    }

    fn head_entry(&self) -> Option<(&[u8], Option<&[u8]>)> {
        if let Some(val) = &self.initial {
            return Some((self.range.start_inclusive, Some(val.as_ref())));
        }
        let page = self.page.as_ref()?;
        let (k, v) = page.entries.get(self.pos)?;
        Some((k.as_slice(), Some(v.as_slice())))
    }

    fn discard_head(&mut self) {
        if self.initial.take().is_some() {
            return;
        }
        self.pos += 1;
    }
}
