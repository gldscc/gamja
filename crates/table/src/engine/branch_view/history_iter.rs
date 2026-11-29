//! Streaming `\x82branch_hist/` scanner for historical `as_of` branch reads.

use super::{
    keys::{BRANCH_HIST_PREFIX, decode_branch_hist_key, decode_overlay_value},
    merge_iter::{ScanRange, clamp_forward_cursor, clamp_reverse_cursor},
};
use crate::keys;
use model::Result;
use volume::{Snapshot, tree::MAX_SCAN};

pub(super) struct HistoryRangeScanner<'a> {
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
    pub(super) fn new(snap: &'a Snapshot, as_of_gen: u64, range: ScanRange<'_>) -> Result<Self> {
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

    pub(super) const fn is_exhausted(&self) -> bool {
        self.exhausted && self.pos >= self.buf.len()
    }

    fn flush_reverse_pending(&mut self) {
        if let (Some(uk), Some(val_opt)) = (self.current_uk.take(), self.pending_val.take()) {
            self.buf.push((uk, val_opt));
        }
    }

    pub(super) fn ensure_buffered(&mut self) -> Result<()> {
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

    pub(super) fn head_key(&self) -> Option<&[u8]> {
        self.buf.get(self.pos).map(|(k, _)| k.as_slice())
    }

    pub(super) fn take_head(&mut self) -> (Vec<u8>, Option<Vec<u8>>) {
        let entry = std::mem::take(&mut self.buf[self.pos]);
        self.pos += 1;
        entry
    }

    pub(super) fn discard_head(&mut self) {
        self.pos += 1;
    }
}
