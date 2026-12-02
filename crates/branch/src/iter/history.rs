use super::range::{
    RangeStep, ScanRange, clamp_forward_cursor, clamp_reverse_cursor, classify_range_step,
    prefixed_key, update_cursor,
};
use crate::keys::{self, HIST, OverlayEntry, decode_branch_hist_key, decode_overlay_value};
use model::Result;
use volume::{Snapshot, tree::MAX_SCAN};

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
        let hist_start = prefixed_key(HIST, range.start_inclusive);
        let hist_end = range.end_exclusive.map(|e| prefixed_key(HIST, e));

        let mut exhausted = range.is_empty() || !snap.may_contain_prefix(HIST);
        let mut cursor = None;
        if !exhausted {
            if range.forward {
                let seek = match range.after_exclusive {
                    Some(a) if a >= range.start_inclusive => {
                        let v = prefixed_key(HIST, a);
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
                            let v = prefixed_key(HIST, e);
                            clamp_reverse_cursor(&v).or_else(|| keys::prefix_end(HIST))
                        }
                        None => keys::prefix_end(HIST),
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
                    if !hk.starts_with(HIST)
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
                    if !hk.starts_with(HIST) || hk.as_slice() < self.hist_start.as_slice() {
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
