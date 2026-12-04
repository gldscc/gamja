use super::range::{PagedCursor, RangeStep, ScanRange, classify_range_step};
use crate::keys::{
    self, OverlayEntry, decode_overlay_value, decode_overlay_value_owner, is_internal_branch_key,
};
use bytes::Bytes;
use contracts::branch::BranchId;
use model::{Error, Result};
use volume::Snapshot;

/// Borrowed `(user_key, Some(live_bytes) | None /* tombstone */)` yielded by branch scanners.
pub type HeadEntry<'a> = (&'a [u8], Option<&'a [u8]>);

/// Streaming scanner over a single branch's `\x82br/<branch_id>\0` overlay entries.
pub struct RangeScanner<'a> {
    branch_prefix: Vec<u8>,
    pager: PagedCursor<'a>,
    initial: Option<Option<Bytes>>,
}

impl<'a> RangeScanner<'a> {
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
    pub fn head_entry(&self) -> Result<Option<HeadEntry<'_>>> {
        if let Some(val_opt) = &self.initial {
            return Ok(Some((self.pager.range.start_inclusive, val_opt.as_deref())));
        }
        let Some((ok, ov)) = self.pager.current_entry() else {
            return Ok(None);
        };
        let Some(uk) = ok.strip_prefix(self.branch_prefix.as_slice()) else {
            return Err(Error::corruption(
                "overlay scanner encountered key outside branch overlay prefix",
            ));
        };
        let val = match decode_overlay_value(ov)? {
            OverlayEntry::Live(bytes) => Some(bytes),
            OverlayEntry::Tombstone => None,
        };
        Ok(Some((uk, val)))
    }

    /// Consume the current head entry.
    pub fn discard_head(&mut self) {
        if self.initial.take().is_some() {
            return;
        }
        self.pager.pos += 1;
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
