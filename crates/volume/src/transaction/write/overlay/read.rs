use super::super::super::{Inner, Scan, read};
use super::{super::read::ScanRange, Overlay};
use crate::{Result, budget::Class, page::PageRead, tree};
use std::{mem::size_of, ops::Bound};

impl Overlay {
    pub fn scan(
        &self,
        base: &tree::Tree,
        reader: &impl PageRead,
        inner: &Inner,
        after: Option<&[u8]>,
        limit: usize,
        reverse: bool,
    ) -> Result<Scan> {
        self.scan_bounded(
            base,
            reader,
            inner,
            ScanRange {
                prefix: &[],
                cursor_key: after,
                opposite: Bound::Unbounded,
                limit,
                reverse,
            },
        )
    }

    pub fn scan_bounded(
        &self,
        base: &tree::Tree,
        reader: &impl PageRead,
        inner: &Inner,
        range: ScanRange<'_>,
    ) -> Result<Scan> {
        let ScanRange {
            prefix,
            cursor_key,
            opposite,
            limit,
            reverse,
        } = range;
        let opposite_key = match opposite {
            Bound::Included(key) | Bound::Excluded(key) => Some(key),
            Bound::Unbounded => None,
        };
        if limit == 0
            || limit > tree::MAX_SCAN
            || prefix.len() > tree::MAX_KEY_BYTES
            || cursor_key.is_some_and(|key| key.len() > tree::MAX_KEY_BYTES)
            || opposite_key.is_some_and(|key| key.len() > tree::MAX_KEY_BYTES)
        {
            return Err(crate::Error::InvalidArgument(
                "invalid overlay scan bound/limit".into(),
            ));
        }
        let is_raw = prefix.is_empty() && matches!(opposite, Bound::Unbounded);
        if !is_raw && read::is_bounded_range_empty(prefix, cursor_key, opposite, reverse) {
            let lease = inner.reserve(read::ALLOCATION_OVERHEAD, Class::General)?;
            return Ok(Scan {
                page: tree::ScanPage {
                    entries: Vec::new(),
                    next_cursor: None,
                },
                _lease: lease,
            });
        }
        let base_charge = size_of::<tree::ScanPage>()
            + limit * size_of::<(Vec<u8>, Vec<u8>)>()
            + tree::MAX_KEY_BYTES
            + read::ALLOCATION_OVERHEAD;
        let mut lease = inner.reserve(base_charge, Class::General)?;
        let mut entries = Vec::with_capacity(limit);
        let mut cursor = if reverse {
            base.cursor_prefix_reverse(prefix, cursor_key)?
        } else {
            base.cursor_prefix(prefix, cursor_key)?
        };
        let succ = tree::prefix_successor(prefix);
        let bounds =
            read::bounded_overlay_bounds(prefix, cursor_key, opposite, reverse, succ.as_deref());
        let mut range = self.entries.range::<[u8], _>(bounds);
        let mut next_overlay = || loop {
            let row = if reverse {
                range.next_back()
            } else {
                range.next()
            };
            match row {
                Some((key, Some(value))) => return Some((key, value)),
                Some((_, None)) => continue,
                None => return None,
            }
        };
        let mut overlay = next_overlay();
        let mut stored: Option<tree::RowCandidate> = None;
        let next_stored = |cursor: &mut tree::Cursor| {
            // Keep the established raw scan admission contract: an unrestricted scan
            // reserves a worst-case row before probing, even at EOF. Bounded scans
            // admit only selected rows; neither probe materializes an unused value.
            let _raw_probe = if is_raw {
                Some(read::reserve_raw_scan_row(inner)?)
            } else {
                None
            };
            cursor.next_bounded_candidate_where(reader, prefix, opposite, |key| {
                !self.entries.contains_key(key)
            })
        };
        while entries.len() < limit {
            if stored.is_none() {
                stored = next_stored(&mut cursor)?;
            }
            let row = match (overlay, stored.take()) {
                (Some((key, value)), Some(stored_candidate)) => {
                    let take_overlay = if reverse {
                        key.as_slice() > stored_candidate.key.as_slice()
                    } else {
                        key.as_slice() < stored_candidate.key.as_slice()
                    };
                    if take_overlay {
                        stored = Some(stored_candidate);
                        let row = read::retain_row(inner, key, value)?;
                        overlay = next_overlay();
                        row
                    } else {
                        read::materialize_candidate(reader, inner, stored_candidate)?
                    }
                }
                (Some((key, value)), None) => {
                    let row = read::retain_row(inner, key, value)?;
                    overlay = next_overlay();
                    row
                }
                (None, Some(stored_candidate)) => {
                    read::materialize_candidate(reader, inner, stored_candidate)?
                }
                (None, None) => break,
            };
            if lease
                .bytes()
                .checked_sub(tree::MAX_KEY_BYTES)
                .and_then(|n| n.checked_add(row.lease.bytes()))
                .is_none_or(|n| n > inner.budget.limits().max_result_bytes)
            {
                return Err(crate::budget::exhausted());
            }
            entries.push((row.key, row.value));
            lease.merge(row.lease);
        }
        let more = entries.len() == limit
            && (overlay.is_some() || stored.is_some() || next_stored(&mut cursor)?.is_some());
        let next_cursor = if more {
            entries.last().map(|(key, _)| key.clone())
        } else {
            None
        };
        let actual =
            lease.bytes() - tree::MAX_KEY_BYTES + next_cursor.as_ref().map_or(0, Vec::capacity);
        if actual > inner.budget.limits().max_result_bytes {
            return Err(crate::budget::exhausted());
        }
        lease.resize(actual)?;
        Ok(Scan {
            page: tree::ScanPage {
                entries,
                next_cursor,
            },
            _lease: lease,
        })
    }
}
