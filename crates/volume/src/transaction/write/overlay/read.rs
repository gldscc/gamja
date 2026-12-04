use super::super::super::{Inner, Scan, read};
use super::Overlay;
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
        if limit == 0
            || limit > tree::MAX_SCAN
            || after.is_some_and(|key| key.len() > tree::MAX_KEY_BYTES)
        {
            return Err(crate::Error::InvalidArgument(
                "invalid overlay scan bound/limit".into(),
            ));
        }
        let base_charge = size_of::<tree::ScanPage>()
            + limit * size_of::<(Vec<u8>, Vec<u8>)>()
            + tree::MAX_KEY_BYTES
            + read::ALLOCATION_OVERHEAD;
        let mut lease = inner.reserve(base_charge, Class::General)?;
        let mut entries = Vec::with_capacity(limit);
        let mut cursor = if reverse {
            base.cursor_reverse(after)?
        } else {
            base.cursor(after)?
        };
        let bounds = if reverse {
            (
                Bound::Unbounded,
                after.map_or(Bound::Unbounded, Bound::Excluded),
            )
        } else {
            (
                after.map_or(Bound::Unbounded, Bound::Excluded),
                Bound::Unbounded,
            )
        };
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
        let mut stored = None;
        while entries.len() < limit {
            if stored.is_none() {
                stored = read::next_row_where(reader, inner, &mut cursor, |key| {
                    !self.entries.contains_key(key)
                })?;
            }
            let row = match (overlay, stored.take()) {
                (Some((key, value)), Some(stored_row)) => {
                    let take_overlay = if reverse {
                        key.as_slice() > stored_row.key.as_slice()
                    } else {
                        key.as_slice() < stored_row.key.as_slice()
                    };
                    if take_overlay {
                        stored = Some(stored_row);
                        let row = read::retain_row(inner, key, value)?;
                        overlay = next_overlay();
                        row
                    } else {
                        stored_row
                    }
                }
                (Some((key, value)), None) => {
                    let row = read::retain_row(inner, key, value)?;
                    overlay = next_overlay();
                    row
                }
                (None, Some(stored_row)) => stored_row,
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
            && (overlay.is_some()
                || stored.is_some()
                || read::next_row_where(reader, inner, &mut cursor, |key| {
                    !self.entries.contains_key(key)
                })?
                .is_some());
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
