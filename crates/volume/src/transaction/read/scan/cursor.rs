//! Budget-leased row cursor stepping, scan lease accounting, and overlay range iterator helpers.

use std::{mem::size_of, ops::Bound};

use super::{ALLOCATION_OVERHEAD, Scan};
use crate::{
    Result,
    budget::{Class, Lease},
    page::PageRead,
    transaction::{Inner, Row, delta_overlay::OverlaySnapshot},
    tree,
};

pub(super) struct PrefixScanState<'a> {
    pub(super) prefix: &'a [u8],
    pub(super) cursor: Option<&'a [u8]>,
    pub(super) opposite: Bound<&'a [u8]>,
    pub(super) reverse: bool,
    pub(super) limit: usize,
    pub(super) max_result_bytes: usize,
    pub(super) lease: &'a mut Lease,
    pub(super) entries: &'a mut Vec<(Vec<u8>, Vec<u8>)>,
}

pub(in crate::transaction) fn is_bounded_range_empty(
    prefix: &[u8],
    cursor: Option<&[u8]>,
    opposite: Bound<&[u8]>,
    reverse: bool,
) -> bool {
    if reverse {
        cursor.is_some_and(|b| b <= prefix)
            || match opposite {
                Bound::Unbounded => false,
                Bound::Included(l) | Bound::Excluded(l) => {
                    (l >= prefix && !l.starts_with(prefix)) || cursor.is_some_and(|b| b <= l)
                }
            }
    } else {
        cursor.is_some_and(|a| a >= prefix && !a.starts_with(prefix))
            || match opposite {
                Bound::Unbounded => false,
                Bound::Excluded(u) => u <= prefix || cursor.is_some_and(|a| a >= u),
                Bound::Included(u) => u < prefix || cursor.is_some_and(|a| a >= u),
            }
    }
}

pub(in crate::transaction) fn bounded_overlay_bounds<'a>(
    prefix: &'a [u8],
    cursor: Option<&'a [u8]>,
    opposite: Bound<&'a [u8]>,
    reverse: bool,
    prefix_succ: Option<&'a [u8]>,
) -> (Bound<&'a [u8]>, Bound<&'a [u8]>) {
    if reverse {
        let lower = match opposite {
            Bound::Included(l) if l >= prefix => Bound::Included(l),
            Bound::Excluded(l) if l >= prefix => Bound::Excluded(l),
            _ => Bound::Included(prefix),
        };
        let upper = match (cursor, prefix_succ) {
            (Some(b), Some(s)) => Bound::Excluded(if b <= s { b } else { s }),
            (Some(b), None) => Bound::Excluded(b),
            (None, Some(s)) => Bound::Excluded(s),
            (None, None) => Bound::Unbounded,
        };
        (lower, upper)
    } else {
        let lower = match cursor {
            Some(a) if a >= prefix => Bound::Excluded(a),
            _ => Bound::Included(prefix),
        };
        let upper = match (opposite, prefix_succ) {
            (Bound::Unbounded, Some(s)) => Bound::Excluded(s),
            (Bound::Included(u), Some(s)) if u >= s => Bound::Excluded(s),
            (Bound::Excluded(u), Some(s)) if u > s => Bound::Excluded(s),
            (other, _) => other,
        };
        (lower, upper)
    }
}

pub(in crate::transaction) fn materialize_candidate(
    reader: &impl PageRead,
    inner: &Inner,
    candidate: tree::RowCandidate,
) -> Result<Row> {
    let charged = Row::charge(inner, candidate.key.len(), candidate.value_len())?;
    let mut lease = inner.reserve(charged, Class::General)?;
    let (key, value) = candidate.materialize(reader)?;
    let actual = Row::charge(inner, key.capacity(), value.capacity())?;
    if actual > lease.bytes() {
        lease.merge(inner.reserve(actual - lease.bytes(), Class::General)?);
    } else {
        lease.resize(actual)?;
    }
    Ok(Row { key, value, lease })
}

pub(in crate::transaction) fn next_row(
    reader: &impl PageRead,
    inner: &Inner,
    cursor: &mut tree::Cursor,
) -> Result<Option<Row>> {
    next_row_where(reader, inner, cursor, |_| true)
}

/// Raw scans admit the maximum possible row before advancing a tree cursor.
pub(in crate::transaction) fn reserve_raw_scan_row(inner: &Inner) -> Result<Lease> {
    inner.reserve(
        tree::MAX_KEY_BYTES + tree::MAX_VALUE_BYTES + ALLOCATION_OVERHEAD,
        Class::General,
    )
}

pub(in crate::transaction) fn next_row_where(
    reader: &impl PageRead,
    inner: &Inner,
    cursor: &mut tree::Cursor,
    include: impl FnMut(&[u8]) -> bool,
) -> Result<Option<Row>> {
    let mut lease = reserve_raw_scan_row(inner)?;
    match cursor.next_where(reader, include)? {
        None => Ok(None),
        Some((key, value)) => {
            lease.resize(Row::charge(inner, key.capacity(), value.capacity())?)?;
            Ok(Some(Row { key, value, lease }))
        }
    }
}

#[cfg(any(test, feature = "test-fast-sync"))]
std::thread_local! {
    static OVERLAY_ROW_MATERIALIZATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-fast-sync"))]
pub fn overlay_row_materializations() -> usize {
    OVERLAY_ROW_MATERIALIZATIONS.with(std::cell::Cell::get)
}

pub(in crate::transaction) fn retain_row(inner: &Inner, key: &[u8], value: &[u8]) -> Result<Row> {
    let charged = Row::charge(inner, key.len(), value.len())?;
    let lease = inner.reserve(charged, Class::General)?;
    #[cfg(any(test, feature = "test-fast-sync"))]
    OVERLAY_ROW_MATERIALIZATIONS.with(|count| count.set(count.get() + 1));
    Ok(Row {
        key: key.to_vec(),
        value: value.to_vec(),
        lease,
    })
}

pub(super) fn reserve_scan_lease(inner: &Inner, limit: usize) -> Result<Lease> {
    let base = size_of::<tree::ScanPage>()
        + limit * size_of::<(Vec<u8>, Vec<u8>)>()
        + tree::MAX_KEY_BYTES
        + ALLOCATION_OVERHEAD;
    inner.reserve(base, Class::General)
}

pub(super) fn push_scan_row(
    lease: &mut Lease,
    entries: &mut Vec<(Vec<u8>, Vec<u8>)>,
    row: Row,
    max_result_bytes: usize,
) -> Result<()> {
    if lease
        .bytes()
        .checked_sub(tree::MAX_KEY_BYTES)
        .and_then(|bytes| bytes.checked_add(row.lease.bytes()))
        .is_none_or(|bytes| bytes > max_result_bytes)
    {
        return Err(crate::budget::exhausted());
    }
    entries.push((row.key, row.value));
    lease.merge(row.lease);
    Ok(())
}

pub(super) fn finalize_scan(
    mut lease: Lease,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    more: bool,
    max_result_bytes: usize,
) -> Result<Scan> {
    let next_cursor = if more {
        entries.last().map(|(key, _)| key.clone())
    } else {
        None
    };
    let actual =
        lease.bytes() - tree::MAX_KEY_BYTES + next_cursor.as_ref().map_or(0, Vec::capacity);
    if actual > max_result_bytes {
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

pub(super) fn prefix_overlay_iter<'a>(
    overlay: &'a OverlaySnapshot,
    prefix: &[u8],
    cursor: Option<&[u8]>,
    opposite: Bound<&[u8]>,
    reverse: bool,
) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
    let succ = tree::prefix_successor(prefix);
    let bounds = bounded_overlay_bounds(prefix, cursor, opposite, reverse, succ.as_deref());
    overlay.range_scan_bounded(bounds, reverse)
}
