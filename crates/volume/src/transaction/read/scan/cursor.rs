//! Budget-leased row cursor stepping, scan lease accounting, and overlay range iterator helpers.

use std::mem::size_of;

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
    pub(super) after: Option<&'a [u8]>,
    pub(super) end_exclusive: Option<&'a [u8]>,
    pub(super) limit: usize,
    pub(super) max_result_bytes: usize,
    pub(super) lease: &'a mut Lease,
    pub(super) entries: &'a mut Vec<(Vec<u8>, Vec<u8>)>,
}

pub(in crate::transaction) fn next_row(
    reader: &impl PageRead,
    inner: &Inner,
    cursor: &mut tree::Cursor,
) -> Result<Option<Row>> {
    next_row_where(reader, inner, cursor, |_| true)
}

pub(in crate::transaction) fn next_row_where(
    reader: &impl PageRead,
    inner: &Inner,
    cursor: &mut tree::Cursor,
    include: impl FnMut(&[u8]) -> bool,
) -> Result<Option<Row>> {
    let budget = &inner.budget;
    let mut lease = inner.reserve(
        tree::MAX_KEY_BYTES + tree::MAX_VALUE_BYTES + ALLOCATION_OVERHEAD,
        Class::General,
    )?;
    match cursor.next_where(reader, include)? {
        None => Ok(None),
        Some((key, value)) => {
            let charged = key
                .capacity()
                .checked_add(value.capacity())
                .and_then(|bytes| bytes.checked_add(ALLOCATION_OVERHEAD))
                .ok_or_else(crate::budget::exhausted)?;
            if charged > budget.limits().max_result_bytes {
                return Err(crate::budget::exhausted());
            }
            lease.resize(charged)?;
            Ok(Some(Row { key, value, lease }))
        }
    }
}

pub(in crate::transaction) fn retain_row(inner: &Inner, key: &[u8], value: &[u8]) -> Result<Row> {
    let charged = key
        .len()
        .checked_add(value.len())
        .and_then(|n| n.checked_add(ALLOCATION_OVERHEAD))
        .ok_or_else(crate::budget::exhausted)?;
    if charged > inner.budget.limits().max_result_bytes {
        return Err(crate::budget::exhausted());
    }
    let lease = inner.reserve(charged, Class::General)?;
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
    after: Option<&[u8]>,
) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
    if let Some(a) = after
        && a >= prefix
    {
        overlay.range_scan(Some(a), false)
    } else {
        overlay.range_scan_from(prefix)
    }
}
