use std::{fmt, mem::size_of, ops::Deref};

use super::super::{Inner, Row, delta_overlay::OverlaySnapshot};
use crate::{
    Address, Error, PAGE_BYTES, Result,
    budget::{Class, Lease},
    device::SnapshotReader,
    page::PageRead,
    tree::{self, Tree},
};

pub(in crate::transaction) const ALLOCATION_OVERHEAD: usize = 128;

pub(in crate::transaction) fn read_payload(
    inner: &Inner,
    reader: &SnapshotReader,
    address: Address,
    output: &mut [u8],
) -> Result<()> {
    let started = std::time::Instant::now();
    let result = (|| {
        if output.len() > inner.budget.limits().max_transfer_bytes {
            return Err(Error::InvalidArgument(
                "raw read transfer exceeds configured bound",
            ));
        }
        let _working = inner.reserve(PAGE_BYTES + ALLOCATION_OVERHEAD, Class::General)?;
        if crate::journal::is_segment_address(address) {
            return inner.read_journal_segment(address, output);
        }
        reader.read_at(address, output)
    })();
    inner.metrics.observe(
        false,
        if result.is_ok() {
            output.len() as u64
        } else {
            0
        },
        started.elapsed(),
        result.is_err(),
    );
    result
}

pub struct Value {
    bytes: Vec<u8>,
    _lease: Lease,
}
// Locked bytes1.12.1 from_owner uses repr(C) { AtomicUsize, T }. The existing
// result margin covers that requested box layout; it does not bound allocator RSS.
#[repr(C)]
struct SharedValueOwnerLayout {
    _refs: std::sync::atomic::AtomicUsize,
    _value: Value,
}
const _: () = assert!(std::mem::size_of::<SharedValueOwnerLayout>() <= ALLOCATION_OVERHEAD);
const _: () = assert!(std::mem::align_of::<Value>() <= std::mem::align_of::<usize>());
impl Value {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}
impl Deref for Value {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}
impl AsRef<[u8]> for Value {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Value")
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// Borrow fields through Deref; ownership cannot be extracted while releasing its budget lease.
pub struct Scan {
    pub(in crate::transaction) page: tree::ScanPage,
    pub(in crate::transaction) _lease: Lease,
}
impl Deref for Scan {
    type Target = tree::ScanPage;
    fn deref(&self) -> &Self::Target {
        &self.page
    }
}
impl fmt::Debug for Scan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scan")
            .field("entries", &self.page.entries.len())
            .finish()
    }
}

pub(in crate::transaction) fn get_value(
    tree: &Tree,
    reader: &impl PageRead,
    inner: &Inner,
    key: &[u8],
) -> Result<Option<Value>> {
    if key.len() > tree::MAX_KEY_BYTES {
        return Err(Error::InvalidArgument("raw key exceeds tree limit"));
    }
    let budget = &inner.budget;
    let mut reserved = None;
    let bytes = tree.get_reserved(reader, key, |length| {
        let charged = value_charge(length, budget.limits().max_result_bytes)?;
        reserved = Some(inner.reserve(charged, Class::General)?);
        Ok(())
    })?;
    match bytes {
        None => Ok(None),
        Some(bytes) => {
            let mut lease = reserved
                .ok_or_else(|| Error::Corruption("missing tree value reservation".into()))?;
            let charged = value_charge(bytes.capacity(), budget.limits().max_result_bytes)?;
            lease.resize(charged)?;
            Ok(Some(Value {
                bytes,
                _lease: lease,
            }))
        }
    }
}

fn value_charge(length: usize, limit: usize) -> Result<usize> {
    length
        .checked_add(ALLOCATION_OVERHEAD)
        .filter(|&charged| charged <= limit)
        .ok_or_else(crate::budget::exhausted)
}

pub(in crate::transaction) fn retain_value(inner: &Inner, bytes: &[u8]) -> Result<Value> {
    if bytes.len() > tree::MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument("retained bytes exceed value limit"));
    }
    let reserved = bytes
        .len()
        .checked_add(ALLOCATION_OVERHEAD)
        .ok_or_else(crate::budget::exhausted)?;
    if reserved > inner.budget.limits().max_result_bytes {
        return Err(crate::budget::exhausted());
    }
    let mut lease = inner.reserve(reserved, Class::General)?;
    let bytes = bytes.to_vec();
    lease.resize(bytes.capacity() + ALLOCATION_OVERHEAD)?;
    Ok(Value {
        bytes,
        _lease: lease,
    })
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

pub(in crate::transaction) fn collect_scan_prefix(
    snapshot: &super::Snapshot,
    prefix: &[u8],
    after: Option<&[u8]>,
    limit: usize,
) -> Result<Scan> {
    let tree = &snapshot.tree;
    let filter = &snapshot.filter;
    let overlay = &snapshot.overlay;
    let inner = &snapshot.inner;
    let reader = snapshot;
    if limit == 0
        || limit > tree::MAX_SCAN
        || prefix.len() > tree::MAX_KEY_BYTES
        || after.is_some_and(|key| key.len() > tree::MAX_KEY_BYTES)
    {
        return Err(Error::InvalidArgument(
            "raw scan must contain 1..=128 entries",
        ));
    }
    if after.is_some_and(|a| a >= prefix && !a.starts_with(prefix))
        || (!overlay.has_live_prefix(prefix) && !filter.may_contain_prefix(prefix))
    {
        let lease = inner.reserve(ALLOCATION_OVERHEAD, Class::General)?;
        return Ok(Scan {
            page: tree::ScanPage {
                entries: Vec::new(),
                next_cursor: None,
            },
            _lease: lease,
        });
    }

    let base = size_of::<tree::ScanPage>()
        + limit * size_of::<(Vec<u8>, Vec<u8>)>()
        + tree::MAX_KEY_BYTES
        + ALLOCATION_OVERHEAD;
    let budget = &inner.budget;
    let mut lease = inner.reserve(base, Class::General)?;
    let mut entries = Vec::with_capacity(limit);
    let tree_may_have = filter.may_contain_prefix(prefix);

    let next_tree_row = |cursor: &mut tree::Cursor, skip_overlay: bool| {
        cursor.next_prefix_where(reader, prefix, |key| {
            !skip_overlay || !overlay.contains_key(key)
        })
    };

    let mut overlay_iter = if let Some(a) = after
        && a >= prefix
    {
        overlay.range_scan(Some(a), false)
    } else {
        overlay.range_scan_from(prefix)
    };
    let mut next_overlay = || -> Option<(&[u8], &[u8])> {
        overlay_iter
            .next()
            .filter(|(key, _)| key.starts_with(prefix))
    };

    let more = if !tree_may_have {
        while entries.len() < limit {
            let Some((key, value)) = next_overlay() else {
                break;
            };
            let row = retain_row(inner, key, value)?;
            if lease
                .bytes()
                .checked_sub(tree::MAX_KEY_BYTES)
                .and_then(|bytes| bytes.checked_add(row.lease.bytes()))
                .is_none_or(|bytes| bytes > budget.limits().max_result_bytes)
            {
                return Err(crate::budget::exhausted());
            }
            entries.push((row.key, row.value));
            lease.merge(row.lease);
        }
        entries.len() == limit && next_overlay().is_some()
    } else if overlay.is_empty() {
        let mut cursor = tree.cursor_prefix(prefix, after)?;
        while entries.len() < limit {
            let Some((key, value)) = next_tree_row(&mut cursor, false)? else {
                break;
            };
            let row = retain_row(inner, &key, &value)?;
            if lease
                .bytes()
                .checked_sub(tree::MAX_KEY_BYTES)
                .and_then(|bytes| bytes.checked_add(row.lease.bytes()))
                .is_none_or(|bytes| bytes > budget.limits().max_result_bytes)
            {
                return Err(crate::budget::exhausted());
            }
            entries.push((row.key, row.value));
            lease.merge(row.lease);
        }
        entries.len() == limit && next_tree_row(&mut cursor, false)?.is_some()
    } else {
        let mut cursor = tree.cursor_prefix(prefix, after)?;
        let mut overlay_next = next_overlay();
        let mut stored: Option<super::super::Row> = None;
        while entries.len() < limit {
            if stored.is_none() {
                stored = next_tree_row(&mut cursor, true)?
                    .map(|(k, v)| retain_row(inner, &k, &v))
                    .transpose()?;
            }
            let row = match (overlay_next, stored.take()) {
                (Some((key, value)), Some(stored_row)) => {
                    if key < stored_row.key.as_slice() {
                        stored = Some(stored_row);
                        let row = retain_row(inner, key, value)?;
                        overlay_next = next_overlay();
                        row
                    } else {
                        stored_row
                    }
                }
                (Some((key, value)), None) => {
                    let row = retain_row(inner, key, value)?;
                    overlay_next = next_overlay();
                    row
                }
                (None, Some(stored_row)) => stored_row,
                (None, None) => break,
            };
            if lease
                .bytes()
                .checked_sub(tree::MAX_KEY_BYTES)
                .and_then(|bytes| bytes.checked_add(row.lease.bytes()))
                .is_none_or(|bytes| bytes > budget.limits().max_result_bytes)
            {
                return Err(crate::budget::exhausted());
            }
            entries.push((row.key, row.value));
            lease.merge(row.lease);
        }
        entries.len() == limit
            && (overlay_next.is_some()
                || stored.is_some()
                || next_tree_row(&mut cursor, true)?.is_some())
    };

    let next_cursor = if more {
        entries.last().map(|(key, _)| key.clone())
    } else {
        None
    };
    let actual =
        lease.bytes() - tree::MAX_KEY_BYTES + next_cursor.as_ref().map_or(0, Vec::capacity);
    if actual > budget.limits().max_result_bytes {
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

pub(in crate::transaction) fn collect_scan(
    tree: &Tree,
    overlay: &OverlaySnapshot,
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
        return Err(Error::InvalidArgument(
            "raw scan must contain 1..=128 entries",
        ));
    }
    let base = size_of::<tree::ScanPage>()
        + limit * size_of::<(Vec<u8>, Vec<u8>)>()
        + tree::MAX_KEY_BYTES
        + ALLOCATION_OVERHEAD;
    let budget = &inner.budget;
    let mut lease = inner.reserve(base, Class::General)?;
    let mut entries = Vec::with_capacity(limit);
    let mut cursor = if reverse {
        tree.cursor_reverse(after)?
    } else {
        tree.cursor(after)?
    };
    let more = if overlay.is_empty() {
        while entries.len() < limit {
            let Some(row) = next_row(reader, inner, &mut cursor)? else {
                break;
            };
            if lease
                .bytes()
                .checked_sub(tree::MAX_KEY_BYTES)
                .and_then(|bytes| bytes.checked_add(row.lease.bytes()))
                .is_none_or(|bytes| bytes > budget.limits().max_result_bytes)
            {
                return Err(crate::budget::exhausted());
            }
            entries.push((row.key, row.value));
            lease.merge(row.lease);
        }
        entries.len() == limit && next_row(reader, inner, &mut cursor)?.is_some()
    } else {
        let mut overlay_iter = overlay.range_scan(after, reverse);
        let mut overlay_next = overlay_iter.next();
        let mut stored = None;
        while entries.len() < limit {
            if stored.is_none() {
                stored =
                    next_row_where(reader, inner, &mut cursor, |key| !overlay.contains_key(key))?;
            }
            let row = match (overlay_next, stored.take()) {
                (Some((key, value)), Some(stored_row)) => {
                    let take_overlay = if reverse {
                        key > stored_row.key.as_slice()
                    } else {
                        key < stored_row.key.as_slice()
                    };
                    if take_overlay {
                        stored = Some(stored_row);
                        let row = retain_row(inner, key, value)?;
                        overlay_next = overlay_iter.next();
                        row
                    } else {
                        stored_row
                    }
                }
                (Some((key, value)), None) => {
                    let row = retain_row(inner, key, value)?;
                    overlay_next = overlay_iter.next();
                    row
                }
                (None, Some(stored_row)) => stored_row,
                (None, None) => break,
            };
            if lease
                .bytes()
                .checked_sub(tree::MAX_KEY_BYTES)
                .and_then(|bytes| bytes.checked_add(row.lease.bytes()))
                .is_none_or(|bytes| bytes > budget.limits().max_result_bytes)
            {
                return Err(crate::budget::exhausted());
            }
            entries.push((row.key, row.value));
            lease.merge(row.lease);
        }
        entries.len() == limit
            && (overlay_next.is_some()
                || stored.is_some()
                || next_row_where(reader, inner, &mut cursor, |key| !overlay.contains_key(key))?
                    .is_some())
    };
    let next_cursor = if more {
        entries.last().map(|(key, _)| key.clone())
    } else {
        None
    };
    let actual =
        lease.bytes() - tree::MAX_KEY_BYTES + next_cursor.as_ref().map_or(0, Vec::capacity);
    if actual > budget.limits().max_result_bytes {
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
