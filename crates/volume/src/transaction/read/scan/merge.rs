//! Prefix and full-range scan execution merging persisted B-tree cursors with delta overlays.

use std::ops::Bound;

use super::{
    ALLOCATION_OVERHEAD, Scan,
    cursor::{
        PrefixScanState, finalize_scan, is_bounded_range_empty, materialize_candidate, next_row,
        next_row_where, prefix_overlay_iter, push_scan_row, reserve_scan_lease, retain_row,
    },
};
use crate::{
    Error, Result,
    budget::Class,
    page::PageRead,
    transaction::{Inner, delta_overlay::OverlaySnapshot, read::Snapshot},
    tree::{self, Tree},
};

pub(in crate::transaction) fn collect_scan_prefix(
    snapshot: &Snapshot,
    prefix: &[u8],
    cursor: Option<&[u8]>,
    opposite: Bound<&[u8]>,
    reverse: bool,
    limit: usize,
) -> Result<Scan> {
    let filter = &snapshot.filter;
    let overlay = &snapshot.overlay;
    let inner = &snapshot.inner;
    let opposite_key = match opposite {
        Bound::Included(key) | Bound::Excluded(key) => Some(key),
        Bound::Unbounded => None,
    };
    if limit == 0
        || limit > tree::MAX_SCAN
        || prefix.len() > tree::MAX_KEY_BYTES
        || cursor.is_some_and(|key| key.len() > tree::MAX_KEY_BYTES)
        || opposite_key.is_some_and(|key| key.len() > tree::MAX_KEY_BYTES)
    {
        return Err(Error::InvalidArgument(
            "raw scan must contain 1..=128 entries".into(),
        ));
    }
    let tree_may_have = if prefix.is_empty() {
        !filter.is_empty()
    } else {
        filter.may_contain_prefix(prefix)
    };
    let empty_range = is_bounded_range_empty(prefix, cursor, opposite, reverse);
    if empty_range || (!overlay.has_live_prefix(prefix) && !tree_may_have) {
        let lease = inner.reserve(ALLOCATION_OVERHEAD, Class::General)?;
        return Ok(Scan {
            page: tree::ScanPage {
                entries: Vec::new(),
                next_cursor: None,
            },
            _lease: lease,
        });
    }

    let mut lease = reserve_scan_lease(inner, limit)?;
    let mut entries = Vec::with_capacity(limit);
    let max_result_bytes = inner.budget.limits().max_result_bytes;
    let mut state = PrefixScanState {
        prefix,
        cursor,
        opposite,
        reverse,
        limit,
        max_result_bytes,
        lease: &mut lease,
        entries: &mut entries,
    };

    let more = if !tree_may_have {
        scan_prefix_overlay_only(inner, overlay, &mut state)?
    } else if overlay.is_empty() {
        scan_prefix_tree_only(snapshot, &mut state)?
    } else {
        scan_prefix_merged(snapshot, &mut state)?
    };

    finalize_scan(lease, entries, more, max_result_bytes)
}

fn scan_prefix_overlay_only(
    inner: &Inner,
    overlay: &OverlaySnapshot,
    state: &mut PrefixScanState<'_>,
) -> Result<bool> {
    let mut overlay_iter = prefix_overlay_iter(
        overlay,
        state.prefix,
        state.cursor,
        state.opposite,
        state.reverse,
    );
    while state.entries.len() < state.limit {
        let Some((key, value)) = overlay_iter.next() else {
            break;
        };
        let row = retain_row(inner, key, value)?;
        push_scan_row(state.lease, state.entries, row, state.max_result_bytes)?;
    }
    Ok(state.entries.len() == state.limit && overlay_iter.next().is_some())
}

fn scan_prefix_tree_only(snapshot: &Snapshot, state: &mut PrefixScanState<'_>) -> Result<bool> {
    let mut cursor = if state.reverse {
        snapshot
            .tree
            .cursor_prefix_reverse(state.prefix, state.cursor)?
    } else {
        snapshot.tree.cursor_prefix(state.prefix, state.cursor)?
    };
    while state.entries.len() < state.limit {
        let Some(candidate) =
            cursor
                .next_bounded_candidate_where(snapshot, state.prefix, state.opposite, |_| true)?
        else {
            break;
        };
        let row = materialize_candidate(snapshot, &snapshot.inner, candidate)?;
        push_scan_row(state.lease, state.entries, row, state.max_result_bytes)?;
    }
    Ok(state.entries.len() == state.limit
        && cursor
            .next_bounded_candidate_where(snapshot, state.prefix, state.opposite, |_| true)?
            .is_some())
}

fn scan_prefix_merged(snapshot: &Snapshot, state: &mut PrefixScanState<'_>) -> Result<bool> {
    let overlay = &snapshot.overlay;
    let inner = &snapshot.inner;
    let mut cursor = if state.reverse {
        snapshot
            .tree
            .cursor_prefix_reverse(state.prefix, state.cursor)?
    } else {
        snapshot.tree.cursor_prefix(state.prefix, state.cursor)?
    };
    let mut overlay_iter = prefix_overlay_iter(
        overlay,
        state.prefix,
        state.cursor,
        state.opposite,
        state.reverse,
    );
    let mut overlay_next = overlay_iter.next();
    let mut stored: Option<tree::RowCandidate> = None;
    let next_stored = |cur: &mut tree::Cursor| -> Result<Option<tree::RowCandidate>> {
        cur.next_bounded_candidate_where(snapshot, state.prefix, state.opposite, |key| {
            !overlay.contains_key(key)
        })
    };

    while state.entries.len() < state.limit {
        if stored.is_none() {
            stored = next_stored(&mut cursor)?;
        }
        let row = match (overlay_next, stored.take()) {
            (Some((key, value)), Some(stored_candidate)) => {
                let take_overlay = if state.reverse {
                    key > stored_candidate.key.as_slice()
                } else {
                    key < stored_candidate.key.as_slice()
                };
                if take_overlay {
                    stored = Some(stored_candidate);
                    let row = retain_row(inner, key, value)?;
                    overlay_next = overlay_iter.next();
                    row
                } else {
                    materialize_candidate(snapshot, inner, stored_candidate)?
                }
            }
            (Some((key, value)), None) => {
                let row = retain_row(inner, key, value)?;
                overlay_next = overlay_iter.next();
                row
            }
            (None, Some(stored_candidate)) => {
                materialize_candidate(snapshot, inner, stored_candidate)?
            }
            (None, None) => break,
        };
        push_scan_row(state.lease, state.entries, row, state.max_result_bytes)?;
    }
    Ok(state.entries.len() == state.limit
        && (overlay_next.is_some() || stored.is_some() || next_stored(&mut cursor)?.is_some()))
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
            "raw scan must contain 1..=128 entries".into(),
        ));
    }
    let max_result_bytes = inner.budget.limits().max_result_bytes;
    let mut lease = reserve_scan_lease(inner, limit)?;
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
            push_scan_row(&mut lease, &mut entries, row, max_result_bytes)?;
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
            push_scan_row(&mut lease, &mut entries, row, max_result_bytes)?;
        }
        entries.len() == limit
            && (overlay_next.is_some()
                || stored.is_some()
                || next_row_where(reader, inner, &mut cursor, |key| !overlay.contains_key(key))?
                    .is_some())
    };
    finalize_scan(lease, entries, more, max_result_bytes)
}
