//! Bounded tombstone-safe reconciliation for imported split snapshot windows (B4).

use crate::{
    engine::{
        TableEngine, WriteContext,
        cdc_gate::CdcEmission,
        codec::{ROW_TAG_SLAB, ROW_TAG_SLAB_MULTI, SplitFenceState, decode_slab_row_ptrs},
        projection::{ItemTransition, apply_item_transition, load_split_state_tx},
        split_codec::{DecodedSplitSnapshot, SplitSnapshotRow, row_pk_bounds, split_purge_ranges},
        store_io::{SnapshotRangeScan, scan_snapshot_range, scan_snapshot_range_limited},
    },
    keys,
};
use contracts::{
    slab::{ExtentPtr, ScopedSlabWrite, SlabPort},
    table::{SplitPurgeReq, SplitSealReq, TableId, TableKey, split_fence_token_mismatch_error},
};
use model::{Error, Result};

/// Binds a target partition's `SplitFenceState` to `op_id` before importing snapshot pages,
/// rejecting retired or superseded operations and retiring any older unsealed import owner.
/// Returns `Ok(true)` when `fence` must be persisted.
pub(super) fn bind_split_import_fence(
    fence: &mut SplitFenceState,
    op_id: u64,
    target_epoch: u64,
    start_pk: &[u8],
    end_pk: Option<&[u8]>,
    existed: bool,
) -> Result<bool> {
    if op_id == 0 {
        if !existed || (fence.epoch < target_epoch && fence.owner_token == 0) {
            fence.epoch = target_epoch.max(fence.epoch);
            fence.start_pk = start_pk.to_vec();
            fence.end_pk = end_pk.map(<[u8]>::to_vec);
            return Ok(true);
        }
        return Ok(false);
    }
    if op_id <= fence.retired_op_watermark {
        return Err(split_fence_token_mismatch_error(
            op_id,
            fence.retired_op_watermark,
        ));
    }
    if fence.owner_token > op_id {
        return Err(split_fence_token_mismatch_error(op_id, fence.owner_token));
    }
    let next_epoch = target_epoch.max(fence.epoch);
    let next_retired = if fence.owner_token != 0 && fence.owner_token < op_id {
        fence.retired_op_watermark.max(fence.owner_token)
    } else {
        fence.retired_op_watermark
    };
    let range_matches = fence.start_pk.as_slice() == start_pk && fence.end_pk.as_deref() == end_pk;
    if existed
        && fence.owner_token == op_id
        && fence.retired_op_watermark == next_retired
        && fence.epoch == next_epoch
        && range_matches
    {
        return Ok(false);
    }
    fence.epoch = next_epoch;
    fence.owner_token = op_id;
    fence.retired_op_watermark = next_retired;
    fence.start_pk = start_pk.to_vec();
    fence.end_pk = end_pk.map(<[u8]>::to_vec);
    Ok(true)
}

/// Verifies that an import transaction (row batch or reconciliation) for `op_id` still owns
/// the target fence and has neither been retired nor superseded.
pub(super) fn check_split_import_fence(fence: &SplitFenceState, op_id: u64) -> Result<()> {
    if op_id == 0 {
        return Ok(());
    }
    if op_id <= fence.retired_op_watermark {
        return Err(split_fence_token_mismatch_error(
            op_id,
            fence.retired_op_watermark,
        ));
    }
    if fence.owner_token != op_id {
        return Err(split_fence_token_mismatch_error(op_id, fence.owner_token));
    }
    Ok(())
}

/// Verifies that a purge request for `req.op_id` is authorized against `fence`.
/// Returns `Ok(true)` to execute the purge, `Ok(false)` when this exact op already retired the
/// source fence to `[keep_start_pk, keep_end_pk)`, or `Err` if stale/superseded.
pub(super) fn check_split_purge_fence(
    fence: &SplitFenceState,
    req: &SplitPurgeReq,
) -> Result<bool> {
    if req.op_id == 0 {
        return Ok(true);
    }
    if fence.owner_token == req.op_id && req.op_id > fence.retired_op_watermark {
        return Ok(true);
    }
    if fence.owner_token == 0
        && fence.retired_op_watermark == req.op_id
        && fence.start_pk == req.keep_start_pk
        && fence.end_pk == req.keep_end_pk
    {
        return Ok(false);
    }
    let actual = if fence.owner_token != 0 {
        fence.owner_token
    } else {
        fence.retired_op_watermark
    };
    Err(split_fence_token_mismatch_error(req.op_id, actual))
}

/// Applies `req` to `fence`, returning `Ok(true)` if `fence` was mutated and must be persisted,
/// `Ok(false)` if the request is an idempotent no-op, or `Err` on stale/conflicting ownership.
pub(super) fn apply_split_seal_transition(
    fence: &mut SplitFenceState,
    req: &SplitSealReq,
) -> Result<bool> {
    if req.op_id == 0 {
        if let Some(expected) = req.expected_owner_token {
            if fence.owner_token == req.owner_token
                && fence.start_pk == req.start_pk
                && fence.end_pk == req.end_pk
            {
                return Ok(false);
            }
            if fence.owner_token != expected {
                return Err(split_fence_token_mismatch_error(
                    expected,
                    fence.owner_token,
                ));
            }
        }
        fence.epoch = fence.epoch.saturating_add(1);
        fence.owner_token = req.owner_token;
        fence.start_pk = req.start_pk.clone();
        fence.end_pk = req.end_pk.clone();
        return Ok(true);
    }

    if req.owner_token == 0 {
        // Retiring seal: target seal, abort unfence, or post-purge source release.
        if fence.owner_token == 0
            && fence.retired_op_watermark == req.op_id
            && fence.start_pk == req.start_pk
            && fence.end_pk == req.end_pk
        {
            return Ok(false);
        }
        if req.op_id <= fence.retired_op_watermark {
            return Err(split_fence_token_mismatch_error(
                req.op_id,
                fence.retired_op_watermark,
            ));
        }
        let expected = req.expected_owner_token.unwrap_or(0);
        let unsealed_same_range =
            fence.owner_token == 0 && fence.start_pk == req.start_pk && fence.end_pk == req.end_pk;
        if fence.owner_token != expected && !unsealed_same_range {
            return Err(split_fence_token_mismatch_error(
                expected,
                fence.owner_token,
            ));
        }
        fence.epoch = fence.epoch.saturating_add(1);
        fence.owner_token = 0;
        fence.retired_op_watermark = fence.retired_op_watermark.max(req.op_id);
        fence.start_pk = req.start_pk.clone();
        fence.end_pk = req.end_pk.clone();
        return Ok(true);
    }

    // Acquiring seal (`req.owner_token > 0`): first source seal.
    if req.op_id <= fence.retired_op_watermark {
        return Err(split_fence_token_mismatch_error(
            req.op_id,
            fence.retired_op_watermark,
        ));
    }
    if fence.owner_token == req.owner_token
        && fence.start_pk == req.start_pk
        && fence.end_pk == req.end_pk
    {
        return Ok(false);
    }
    if let Some(expected) = req.expected_owner_token
        && fence.owner_token != expected
    {
        return Err(split_fence_token_mismatch_error(
            expected,
            fence.owner_token,
        ));
    }
    fence.epoch = fence.epoch.saturating_add(1);
    fence.owner_token = req.owner_token;
    fence.start_pk = req.start_pk.clone();
    fence.end_pk = req.end_pk.clone();
    Ok(true)
}

/// Only a fully checked page can supply the sorted keys and bounds for reconciliation.
pub(super) struct SplitReconcileWindow<'a> {
    table_id: TableId,
    op_id: u64,
    range_start: Vec<u8>,
    range_end: Option<Vec<u8>>,
    after_row_key: Option<&'a [u8]>,
    is_final_page: bool,
    live_row_keys: Vec<Vec<u8>>,
}

impl<'a> SplitReconcileWindow<'a> {
    pub(super) fn validate(page: &'a DecodedSplitSnapshot, op_id: u64) -> Result<Self> {
        let table_id = page.schema.id;
        let schema = &page.schema.key_schema;
        if page
            .end_pk
            .as_ref()
            .is_some_and(|end| page.start_pk >= *end)
        {
            return Err(Error::corruption("invalid split snapshot range"));
        }
        if !page.is_final_page && page.rows.is_empty() {
            return Err(Error::corruption(
                "non-final split snapshot page must contain at least one row",
            ));
        }
        let (range_start, range_end) =
            row_pk_bounds(table_id, &page.start_pk, page.end_pk.as_deref())?;
        let in_range = |raw: &[u8]| {
            raw >= range_start.as_slice() && range_end.as_deref().is_none_or(|end| raw < end)
        };
        let after_row_key = page.after_row_key.as_deref();
        if let Some(cursor) = after_row_key {
            let key = keys::decode_row_key(table_id, cursor)?;
            super::projection::validate_key_against_schema(&key, schema)?;
            if !in_range(cursor) || keys::row_key(table_id, &key)? != cursor {
                return Err(Error::corruption("invalid split snapshot cursor"));
            }
        }
        let mut live_row_keys: Vec<Vec<u8>> = Vec::with_capacity(page.rows.len());
        for row in &page.rows {
            let key = match row {
                SplitSnapshotRow::InlineItem { key, .. }
                | SplitSnapshotRow::PinnedSlabRaw { key, .. } => key,
            };
            super::projection::validate_key_against_schema(key, schema)?;
            let raw_key = keys::row_key(table_id, key)?;
            let previous = live_row_keys.last().map(Vec::as_slice).or(after_row_key);
            if !in_range(&raw_key) || previous.is_some_and(|prev| raw_key.as_slice() <= prev) {
                return Err(Error::corruption(
                    "split snapshot row outside range or out of order",
                ));
            }
            match row {
                SplitSnapshotRow::InlineItem { item, .. } => {
                    let item_key = TableKey::from_item(item, schema)?;
                    if keys::row_key(table_id, &item_key)? != raw_key {
                        return Err(Error::corruption(
                            "split snapshot row key mismatches item key",
                        ));
                    }
                }
                SplitSnapshotRow::PinnedSlabRaw { raw, .. } => {
                    if decode_slab_row_ptrs(raw)?.is_empty() {
                        return Err(Error::corruption("missing pinned split row extents"));
                    }
                }
            }
            live_row_keys.push(raw_key);
        }
        Ok(Self {
            table_id,
            op_id,
            range_start,
            range_end,
            after_row_key,
            is_final_page: page.is_final_page,
            live_row_keys,
        })
    }
}

impl TableEngine {
    /// Deletes any target rows inside the authoritative snapshot page window that are absent from
    /// `window.live_row_keys`, guaranteeing rows deleted on the source between warm copy and final
    /// cutover cannot resurrect. Runs in bounded scan/write batches with exact cursor resumption.
    pub(super) fn reconcile_deleted_rows_in_window(
        &self,
        ctx: &WriteContext,
        window: &SplitReconcileWindow<'_>,
    ) -> Result<()> {
        let table_id = window.table_id;
        let page_end_inclusive = if window.is_final_page {
            None
        } else {
            window.live_row_keys.last().map(Vec::as_slice)
        };
        let max_batch_rows = (self.store.limits().write_limit().operations / 12).clamp(1, 64);
        let max_ops = (self.store.limits().write_limit().operations / 2).max(16);
        let max_bytes = (self.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        let mut cursor: Option<Vec<u8>> = window.after_row_key.map(<[u8]>::to_vec);

        loop {
            let snap = self.store.snapshot()?;
            let mut stale_keys: Vec<(Vec<u8>, TableKey)> = Vec::with_capacity(max_batch_rows);
            let mut last_scanned: Option<Vec<u8>> = None;
            let mut hit_batch_cap = false;
            scan_snapshot_range(
                &snap,
                &window.range_start,
                window.range_end.as_deref(),
                cursor.as_deref(),
                true,
                |k, _v| {
                    if let Some(end_inc) = page_end_inclusive
                        && k > end_inc
                    {
                        return Ok(false);
                    }
                    last_scanned = Some(k.to_vec());
                    if window
                        .live_row_keys
                        .binary_search_by(|rk| rk.as_slice().cmp(k))
                        .is_err()
                    {
                        stale_keys.push((k.to_vec(), keys::decode_row_key(table_id, k)?));
                        if stale_keys.len() >= max_batch_rows {
                            hit_batch_cap = true;
                            return Ok(false);
                        }
                    }
                    Ok(true)
                },
            )?;
            drop(snap);

            if stale_keys.is_empty() {
                break;
            }
            let now_ms = (self.now_ms)();
            let (deleted, processed) = self.execute_write_tx(table_id, ctx, |tx| {
                check_split_import_fence(&load_split_state_tx(tx, table_id)?, window.op_id)?;
                let schema = self.get_table_schema_for_write(tx, table_id)?;
                let mut deleted = 0u64;
                let mut processed = 0usize;
                for (_, key) in &stale_keys {
                    processed += 1;
                    let Some((old_item, old_bytes)) =
                        crate::engine::projection::load_row_tx(tx, table_id, key)?
                    else {
                        continue;
                    };
                    apply_item_transition(
                        tx,
                        ItemTransition {
                            schema: &schema,
                            partition_id: self.default_partition_id,
                            key,
                            old_item: Some(&old_item),
                            old_logical_bytes: old_bytes,
                            new_item: None,
                            preencoded_raw: None,
                            timestamp_ms: now_ms,
                            cdc: CdcEmission::Suppress,
                        },
                    )?;
                    deleted += 1;
                    if tx.staged_len() >= max_ops || tx.estimated_tkv1_bytes() >= max_bytes {
                        break;
                    }
                }
                Ok((deleted, processed))
            })?;
            if deleted > 0 {
                self.bridge.after_commit(ctx, self.store.generation()?)?;
            }
            if processed < stale_keys.len() {
                cursor = Some(stale_keys[processed - 1].0.clone());
            } else if hit_batch_cap {
                cursor = last_scanned;
            } else {
                break;
            }
        }
        Ok(())
    }
}

/// RAII rollback guard for zero-copy partition-split `SlabPort::pin_batch` acquisitions.
///
/// Wraps [`ScopedSlabWrite`] so any error prior to handing off pinned extents into
/// [`crate::engine::write_tx::TableWriteTx`]'s armed `StagedExtents` automatically releases
/// all acquired CAS refcounts.
pub(super) struct ScopedSlabPin<'a> {
    inner: ScopedSlabWrite<'a>,
}

impl<'a> ScopedSlabPin<'a> {
    pub(super) fn pin_batch(slab: &'a dyn SlabPort, ptrs: &[ExtentPtr]) -> Result<Self> {
        let mut inner = ScopedSlabWrite::with_capacity(slab, ptrs.len());
        if !ptrs.is_empty() {
            inner.pin_batch(ptrs)?;
        }
        Ok(Self { inner })
    }

    pub(super) fn transfer_to_tx(self) -> Vec<ExtentPtr> {
        self.inner.disarm_after_kv_commit()
    }
}

pub(super) fn can_forward_slab_row_zero_copy(slab: &dyn SlabPort, raw: &[u8]) -> Result<bool> {
    if !matches!(
        raw.first().copied(),
        Some(ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI)
    ) {
        return Ok(false);
    }
    let ptrs = decode_slab_row_ptrs(raw)?;
    Ok(!ptrs.is_empty()
        && ptrs.iter().all(|p| {
            p.slab_id.0 == 0
                || slab
                    .locate(p.slab_id)
                    .is_some_and(|loc| loc.shards.len() > 1)
        }))
}

pub(crate) struct SplitPurgeBatch {
    pub(crate) keys: Vec<(Vec<u8>, TableKey)>,
    pub(crate) last_scanned: Option<Vec<u8>>,
    pub(crate) hit_batch_cap: bool,
    #[cfg(test)]
    pub(crate) visited_rows: usize,
    #[cfg(test)]
    pub(crate) fetched_entries: usize,
}

/// Collects up to `max_batch_rows` out-of-range row keys outside `[keep_start_pk, keep_end_pk)`
/// strictly after `after_row_key` by scanning only the disjoint out-of-range subranges.
pub(crate) fn collect_split_purge_batch(
    snap: &volume::Snapshot,
    table_id: TableId,
    keep_start_pk: &[u8],
    keep_end_pk: Option<&[u8]>,
    after_row_key: Option<&[u8]>,
    max_batch_rows: usize,
) -> Result<SplitPurgeBatch> {
    let row_pfx = keys::row_prefix(table_id)?;
    let mut keys = Vec::with_capacity(max_batch_rows);
    let mut last_scanned: Option<Vec<u8>> = None;
    let mut hit_batch_cap = false;
    #[cfg(test)]
    let mut visited_rows = 0usize;
    #[cfg(test)]
    let mut fetched_entries = 0usize;

    for (seg_start, seg_end) in split_purge_ranges(table_id, keep_start_pk, keep_end_pk)? {
        if hit_batch_cap {
            break;
        }
        let remaining = max_batch_rows.saturating_sub(keys.len());
        if remaining == 0 {
            hit_batch_cap = true;
            break;
        }
        let fetched = scan_snapshot_range_limited(
            snap,
            SnapshotRangeScan {
                prefix: Some(&row_pfx),
                start_inclusive: &seg_start,
                end_exclusive: seg_end.as_deref(),
                after_exclusive: after_row_key,
                forward: true,
                page_limit: remaining,
            },
            |k, _v| {
                #[cfg(test)]
                {
                    visited_rows += 1;
                }
                last_scanned = Some(k.to_vec());
                let pk_ord = crate::engine::codec::parse_pk_ord_from_row_key(table_id, k)?;
                let in_keep = pk_ord >= keep_start_pk && keep_end_pk.is_none_or(|end| pk_ord < end);
                if !in_keep {
                    keys.push((k.to_vec(), keys::decode_row_key(table_id, k)?));
                    if keys.len() >= max_batch_rows {
                        hit_batch_cap = true;
                        return Ok(false);
                    }
                }
                Ok(true)
            },
        )?;
        #[cfg(test)]
        {
            fetched_entries += fetched;
        }
        #[cfg(not(test))]
        let _ = fetched;
    }

    Ok(SplitPurgeBatch {
        keys,
        last_scanned,
        hit_batch_cap,
        #[cfg(test)]
        visited_rows,
        #[cfg(test)]
        fetched_entries,
    })
}

#[cfg(test)]
mod page_tests;
