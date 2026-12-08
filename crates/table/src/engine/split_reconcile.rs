//! Bounded tombstone-safe reconciliation for imported split snapshot windows (B4).

use crate::{
    engine::{
        TableEngine, WriteContext,
        cdc_gate::CdcEmission,
        codec::{ROW_TAG_SLAB, ROW_TAG_SLAB_MULTI, SplitFenceState, decode_slab_row_ptrs},
        projection::{ItemTransition, apply_item_transition, load_split_state_tx},
        split_codec::row_pk_bounds,
        store_io::scan_snapshot_range,
    },
    keys,
};
use contracts::{
    slab::{ExtentPtr, ScopedSlabWrite, SlabPort},
    table::{SplitPurgeReq, SplitSealReq, TableId, TableKey, split_fence_token_mismatch_error},
};
use model::Result;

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

pub(super) struct SplitReconcileWindow<'a> {
    pub(super) table_id: TableId,
    pub(super) op_id: u64,
    pub(super) start_pk: &'a [u8],
    pub(super) end_pk: Option<&'a [u8]>,
    pub(super) after_row_key: Option<&'a [u8]>,
    pub(super) page_end_inclusive: Option<&'a [u8]>,
    pub(super) live_row_keys: &'a [Vec<u8>],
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
        let (range_start, range_end) = row_pk_bounds(table_id, window.start_pk, window.end_pk)?;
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
                &range_start,
                range_end.as_deref(),
                cursor.as_deref(),
                true,
                |k, _v| {
                    if let Some(end_inc) = window.page_end_inclusive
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
