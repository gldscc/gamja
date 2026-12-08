//! Partition split primitives: streaming median sampling, cursor-paginated zero-copy export/import,
//! epoch fencing, and post-flip fenced-out range purge.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        cdc_gate::CdcEmission,
        codec::{
            SplitFenceState, decode_row_from_snapshot_with_limit, decode_slab_row_ptrs,
            release_slab_blob_tx, stored_row_logical_bytes,
        },
        projection::{ItemTransition, apply_item_transition, load_split_state_tx},
        split_codec::{
            MAX_SPLIT_SNAPSHOT_BYTES, SplitSnapshotRow, append_split_snapshot_raw_row,
            append_split_snapshot_row, begin_split_snapshot, decode_split_snapshot, row_pk_bounds,
        },
        split_reconcile::{
            ScopedSlabPin, SplitReconcileWindow, apply_split_seal_transition,
            bind_split_import_fence, can_forward_slab_row_zero_copy, check_split_import_fence,
            check_split_purge_fence,
        },
        store_io::scan_snapshot_range,
    },
    keys,
};
use contracts::table::{
    SplitPurgePage, SplitPurgeReq, SplitSealReq, TableConflict, TableId, TableKey, TableSchema,
};
use model::{Error, Result};
use std::sync::Arc;

const MAX_MEDIAN_RESERVOIR_KEYS: usize = 1024;
/// Default page ceiling (`4 MiB`) for cursor-paginated partition split export (`SF-76`).
pub const DEFAULT_SPLIT_PAGE_BYTES: usize = 4 * 1024 * 1024;

impl TableEngine {
    /// Samples distinct encoded partition keys across the entire `[start_pk, end_pk)` range via
    /// stride-doubling streaming quantile sampling (`<= 1,024` retained keys) and returns the
    /// approximate `50%` median `pk_ord` boundary (`None` if `< 2` distinct PKs exist).
    pub fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        let _schema = self.get_table_schema(table_id)?;
        let snap = self.store.snapshot()?;
        let (range_start, range_end) = row_pk_bounds(table_id, start_pk, end_pk)?;

        let mut samples: Vec<Vec<u8>> = Vec::new();
        let mut last_pk: Vec<u8> = Vec::new();
        let mut seen_distinct = 0usize;
        let mut stride = 1usize;
        scan_snapshot_range(
            &snap,
            &range_start,
            range_end.as_deref(),
            None,
            true,
            |k, _v| {
                let pk_ord = crate::engine::codec::parse_pk_ord_from_row_key(table_id, k)?;
                if seen_distinct == 0 || pk_ord != last_pk.as_slice() {
                    last_pk.clear();
                    last_pk.extend_from_slice(pk_ord);
                    if seen_distinct.is_multiple_of(stride) {
                        if samples.len() >= MAX_MEDIAN_RESERVOIR_KEYS {
                            let mut keep = 0usize;
                            for idx in 0..samples.len() {
                                if idx % 2 == 0 {
                                    samples.swap(keep, idx);
                                    keep += 1;
                                }
                            }
                            samples.truncate(keep);
                            stride = stride.saturating_mul(2);
                        }
                        if seen_distinct.is_multiple_of(stride) {
                            samples.push(pk_ord.to_vec());
                        }
                    }
                    seen_distinct += 1;
                }
                Ok(true)
            },
        )?;

        if seen_distinct < 2 {
            return Ok(None);
        }
        let mid = samples.len() / 2;
        Ok(Some(samples.swap_remove(mid)))
    }

    /// Exports one cursor-paginated `GJSPL1` snapshot page (`<= max_page_bytes`) starting after
    /// `after_row_key` in `[start_pk, end_pk)`, forwarding cluster-shared `SlabFabric` rows zero-copy
    /// via [`SlabPort::pin_extent`]. Returns `(page_bytes, next_after_row_key)`.
    pub fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
        after_row_key: Option<&[u8]>,
        max_page_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let schema = self.get_table_schema(table_id)?;
        let snap = self.store.snapshot()?;
        let split_key = keys::meta_key(table_id, b"split_state")?;
        let fence = snap
            .get_with(&split_key, SplitFenceState::decode)?
            .unwrap_or_default();
        let budget = max_page_bytes.clamp(64 * 1024, MAX_SPLIT_SNAPSHOT_BYTES);
        let (range_start, range_end) = row_pk_bounds(table_id, start_pk, end_pk)?;
        let (mut out, is_final_pos, row_count_pos) =
            begin_split_snapshot(&schema, fence.epoch, start_pk, end_pk, after_row_key)?;
        let mut row_count = 0u32;
        let mut last_key: Option<Vec<u8>> = None;
        let mut next_cursor: Option<Vec<u8>> = None;
        let max_item_bytes = self
            .get_table_schema(table_id)
            .map(|s| s.max_item_bytes())
            .unwrap_or(contracts::table::MAX_ITEM_BYTES);
        let slab = self.slab_port().as_ref();
        scan_snapshot_range(
            &snap,
            &range_start,
            range_end.as_deref(),
            after_row_key,
            true,
            |k, v| {
                let key = keys::decode_row_key(table_id, k)?;
                let prev_len = out.len();
                if can_forward_slab_row_zero_copy(slab, v)? {
                    append_split_snapshot_raw_row(&mut out, &key, v)?;
                } else {
                    let item = decode_row_from_snapshot_with_limit(&snap, slab, v, max_item_bytes)?;
                    append_split_snapshot_row(&mut out, &key, &item)?;
                }
                if out.len() > MAX_SPLIT_SNAPSHOT_BYTES || (row_count > 0 && out.len() > budget) {
                    if row_count == 0 {
                        return Err(Error::ResourceExhausted(
                            "single split row exceeds 8 MiB snapshot bound".into(),
                        ));
                    }
                    out.truncate(prev_len);
                    next_cursor = last_key.clone();
                    return Ok(false);
                }
                row_count = row_count.checked_add(1).ok_or_else(|| {
                    Error::InvalidArgument("split snapshot row count exceeds u32".into())
                })?;
                last_key = Some(k.to_vec());
                Ok(true)
            },
        )?;
        out[is_final_pos] = u8::from(next_cursor.is_none());
        out[row_count_pos..row_count_pos + 4].copy_from_slice(&row_count.to_be_bytes());
        Ok((out, next_cursor))
    }

    /// Exports a self-contained single-page binary snapshot (`GJSPL1`) of `TableSchema` and all
    /// rows in `[start_pk, end_pk)` at an immutable `volume::Snapshot`, bounded to 8 MiB.
    pub fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let (bytes, next_cursor) = self.export_range_snapshot_page(
            table_id,
            start_pk,
            end_pk,
            None,
            MAX_SPLIT_SNAPSHOT_BYTES,
        )?;
        if next_cursor.is_some() {
            return Err(Error::ResourceExhausted(
                "split range snapshot exceeds 8 MiB bound; use export_range_snapshot_page".into(),
            ));
        }
        Ok(bytes)
    }

    /// Imports a `GJSPL1` range snapshot page into this `TableEngine` (local/test-only entry point).
    pub fn import_range_snapshot(&self, bytes: &[u8]) -> Result<usize> {
        self.import_range_snapshot_inner(bytes, 0)
    }

    /// Imports a `GJSPL1` range snapshot page guarded by nonzero monotonic split `op_id`,
    /// binding target ownership before projecting rows + secondary indexes + reconciliation.
    pub fn import_range_snapshot_for_op(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        if op_id == 0 {
            return Err(Error::InvalidArgument(
                "split import requires a nonzero op_id".into(),
            ));
        }
        self.import_range_snapshot_inner(bytes, op_id)
    }

    fn import_range_snapshot_inner(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        let parsed = decode_split_snapshot(bytes)?;
        let table_id = parsed.schema.id;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::SplitImport,
        };
        self.bridge.before_write(&ctx)?;

        if let Ok(existing) = self.get_table_schema(table_id) {
            if existing.key_schema != parsed.schema.key_schema {
                return Err(TableConflict::ImportSchemaMismatch.into());
            }
        } else {
            self.create_table(&parsed.schema)?;
        }

        let target_epoch = parsed.epoch.max(1);
        let split_key = keys::meta_key(table_id, b"split_state")?;
        self.execute_write_tx(table_id, &ctx, |tx| {
            let existing_raw = tx.get(&split_key)?;
            let mut fence = match existing_raw.as_deref() {
                Some(raw) => SplitFenceState::decode(raw)?,
                None => SplitFenceState::default(),
            };
            if bind_split_import_fence(
                &mut fence,
                op_id,
                target_epoch,
                &parsed.start_pk,
                parsed.end_pk.as_deref(),
                existing_raw.is_some(),
            )? {
                tx.put(&split_key, &fence.encode()?)?;
            }
            Ok(())
        })?;

        let total = parsed.rows.len();
        let max_batch_rows = (self.store.limits().write_limit().operations / 12).clamp(1, 64);
        let max_ops = (self.store.limits().write_limit().operations / 2).max(16);
        let max_bytes = (self.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        let mut imported_row_keys = Vec::with_capacity(total);
        for row in &parsed.rows {
            let key = match row {
                SplitSnapshotRow::InlineItem { key, .. }
                | SplitSnapshotRow::PinnedSlabRaw { key, .. } => key,
            };
            imported_row_keys.push(keys::row_key(table_id, key)?);
        }
        imported_row_keys.sort();

        let mut idx = 0usize;
        while idx < total {
            let next_idx = self.execute_write_tx(table_id, &ctx, |tx| {
                check_split_import_fence(&load_split_state_tx(tx, table_id)?, op_id)?;
                let schema = self.get_table_schema_for_write(tx, table_id)?;
                let now_ms = (self.now_ms)();
                let mut cur = idx;
                while cur < total {
                    match &parsed.rows[cur] {
                        SplitSnapshotRow::InlineItem { key, item } => {
                            let item_key = TableKey::from_item(item, &schema.key_schema)?;
                            if keys::row_key(table_id, &item_key)? != keys::row_key(table_id, key)?
                            {
                                return Err(Error::corruption(
                                    "split snapshot row key mismatches item key",
                                ));
                            }
                            let existing =
                                crate::engine::projection::load_row_tx(tx, table_id, &item_key)?;
                            let (old_item, old_bytes) = match existing {
                                Some((doc, len)) => (Some(doc), len),
                                None => (None, 0),
                            };
                            apply_item_transition(
                                tx,
                                ItemTransition {
                                    schema: &schema,
                                    partition_id: self.default_partition_id,
                                    key: &item_key,
                                    old_item: old_item.as_ref(),
                                    old_logical_bytes: old_bytes,
                                    new_item: Some(item),
                                    preencoded_raw: None,
                                    timestamp_ms: now_ms,
                                    cdc: CdcEmission::Suppress,
                                },
                            )?;
                        }
                        SplitSnapshotRow::PinnedSlabRaw { key, raw } => {
                            self.import_pinned_slab_row(tx, &schema, key, raw, now_ms)?;
                        }
                    }
                    cur += 1;
                    if cur - idx >= max_batch_rows
                        || tx.staged_len() >= max_ops
                        || tx.estimated_tkv1_bytes() >= max_bytes
                    {
                        break;
                    }
                }
                Ok(cur)
            })?;
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
            idx = next_idx;
        }

        // B4: Reconcile any stale rows in this page's authoritative key window that were deleted
        // on the source between initial warm copy and final cutover, preventing row resurrection.
        let page_end_inclusive = if parsed.is_final_page {
            None
        } else {
            let last = imported_row_keys.last().ok_or_else(|| {
                Error::corruption("non-final split snapshot page must contain at least one row")
            })?;
            Some(last.as_slice())
        };
        self.reconcile_deleted_rows_in_window(
            &ctx,
            &SplitReconcileWindow {
                table_id,
                op_id,
                start_pk: &parsed.start_pk,
                end_pk: parsed.end_pk.as_deref(),
                after_row_key: parsed.after_row_key.as_deref(),
                page_end_inclusive,
                live_row_keys: &imported_row_keys,
            },
        )?;
        Ok(total)
    }

    fn import_pinned_slab_row(
        &self,
        tx: &mut crate::engine::write_tx::TableWriteTx,
        schema: &TableSchema,
        key: &TableKey,
        raw: &[u8],
        now_ms: u64,
    ) -> Result<()> {
        let ptrs = decode_slab_row_ptrs(raw)?;
        let slab = Arc::clone(tx.slab_port_arc());
        let pin_guard = ScopedSlabPin::pin_batch(slab.as_ref(), &ptrs)?;
        let needs_secondary = !schema.lsis.is_empty()
            || (schema.is_platform_managed() && !schema.gsis.is_empty())
            || schema.ttl.as_ref().is_some_and(|t| t.enabled)
            || !schema.vector_indexes.is_empty()
            || !schema.sparse_indexes.is_empty()
            || !schema.payload_indexes.is_empty()
            || !schema.multi_vector_indexes.is_empty();
        if !needs_secondary {
            let r_key = keys::row_key(schema.id, key)?;
            let old_raw = tx.get(&r_key)?;
            let old_bytes = old_raw
                .as_deref()
                .map(stored_row_logical_bytes)
                .transpose()?
                .unwrap_or(0) as u64;
            release_slab_blob_tx(tx, old_raw.as_deref())?;
            let new_bytes = stored_row_logical_bytes(raw)? as u64;
            tx.put_owned(r_key, raw.to_vec())?;
            let mut counters = crate::engine::projection::load_counters_tx(tx, schema.id)?;
            if old_raw.is_none() {
                counters.item_count = counters.item_count.saturating_add(1);
            }
            counters.total_bytes = counters
                .total_bytes
                .saturating_sub(old_bytes)
                .saturating_add(new_bytes);
            crate::engine::projection::save_counters_tx(tx, schema.id, &counters)?;
        } else {
            // Decode solely in memory to project secondary indexes while persisting the
            // already-encoded zero-copy `raw` Slab pointer row directly (zero re-upload,
            // zero double-pin Slab leak).
            let item = decode_row_from_snapshot_with_limit(
                tx.snapshot_ref()
                    .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?,
                slab.as_ref(),
                raw,
                schema.max_item_bytes(),
            )?;
            let existing = crate::engine::projection::load_row_tx_with_limit(
                tx,
                schema.id,
                key,
                schema.max_item_bytes(),
            )?;
            let (old_item, old_bytes) = match existing {
                Some((doc, len)) => (Some(doc), len),
                None => (None, 0),
            };
            apply_item_transition(
                tx,
                ItemTransition {
                    schema,
                    partition_id: self.default_partition_id,
                    key,
                    old_item: old_item.as_ref(),
                    old_logical_bytes: old_bytes,
                    new_item: Some(&item),
                    preencoded_raw: Some(raw),
                    timestamp_ms: now_ms,
                    cdc: CdcEmission::Suppress,
                },
            )?;
        }
        let pinned = pin_guard.transfer_to_tx();
        tx.track_staged_extents(&pinned);
        Ok(())
    }

    /// Boundedly reclaims one write-budget batch of rows (plus LSI, TTL, `vec_delta`, hybrid
    /// postings, and `SlabPort` `CasIndex` refcounts) outside `[keep_start_pk, keep_end_pk)`
    /// starting strictly after `req.after_row_key`.
    ///
    /// Returns a continuation cursor whenever the scan batch cap or write budget is reached so
    /// callers loop until `complete == true` without ever skipping unprocessed suffix keys.
    pub fn purge_fenced_out_split_range(&self, req: &SplitPurgeReq) -> Result<SplitPurgePage> {
        let table_id = req.table_id;
        let _schema = self.get_table_schema(table_id)?;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::SplitSeal,
        };
        self.bridge.before_write(&ctx)?;

        let row_pfx = keys::row_prefix(table_id)?;
        let max_batch_rows = (self.store.limits().write_limit().operations / 12).clamp(1, 64);
        let snap = self.store.snapshot()?;
        let split_key = keys::meta_key(table_id, b"split_state")?;
        let snap_fence = snap
            .get_with(&split_key, SplitFenceState::decode)?
            .unwrap_or_default();
        if !check_split_purge_fence(&snap_fence, req)? {
            return Ok(SplitPurgePage {
                purged: 0,
                next_cursor: None,
                complete: true,
            });
        }
        let mut batch_keys: Vec<(Vec<u8>, TableKey)> = Vec::with_capacity(max_batch_rows);
        let mut last_scanned: Option<Vec<u8>> = None;
        let mut hit_batch_cap = false;
        scan_snapshot_range(
            &snap,
            &row_pfx,
            keys::prefix_end(&row_pfx).as_deref(),
            req.after_row_key.as_deref(),
            true,
            |k, _v| {
                last_scanned = Some(k.to_vec());
                let pk_ord = crate::engine::codec::parse_pk_ord_from_row_key(table_id, k)?;
                let in_keep = pk_ord >= req.keep_start_pk.as_slice()
                    && req.keep_end_pk.as_deref().is_none_or(|end| pk_ord < end);
                if !in_keep {
                    batch_keys.push((k.to_vec(), keys::decode_row_key(table_id, k)?));
                    if batch_keys.len() >= max_batch_rows {
                        hit_batch_cap = true;
                        return Ok(false);
                    }
                }
                Ok(true)
            },
        )?;
        drop(snap);

        if batch_keys.is_empty() {
            return Ok(SplitPurgePage {
                purged: 0,
                next_cursor: None,
                complete: true,
            });
        }

        let max_ops = (self.store.limits().write_limit().operations / 2).max(16);
        let max_bytes = (self.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        let now_ms = (self.now_ms)();
        let (purged_in_tx, processed) = self.execute_write_tx(table_id, &ctx, |tx| {
            let fence = load_split_state_tx(tx, table_id)?;
            if !check_split_purge_fence(&fence, req)? {
                return Ok((0u64, batch_keys.len()));
            }
            let schema = self.get_table_schema_for_write(tx, table_id)?;
            let mut count = 0u64;
            let mut processed = 0usize;
            for (_, key) in &batch_keys {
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
                count += 1;
                if tx.staged_len() >= max_ops || tx.estimated_tkv1_bytes() >= max_bytes {
                    break;
                }
            }
            Ok((count, processed))
        })?;
        if purged_in_tx > 0 {
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
        }

        if processed < batch_keys.len() {
            Ok(SplitPurgePage {
                purged: purged_in_tx,
                next_cursor: Some(batch_keys[processed - 1].0.clone()),
                complete: false,
            })
        } else if hit_batch_cap {
            Ok(SplitPurgePage {
                purged: purged_in_tx,
                next_cursor: last_scanned,
                complete: false,
            })
        } else {
            Ok(SplitPurgePage {
                purged: purged_in_tx,
                next_cursor: None,
                complete: true,
            })
        }
    }

    /// Drains all out-of-range rows across bounded write-budget continuation pages.
    pub fn purge_fenced_out_split_range_all(
        &self,
        table_id: TableId,
        keep_start_pk: &[u8],
        keep_end_pk: Option<&[u8]>,
    ) -> Result<u64> {
        let mut total = 0u64;
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = self.purge_fenced_out_split_range(&SplitPurgeReq {
                table_id,
                keep_start_pk: keep_start_pk.to_vec(),
                keep_end_pk: keep_end_pk.map(<[u8]>::to_vec),
                after_row_key: cursor,
                op_id: 0,
            })?;
            total = total.saturating_add(page.purged);
            if page.complete {
                return Ok(total);
            }
            cursor = page.next_cursor;
        }
    }

    /// Advances the partition split epoch for `table_id`, optionally verifying the persisted
    /// `owner_token`, and restricts active writes to `[start_pk, end_pk)`.
    pub fn seal_split_range(&self, req: &SplitSealReq) -> Result<u64> {
        if let Some(end) = req.end_pk.as_deref()
            && req.start_pk.as_slice() >= end
        {
            return Err(Error::InvalidArgument(
                "split range start_pk must be strictly less than end_pk".into(),
            ));
        }
        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::SplitSeal,
        };
        self.bridge.before_write(&ctx)?;
        let new_epoch = self.execute_write_tx(req.table_id, &ctx, |tx| {
            let _schema = self.get_table_schema_for_write(tx, req.table_id)?;
            let mut fence = load_split_state_tx(tx, req.table_id)?;
            if apply_split_seal_transition(&mut fence, req)? {
                let key = keys::meta_key(req.table_id, b"split_state")?;
                tx.put(&key, &fence.encode()?)?;
            }
            Ok(fence.epoch)
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(new_epoch)
    }

    /// Returns the current persisted `SplitFenceState` for `table_id`.
    pub fn split_state(&self, table_id: TableId) -> Result<SplitFenceState> {
        let _schema = self.get_table_schema(table_id)?;
        let snap = self.store.snapshot()?;
        let key = keys::meta_key(table_id, b"split_state")?;
        Ok(snap
            .get_with(&key, SplitFenceState::decode)?
            .unwrap_or_default())
    }
}
