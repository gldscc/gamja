//! Bounded time-only CDC reclamation, fenced by the mandatory GSI cursor.

use super::{GsiApplier, INVALID_GSI_ACK};
use crate::{
    engine::{
        WriteContext, WriteOpKind,
        cdc_gate::{
            GSI_CURSOR_META, has_async_gsi, is_cdc_stream_expired, read_u64_meta_snap,
            read_u64_meta_tx,
        },
        codec::{decode_cdc_from_snapshot_with_limit, release_slab_blob_tx},
        projection::{load_counters_tx, save_counters_tx},
        store_io::scan_snapshot_range,
    },
    keys,
};
use contracts::table::{TableId, TableSchema, TableStreamRecord};
use model::{Error, Result};
use volume::Snapshot;

/// Outcome of one bounded CDC retention reclamation step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CdcReclaimStep {
    pub deleted: usize,
    pub has_more: bool,
}

impl GsiApplier<'_> {
    /// Deletes only expired records that are no longer required for GSI projection.
    /// Every deletion stages the original slab release in the same durable write transaction.
    pub fn reclaim_expired_cdc(&self, table_id: TableId, limit: usize) -> Result<usize> {
        Ok(self.reclaim_expired_cdc_step(table_id, limit)?.deleted)
    }

    /// Bounded CDC retention pass that handles nonmonotonic record timestamps across clock
    /// regressions by advancing a per-table scan cursor with wrap-around instead of terminating
    /// at the first unexpired sequence.
    pub fn reclaim_expired_cdc_step(
        &self,
        table_id: TableId,
        limit: usize,
    ) -> Result<CdcReclaimStep> {
        if limit == 0 {
            return Ok(CdcReclaimStep::default());
        }
        let schema = self.engine.get_table_schema(table_id)?;
        let incarnation_fp = schema.incarnation_fingerprint();
        let snap = self.engine.store.snapshot()?;
        let upper = if has_async_gsi(&schema) {
            read_u64_meta_snap(&snap, table_id, GSI_CURSOR_META, INVALID_GSI_ACK)?
        } else {
            u64::MAX
        };
        if upper == 0 {
            self.engine.clear_cdc_reclaim_cursor(table_id);
            return Ok(CdcReclaimStep::default());
        }
        let now = (self.engine.now_ms)();
        let retention = self.engine.cdc_retention_ms;
        let prefix = keys::cdc_prefix(table_id)?;
        let end = match upper.checked_add(1) {
            Some(seq) => Some(keys::cdc_key(table_id, seq)?),
            None => keys::prefix_end(&prefix),
        };
        // Bound both candidates and the write batch, regardless of table size.
        let limit = limit.min(contracts::table::MAX_CDC_POLL_LIMIT).min(
            (self.engine.store.limits().write_limit().operations / 2)
                .saturating_sub(2)
                .max(1),
        );
        let scan_budget = limit
            .saturating_mul(4)
            .clamp(64, contracts::table::MAX_CDC_POLL_LIMIT * 4);
        let saved_after = self
            .engine
            .cdc_reclaim_cursor(table_id, incarnation_fp)
            .filter(|&seq| seq < upper);
        let start = match saved_after {
            Some(seq) => keys::cdc_key(table_id, seq.saturating_add(1))?,
            None => prefix.clone(),
        };

        let mut candidates = Vec::new();
        let mut scanned = 0usize;
        let mut last_seen_seq = None;
        let mut scan_segment = |seg_start: &[u8], seg_end: Option<&[u8]>| -> Result<bool> {
            let mut hit_budget = false;
            scan_snapshot_range(&snap, seg_start, seg_end, None, true, |k, v| {
                let record = decode_cdc_from_snapshot_with_limit(
                    &snap,
                    self.engine.slab_port().as_ref(),
                    v,
                    schema.max_item_bytes(),
                )?;
                let sequence_bytes = k
                    .strip_prefix(prefix.as_slice())
                    .filter(|suffix| suffix.len() == 8)
                    .ok_or_else(|| Error::corruption("invalid CDC sequence key"))?;
                if record.table_id != table_id
                    || record.sequence != model::binary::read_u64_be(sequence_bytes)?
                {
                    return Err(Error::corruption("CDC record does not match its key"));
                }
                scanned += 1;
                last_seen_seq = Some(record.sequence);
                if is_cdc_stream_expired(record.timestamp_ms, now, retention) {
                    candidates.push((record.sequence, k.to_vec()));
                }
                if candidates.len() >= limit || scanned >= scan_budget {
                    hit_budget = true;
                    return Ok(false);
                }
                Ok(true)
            })?;
            Ok(!hit_budget)
        };

        let phase1_exhausted = scan_segment(&start, end.as_deref())?;
        let completed_full_pass = if phase1_exhausted && saved_after.is_some() {
            scan_segment(&prefix, Some(start.as_slice()))?
        } else {
            phase1_exhausted
        };
        drop(snap);

        if completed_full_pass {
            self.engine.clear_cdc_reclaim_cursor(table_id);
        } else if let Some(seq) = last_seen_seq {
            self.engine
                .set_cdc_reclaim_cursor(table_id, incarnation_fp, seq);
        }

        if candidates.is_empty() {
            return Ok(CdcReclaimStep {
                deleted: 0,
                has_more: false,
            });
        }
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::CdcAck,
        };
        self.engine.bridge.before_write(&ctx)?;
        let deleted = self.engine.execute_write_tx(table_id, &ctx, |tx| {
            let current = self.engine.get_table_schema_for_write(tx, table_id)?;
            if current.incarnation_fingerprint() != incarnation_fp {
                return Ok(0);
            }
            let upper = if has_async_gsi(&current) {
                read_u64_meta_tx(tx, table_id, GSI_CURSOR_META, INVALID_GSI_ACK)?
            } else {
                u64::MAX
            };
            let mut count = 0;
            for (seq, key) in &candidates {
                if *seq <= upper
                    && let Some(raw) = tx.get(key)?
                {
                    release_slab_blob_tx(tx, Some(&raw))?;
                    tx.delete(key)?;
                    count += 1;
                }
            }
            if count != 0 {
                let mut counters = load_counters_tx(tx, table_id)?;
                counters.cdc_events_pending = counters.cdc_events_pending.saturating_sub(count);
                save_counters_tx(tx, table_id, &counters)?;
            }
            Ok(count as usize)
        })?;
        if deleted != 0 {
            self.engine
                .bridge
                .after_commit(&ctx, self.engine.store.generation()?)?;
        }
        Ok(CdcReclaimStep {
            deleted,
            has_more: deleted != 0 && !completed_full_pass,
        })
    }
}

pub(super) fn scan_cdc_after_snap(
    snap: &Snapshot,
    slab: &dyn contracts::slab::SlabPort,
    schema: &TableSchema,
    after_sequence: u64,
    limit: usize,
) -> Result<Vec<TableStreamRecord>> {
    let Some(next) = after_sequence.checked_add(1) else {
        return Ok(Vec::new());
    };
    let start = keys::cdc_key(schema.id, next)?;
    let end = keys::prefix_end(&keys::cdc_prefix(schema.id)?);
    let max_item_bytes = schema.max_item_bytes();
    let mut records = Vec::new();
    scan_snapshot_range(snap, &start, end.as_deref(), None, true, |_, v| {
        let rec = decode_cdc_from_snapshot_with_limit(snap, slab, v, max_item_bytes)?;
        records.push(rec);
        Ok(records.len() < limit)
    })?;
    Ok(records)
}
