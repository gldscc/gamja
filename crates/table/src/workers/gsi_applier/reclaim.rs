//! Decoupled CDC watermark advancement, 24-hour TTL stream reclamation, and Slab release.

use super::{GsiApplier, INVALID_GSI_ACK, INVALID_STREAM_ACK};
use crate::{
    engine::{
        WriteContext, WriteOpKind,
        cdc_gate::{
            GSI_ACK_SEQ_META, STREAM_ACK_SEQ_META, has_async_gsi, is_cdc_stream_expired,
            is_stream_enabled_snap, is_stream_enabled_tx, read_u64_meta_snap, read_u64_meta_tx,
        },
        codec::{decode_cdc_from_snapshot_with_limit, release_slab_blob_tx},
        projection::{load_counters_tx, save_counters_tx},
        store_io::scan_snapshot_range,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{TableId, TableSchema, TableStreamRecord};
use model::{Error, Result};
use volume::Snapshot;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AckConsumer {
    Gsi,
    Stream,
}

impl GsiApplier<'_> {
    pub(super) fn advance_watermark_and_prune(
        &self,
        schema: &TableSchema,
        up_to_sequence: u64,
        consumer: AckConsumer,
    ) -> Result<()> {
        let table_id = schema.id;
        let async_gsi = has_async_gsi(schema);
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::CdcAck,
        };
        self.engine.bridge.before_write(&ctx)?;

        let snap = self.engine.store.snapshot()?;
        let stream_enabled = is_stream_enabled_snap(&snap, table_id)?;
        let cur_gsi_ack = read_u64_meta_snap(&snap, table_id, GSI_ACK_SEQ_META, INVALID_GSI_ACK)?;
        let cur_stream_ack =
            read_u64_meta_snap(&snap, table_id, STREAM_ACK_SEQ_META, INVALID_STREAM_ACK)?;
        let (target_meta, cur_target_ack, prune_up_to) = match consumer {
            AckConsumer::Gsi => {
                let next_gsi = cur_gsi_ack.max(up_to_sequence);
                let prune = if stream_enabled {
                    next_gsi.min(cur_stream_ack)
                } else {
                    next_gsi
                };
                (GSI_ACK_SEQ_META, cur_gsi_ack, prune)
            }
            AckConsumer::Stream => {
                let next_stream = cur_stream_ack.max(up_to_sequence);
                let prune = if async_gsi {
                    cur_gsi_ack.min(next_stream)
                } else {
                    next_stream
                };
                (STREAM_ACK_SEQ_META, cur_stream_ack, prune)
            }
        };
        if up_to_sequence <= cur_target_ack {
            return Ok(());
        }
        let del_keys = collect_cdc_keys_up_to(&snap, table_id, prune_up_to)?;
        drop(snap);

        let target_key = keys::meta_key(table_id, target_meta)?;
        let max_ops = (self.engine.store.limits().write_limit().operations / 2).max(16);
        let first = del_keys.len().min(max_ops.saturating_sub(3));
        let updated = self.engine.execute_write_tx(table_id, &ctx, |tx| {
            let latest_ack = read_u64_meta_tx(tx, table_id, target_meta, INVALID_GSI_ACK)?;
            if up_to_sequence <= latest_ack {
                return Ok(false);
            }
            tx.put(&target_key, &up_to_sequence.to_be_bytes())?;
            let tx_stream_enabled = is_stream_enabled_tx(tx, table_id)?;
            let tx_gsi_ack = match consumer {
                AckConsumer::Gsi => up_to_sequence,
                AckConsumer::Stream => {
                    read_u64_meta_tx(tx, table_id, GSI_ACK_SEQ_META, INVALID_GSI_ACK)?
                }
            };
            let tx_stream_ack = match consumer {
                AckConsumer::Stream => up_to_sequence,
                AckConsumer::Gsi => {
                    read_u64_meta_tx(tx, table_id, STREAM_ACK_SEQ_META, INVALID_STREAM_ACK)?
                }
            };
            let tx_prune =
                safe_prune_watermark(async_gsi, tx_stream_enabled, tx_gsi_ack, tx_stream_ack);
            let deleted = delete_cdc_entries_up_to_tx(tx, &del_keys[..first], tx_prune)?;
            if deleted > 0 {
                let mut counters = load_counters_tx(tx, table_id)?;
                counters.cdc_events_pending = counters.cdc_events_pending.saturating_sub(deleted);
                save_counters_tx(tx, table_id, &counters)?;
            }
            Ok(true)
        })?;
        if !updated {
            return Ok(());
        }

        for chunk in del_keys[first..].chunks(max_ops.saturating_sub(2).max(1)) {
            self.engine.execute_write_tx(table_id, &ctx, |tx| {
                let tx_stream_enabled = is_stream_enabled_tx(tx, table_id)?;
                let tx_gsi_ack = read_u64_meta_tx(tx, table_id, GSI_ACK_SEQ_META, INVALID_GSI_ACK)?;
                let tx_stream_ack =
                    read_u64_meta_tx(tx, table_id, STREAM_ACK_SEQ_META, INVALID_STREAM_ACK)?;
                let tx_prune =
                    safe_prune_watermark(async_gsi, tx_stream_enabled, tx_gsi_ack, tx_stream_ack);
                let deleted = delete_cdc_entries_up_to_tx(tx, chunk, tx_prune)?;
                if deleted > 0 {
                    let mut counters = load_counters_tx(tx, table_id)?;
                    counters.cdc_events_pending =
                        counters.cdc_events_pending.saturating_sub(deleted);
                    save_counters_tx(tx, table_id, &counters)?;
                }
                Ok(())
            })?;
        }
        self.engine
            .bridge
            .after_commit(&ctx, self.engine.store.generation()?)?;
        Ok(())
    }

    /// Boundedly reclaims `/cdc/<seq>` rows (and out-of-line CDC Slab `ExtentPtr`s) that are
    /// past all active consumer watermarks OR have exceeded the 24-hour external stream retention
    /// TTL. Never reclaims records not yet materialized by `GsiApplier` on async-GSI tables.
    pub fn reclaim_expired_cdc(&self, table_id: TableId, limit: usize) -> Result<usize> {
        if limit == 0 {
            return Ok(0);
        }
        let schema = self.engine.get_table_schema(table_id)?;
        let async_gsi = has_async_gsi(&schema);
        let snap = self.engine.store.snapshot()?;
        let stream_enabled = is_stream_enabled_snap(&snap, table_id)?;
        let gsi_ack = read_u64_meta_snap(&snap, table_id, GSI_ACK_SEQ_META, INVALID_GSI_ACK)?;
        let stream_ack =
            read_u64_meta_snap(&snap, table_id, STREAM_ACK_SEQ_META, INVALID_STREAM_ACK)?;
        let upper_seq = if async_gsi { gsi_ack } else { u64::MAX };
        if upper_seq == 0 {
            return Ok(0);
        }

        let now_ms = (self.engine.now_ms)();
        let max_item_bytes = schema.max_item_bytes();
        let slab = self.engine.slab_port().as_ref();
        let prefix = keys::cdc_prefix(table_id)?;
        let end = if upper_seq == u64::MAX {
            keys::prefix_end(&prefix)
        } else {
            Some(keys::cdc_key(table_id, upper_seq.saturating_add(1))?)
        };
        let eff_limit = limit.min(contracts::table::MAX_CDC_POLL_LIMIT);
        let mut reclaim: Vec<(u64, Vec<u8>)> = Vec::new();
        scan_snapshot_range(&snap, &prefix, end.as_deref(), None, true, |k, v| {
            let seq = decode_cdc_key_seq(k)?;
            let eligible = if !stream_enabled || seq <= stream_ack {
                true
            } else {
                let rec = decode_cdc_from_snapshot_with_limit(&snap, slab, v, max_item_bytes)?;
                is_cdc_stream_expired(rec.timestamp_ms, now_ms)
            };
            if !eligible {
                return Ok(false);
            }
            reclaim.push((seq, k.to_vec()));
            Ok(reclaim.len() < eff_limit)
        })?;
        drop(snap);

        if reclaim.is_empty() {
            return Ok(0);
        }

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::CdcAck,
        };
        self.engine.bridge.before_write(&ctx)?;
        let stream_ack_key = keys::meta_key(table_id, STREAM_ACK_SEQ_META)?;
        let deleted = self.engine.execute_write_tx(table_id, &ctx, |tx| {
            let tx_gsi_ack = if async_gsi {
                read_u64_meta_tx(tx, table_id, GSI_ACK_SEQ_META, INVALID_GSI_ACK)?
            } else {
                u64::MAX
            };
            let tx_stream_enabled = is_stream_enabled_tx(tx, table_id)?;
            let tx_stream_ack =
                read_u64_meta_tx(tx, table_id, STREAM_ACK_SEQ_META, INVALID_STREAM_ACK)?;
            let mut max_reclaimed_seq = tx_stream_ack;
            let mut keys_to_del = Vec::with_capacity(reclaim.len());
            for (seq, k) in &reclaim {
                if *seq <= tx_gsi_ack {
                    keys_to_del.push(k.clone());
                    if *seq > max_reclaimed_seq {
                        max_reclaimed_seq = *seq;
                    }
                }
            }
            let count = delete_cdc_keys_tx(tx, &keys_to_del)?;
            if tx_stream_enabled && max_reclaimed_seq > tx_stream_ack {
                tx.put(&stream_ack_key, &max_reclaimed_seq.to_be_bytes())?;
            }
            if count > 0 {
                let mut counters = load_counters_tx(tx, table_id)?;
                counters.cdc_events_pending = counters.cdc_events_pending.saturating_sub(count);
                save_counters_tx(tx, table_id, &counters)?;
            }
            Ok(count as usize)
        })?;
        if deleted > 0 {
            self.engine
                .bridge
                .after_commit(&ctx, self.engine.store.generation()?)?;
        }
        Ok(deleted)
    }
}

#[inline]
const fn safe_prune_watermark(
    async_gsi: bool,
    stream_enabled: bool,
    gsi_ack: u64,
    stream_ack: u64,
) -> u64 {
    match (async_gsi, stream_enabled) {
        (true, true) => {
            if gsi_ack < stream_ack {
                gsi_ack
            } else {
                stream_ack
            }
        }
        (true, false) => gsi_ack,
        (false, true) => stream_ack,
        (false, false) => gsi_ack,
    }
}

fn decode_cdc_key_seq(key: &[u8]) -> Result<u64> {
    if key.len() < 8 {
        return Err(Error::corruption("truncated /cdc/ key"));
    }
    model::binary::read_u64_be(&key[key.len() - 8..])
}

fn collect_cdc_keys_up_to(
    snap: &Snapshot,
    table_id: TableId,
    prune_up_to: u64,
) -> Result<Vec<(u64, Vec<u8>)>> {
    if prune_up_to == 0 {
        return Ok(Vec::new());
    }
    let mut del_keys = Vec::new();
    let prefix = keys::cdc_prefix(table_id)?;
    let upper = if prune_up_to == u64::MAX {
        keys::prefix_end(&prefix)
    } else {
        Some(keys::cdc_key(table_id, prune_up_to.saturating_add(1))?)
    };
    scan_snapshot_range(snap, &prefix, upper.as_deref(), None, true, |k, _v| {
        let seq = decode_cdc_key_seq(k)?;
        del_keys.push((seq, k.to_vec()));
        Ok(true)
    })?;
    Ok(del_keys)
}

fn delete_cdc_entries_up_to_tx(
    tx: &mut TableWriteTx,
    entries: &[(u64, Vec<u8>)],
    max_seq: u64,
) -> Result<u64> {
    let mut deleted = 0u64;
    for (seq, dk) in entries {
        if *seq > max_seq {
            continue;
        }
        if let Some(raw) = tx.get(dk)? {
            release_slab_blob_tx(tx, Some(&raw))?;
            tx.delete(dk)?;
            deleted += 1;
        }
    }
    Ok(deleted)
}

pub(super) fn delete_cdc_keys_tx(tx: &mut TableWriteTx, keys: &[Vec<u8>]) -> Result<u64> {
    let mut deleted = 0u64;
    for dk in keys {
        if let Some(raw) = tx.get(dk)? {
            release_slab_blob_tx(tx, Some(&raw))?;
            tx.delete(dk)?;
            deleted += 1;
        }
    }
    Ok(deleted)
}

pub(super) fn scan_cdc_after_snap(
    snap: &Snapshot,
    slab: &dyn contracts::slab::SlabPort,
    schema: &TableSchema,
    after_sequence: u64,
    limit: usize,
    mut cdc_keys: Option<&mut Vec<Vec<u8>>>,
) -> Result<Vec<TableStreamRecord>> {
    let start = keys::cdc_key(schema.id, after_sequence.saturating_add(1))?;
    let end = keys::prefix_end(&keys::cdc_prefix(schema.id)?);
    let max_item_bytes = schema.max_item_bytes();
    let mut records = Vec::new();
    scan_snapshot_range(snap, &start, end.as_deref(), None, true, |k, v| {
        let rec = decode_cdc_from_snapshot_with_limit(snap, slab, v, max_item_bytes)?;
        if let Some(keys_out) = cdc_keys.as_deref_mut() {
            keys_out.push(k.to_vec());
        }
        records.push(rec);
        Ok(records.len() < limit)
    })?;
    Ok(records)
}
