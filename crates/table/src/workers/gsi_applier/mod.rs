mod reclaim;

use self::reclaim::{AckConsumer, delete_cdc_keys_tx, scan_cdc_after_snap};
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        cdc_gate::{
            GSI_ACK_SEQ_META, STREAM_ACK_SEQ_META, has_async_gsi, is_cdc_stream_expired,
            is_stream_enabled_snap, is_stream_enabled_tx, read_u64_meta_snap, read_u64_meta_tx,
        },
        codec::{encode_lsi_value, encode_lsi_value_with_limit},
        projection::{extract_gsi_keys, load_counters_tx, project_gsi_item, save_counters_tx},
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{
    AckCdcReq, ApplyGsiBatchReq, GsiMutation, PollCdcReq, PollCdcResp, TableId, TableSchema,
    TableStreamRecord,
};
use model::{Error, Result};
use std::collections::BTreeMap;

pub(super) const INVALID_CDC_SEQ: &str = "invalid cdc_seq metadata";
pub(super) const INVALID_GSI_ACK: &str = "invalid gsi_ack_seq metadata";
pub(super) const INVALID_STREAM_ACK: &str = "invalid stream_ack_seq metadata";

/// Ordered CDC outbox consumer and idempotent GSI applier with independent
/// `gsi_ack_seq` and `stream_ack_seq` watermarks plus bounded 24-hour stream retention GC.
pub struct GsiApplier<'a> {
    pub(super) engine: &'a TableEngine,
}

impl<'a> GsiApplier<'a> {
    pub fn new(engine: &'a TableEngine) -> Self {
        Self { engine }
    }

    /// Polls ordered `/cdc/` records strictly after `req.after_sequence` up to `req.limit`.
    pub fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        req.validate()?;
        let schema = self.engine.get_table_schema(req.table_id)?;
        let snap = self.engine.store.snapshot()?;
        let high_watermark = read_u64_meta_snap(&snap, req.table_id, b"cdc_seq", INVALID_CDC_SEQ)?;
        let records = scan_cdc_after_snap(
            &snap,
            self.engine.slab_port().as_ref(),
            &schema,
            req.after_sequence,
            req.limit,
            None,
        )?;
        Ok(PollCdcResp {
            records,
            high_watermark,
        })
    }

    /// Idempotently advances the external consumer CDC watermark and reclaims records past
    /// all active consumer watermarks (releasing out-of-line CDC Slab extents).
    ///
    /// - When external CDC streaming is enabled, advances `stream_ack_seq` and prunes only up
    ///   to `min(gsi_ack_seq, stream_ack_seq)` on async-GSI tables (or `stream_ack_seq` on
    ///   stream-only tables) so `GsiApplier` and external stream readers never starve each other.
    /// - When external CDC streaming is disabled, advances `gsi_ack_seq` and prunes up to it.
    pub fn ack_cdc(&self, req: &AckCdcReq) -> Result<()> {
        req.validate()?;
        let schema = self.engine.get_table_schema(req.table_id)?;
        let stream_enabled = {
            let snap = self.engine.store.snapshot()?;
            is_stream_enabled_snap(&snap, req.table_id)?
        };
        self.advance_watermark_and_prune(
            &schema,
            req.up_to_sequence,
            if stream_enabled {
                AckConsumer::Stream
            } else {
                AckConsumer::Gsi
            },
        )
    }

    /// Advances `gsi_ack_seq` after a routed/remote GSI batch succeeds and prunes only records
    /// no longer needed by any active stream consumer.
    pub fn ack_gsi_cdc(&self, table_id: TableId, up_to_sequence: u64) -> Result<()> {
        let schema = self.engine.get_table_schema(table_id)?;
        self.advance_watermark_and_prune(&schema, up_to_sequence, AckConsumer::Gsi)
    }

    /// Consumes up to `limit` unacknowledged GSI CDC records from `table_id`, invokes `apply`
    /// once with the polled batch, and advances `gsi_ack_seq` idempotently without starving
    /// external `PollCdcReq` stream consumers.
    pub fn apply_cdc_batch<F>(&self, table_id: TableId, limit: usize, mut apply: F) -> Result<usize>
    where
        F: FnMut(&[TableStreamRecord]) -> Result<()>,
    {
        if limit == 0 {
            return Ok(0);
        }
        let snap = self.engine.store.snapshot()?;
        let cur_ack = read_u64_meta_snap(&snap, table_id, GSI_ACK_SEQ_META, INVALID_GSI_ACK)?;
        drop(snap);

        let polled = self.poll_cdc(&PollCdcReq {
            table_id,
            partition_id: self.engine.default_partition_id,
            after_sequence: cur_ack,
            limit: limit.min(contracts::table::MAX_CDC_POLL_LIMIT),
        })?;
        if polled.records.is_empty() {
            return Ok(0);
        }
        let last_seq = polled.records.last().map_or(cur_ack, |r| r.sequence);
        apply(&polled.records)?;
        self.ack_gsi_cdc(table_id, last_seq)?;
        Ok(polled.records.len())
    }

    /// Atomically materializes all GSI entries across `records` into `volume::Store` in a
    /// single collapsed write transaction.
    pub fn apply_gsi_batch(
        &self,
        schema: &TableSchema,
        records: &[TableStreamRecord],
    ) -> Result<()> {
        let ops = collapse_gsi_ops(schema, records)?;
        if ops.is_empty() {
            return Ok(());
        }
        let ctx = WriteContext {
            table_id: schema.id,
            kind: WriteOpKind::GsiApply,
        };
        self.engine.bridge.before_write(&ctx)?;
        self.engine.execute_write_tx(schema.id, &ctx, |tx| {
            let _ = self.engine.get_table_schema_for_write(tx, schema.id)?;
            apply_collapsed_gsi_ops_tx(tx, ops)
        })?;
        self.engine
            .bridge
            .after_commit(&ctx, self.engine.store.generation()?)?;
        Ok(())
    }

    /// Polls up to `limit` unacknowledged GSI CDC records for `table_id` and commits all
    /// collapsed GSI puts/deletes, `gsi_ack_seq` watermark advance, safe CDC key deletions
    /// (respecting any active external stream consumer), and `cdc_events_pending` update in one
    /// atomic `execute_write_tx`.
    pub fn apply_local_gsi_batch(&self, table_id: TableId, limit: usize) -> Result<usize> {
        if limit == 0 {
            return Ok(0);
        }
        let schema = self.engine.get_table_schema(table_id)?;
        if !has_async_gsi(&schema) {
            return Ok(0);
        }
        let snap = self.engine.store.snapshot()?;
        let cur_ack = read_u64_meta_snap(&snap, table_id, GSI_ACK_SEQ_META, INVALID_GSI_ACK)?;
        let effective_limit = limit.min(contracts::table::MAX_CDC_POLL_LIMIT);
        let mut cdc_keys = Vec::new();
        let records = scan_cdc_after_snap(
            &snap,
            self.engine.slab_port().as_ref(),
            &schema,
            cur_ack,
            effective_limit,
            Some(&mut cdc_keys),
        )?;
        drop(snap);
        if records.is_empty() {
            return Ok(0);
        }

        let last_seq = records.last().map_or(cur_ack, |r| r.sequence);
        let initial_ops = collapse_gsi_ops(&schema, &records)?;
        let ack_key = keys::meta_key(table_id, GSI_ACK_SEQ_META)?;
        let stream_ack_key = keys::meta_key(table_id, STREAM_ACK_SEQ_META)?;
        let now_ms = (self.engine.now_ms)();
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::GsiApply,
        };
        self.engine.bridge.before_write(&ctx)?;
        let applied = self.engine.execute_write_tx(table_id, &ctx, |tx| {
            let _ = self.engine.get_table_schema_for_write(tx, table_id)?;
            let latest_ack = read_u64_meta_tx(tx, table_id, GSI_ACK_SEQ_META, INVALID_GSI_ACK)?;
            if last_seq <= latest_ack {
                return Ok(0);
            }
            let (ops, rec_slice, key_slice, applied_count) = if latest_ack == cur_ack {
                (
                    initial_ops,
                    records.as_slice(),
                    cdc_keys.as_slice(),
                    records.len(),
                )
            } else {
                let first_unacked = records.partition_point(|r| r.sequence <= latest_ack);
                (
                    collapse_gsi_ops(&schema, &records[first_unacked..])?,
                    &records[first_unacked..],
                    &cdc_keys[first_unacked..],
                    records.len() - first_unacked,
                )
            };
            apply_collapsed_gsi_ops_tx(tx, ops)?;
            tx.put(&ack_key, &last_seq.to_be_bytes())?;

            let stream_enabled = is_stream_enabled_tx(tx, table_id)?;
            let deleted = if !stream_enabled {
                delete_cdc_keys_tx(tx, key_slice)?
            } else {
                let stream_ack =
                    read_u64_meta_tx(tx, table_id, STREAM_ACK_SEQ_META, INVALID_STREAM_ACK)?;
                let mut to_del = Vec::new();
                let mut expired_max_seq = stream_ack;
                for (rec, dk) in rec_slice.iter().zip(key_slice.iter()) {
                    if rec.sequence <= stream_ack || is_cdc_stream_expired(rec.timestamp_ms, now_ms)
                    {
                        to_del.push(dk.clone());
                        if rec.sequence > expired_max_seq {
                            expired_max_seq = rec.sequence;
                        }
                    }
                }
                if expired_max_seq > stream_ack {
                    tx.put(&stream_ack_key, &expired_max_seq.to_be_bytes())?;
                }
                delete_cdc_keys_tx(tx, &to_del)?
            };
            if deleted > 0 {
                let mut counters = load_counters_tx(tx, table_id)?;
                counters.cdc_events_pending = counters.cdc_events_pending.saturating_sub(deleted);
                save_counters_tx(tx, table_id, &counters)?;
            }
            Ok(applied_count)
        })?;
        if applied > 0 {
            self.engine
                .bridge
                .after_commit(&ctx, self.engine.store.generation()?)?;
        }
        Ok(applied)
    }

    /// Atomically applies a routed batch of [`GsiMutation`] puts/deletes onto this owning
    /// partition in one write transaction.
    pub fn apply_gsi_mutations(&self, req: &ApplyGsiBatchReq) -> Result<()> {
        let schema = self.engine.get_table_schema(req.table_id)?;
        req.validate_with_limit(schema.max_item_bytes())?;
        let mut ops: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        for mutation in &req.mutations {
            match mutation {
                GsiMutation::Put {
                    index_name,
                    gsi_pk,
                    gsi_sk,
                    base_key,
                    projected_item,
                } => {
                    let gsi = schema
                        .gsis
                        .iter()
                        .find(|g| g.name == *index_name)
                        .ok_or_else(|| Error::InvalidArgument("GSI index not found".into()))?;
                    if gsi_pk.kind() != gsi.key_schema.partition_key.kind {
                        return Err(Error::InvalidArgument(
                            "GSI partition key type mismatch".into(),
                        ));
                    }
                    match (gsi_sk, &gsi.key_schema.sort_key) {
                        (Some(sk), Some(expected)) if sk.kind() == expected.kind => {}
                        (None, None) => {}
                        _ => {
                            return Err(Error::InvalidArgument(
                                "GSI sort key presence or type mismatch".into(),
                            ));
                        }
                    }
                    let gsi_id = keys::deterministic_index_id(&gsi.name);
                    let k = keys::gsi_key(schema.id, gsi_id, gsi_pk, gsi_sk.as_ref(), base_key)?;
                    let encoded =
                        encode_lsi_value_with_limit(projected_item, schema.max_item_bytes())?;
                    ops.insert(k, Some(encoded));
                }
                GsiMutation::Delete {
                    index_name,
                    gsi_pk,
                    gsi_sk,
                    base_key,
                } => {
                    let gsi = schema
                        .gsis
                        .iter()
                        .find(|g| g.name == *index_name)
                        .ok_or_else(|| Error::InvalidArgument("GSI index not found".into()))?;
                    let gsi_id = keys::deterministic_index_id(&gsi.name);
                    let k = keys::gsi_key(schema.id, gsi_id, gsi_pk, gsi_sk.as_ref(), base_key)?;
                    ops.insert(k, None);
                }
            }
        }
        if ops.is_empty() {
            return Ok(());
        }
        let ctx = WriteContext {
            table_id: schema.id,
            kind: WriteOpKind::GsiApply,
        };
        self.engine.bridge.before_write(&ctx)?;
        self.engine.execute_write_tx(schema.id, &ctx, |tx| {
            let _ = self.engine.get_table_schema_for_write(tx, schema.id)?;
            apply_collapsed_gsi_ops_tx(tx, ops)
        })?;
        self.engine
            .bridge
            .after_commit(&ctx, self.engine.store.generation()?)?;
        Ok(())
    }
}

fn collapse_gsi_ops(
    schema: &TableSchema,
    records: &[TableStreamRecord],
) -> Result<BTreeMap<Vec<u8>, Option<Vec<u8>>>> {
    let mut ops = BTreeMap::new();
    if schema.gsis.is_empty() || records.is_empty() {
        return Ok(ops);
    }
    let gsis: Vec<_> = schema
        .gsis
        .iter()
        .map(|gsi| (keys::deterministic_index_id(&gsi.name), gsi))
        .collect();
    for record in records {
        for &(gsi_id, gsi) in &gsis {
            let old_keys = record
                .old_image
                .as_ref()
                .and_then(|item| extract_gsi_keys(item, gsi).ok().flatten());
            let new_keys = record
                .new_image
                .as_ref()
                .and_then(|item| extract_gsi_keys(item, gsi).ok().flatten());
            let old_k = match &old_keys {
                Some((gpk, gsk)) => Some(keys::gsi_key(
                    schema.id,
                    gsi_id,
                    gpk,
                    gsk.as_ref(),
                    &record.key,
                )?),
                None => None,
            };
            let new_k = match &new_keys {
                Some((gpk, gsk)) => Some(keys::gsi_key(
                    schema.id,
                    gsi_id,
                    gpk,
                    gsk.as_ref(),
                    &record.key,
                )?),
                None => None,
            };
            if let Some(ok) = old_k
                && new_k.as_ref() != Some(&ok)
            {
                ops.insert(ok, None);
            }
            if let (Some(nk), Some(item)) = (new_k, record.new_image.as_ref()) {
                let projected = project_gsi_item(item, schema, gsi);
                ops.insert(nk, Some(encode_lsi_value(&projected)?));
            }
        }
    }
    Ok(ops)
}

fn apply_collapsed_gsi_ops_tx(
    tx: &mut TableWriteTx,
    ops: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<()> {
    for (key, val) in ops {
        match val {
            Some(encoded) => tx.put_owned(key, encoded)?,
            None => tx.delete_owned(key)?,
        }
    }
    Ok(())
}
