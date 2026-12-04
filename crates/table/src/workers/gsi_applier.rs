use super::decode_u64_meta;
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{decode_cdc_from_snapshot, encode_lsi_value},
        projection::{extract_gsi_keys, load_counters_tx, project_gsi_item, save_counters_tx},
        store_io::scan_snapshot_range,
    },
    keys,
};
use contracts::table::{
    AckCdcReq, PollCdcReq, PollCdcResp, TableId, TableSchema, TableStreamRecord,
};
use model::{Error, Result};

/// Ordered CDC outbox consumer and idempotent GSI applier.
pub struct GsiApplier<'a> {
    engine: &'a TableEngine,
}

impl<'a> GsiApplier<'a> {
    pub fn new(engine: &'a TableEngine) -> Self {
        Self { engine }
    }

    /// Polls ordered `/cdc/` records strictly after `req.after_sequence` up to `req.limit`.
    pub fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        req.validate()?;
        let _schema = self.engine.get_table_schema(req.table_id)?;
        let snap = self.engine.store.snapshot()?;
        let raw_seq = snap.get(&keys::meta_key(req.table_id, b"cdc_seq")?)?;
        let high_watermark = decode_u64_meta(raw_seq.as_deref(), "invalid cdc_seq metadata")?;
        let start = keys::cdc_key(req.table_id, req.after_sequence.saturating_add(1))?;
        let end = keys::prefix_end(&keys::cdc_prefix(req.table_id)?);
        let mut records = Vec::new();
        scan_snapshot_range(&snap, &start, end.as_deref(), None, true, |_k, v| {
            let rec = decode_cdc_from_snapshot(&snap, v)?;
            records.push(rec);
            Ok(records.len() < req.limit)
        })?;
        Ok(PollCdcResp {
            records,
            high_watermark,
        })
    }

    /// Idempotently advances the durable CDC watermark and prunes acknowledged records.
    pub fn ack_cdc(&self, req: &AckCdcReq) -> Result<()> {
        req.validate()?;
        let _schema = self.engine.get_table_schema(req.table_id)?;
        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::CdcAck,
        };
        self.engine.bridge.before_write(&ctx)?;

        let snap = self.engine.store.snapshot()?;
        let ack_key = keys::meta_key(req.table_id, b"cdc_ack")?;
        let raw_ack = snap.get(&ack_key)?;
        let cur_ack = decode_u64_meta(raw_ack.as_deref(), "invalid cdc_ack metadata")?;
        if req.up_to_sequence <= cur_ack {
            return Ok(());
        }
        let mut del_keys = Vec::new();
        let prefix = keys::cdc_prefix(req.table_id)?;
        let upper = keys::cdc_key(req.table_id, req.up_to_sequence.saturating_add(1))?;
        scan_snapshot_range(&snap, &prefix, Some(&upper), None, true, |k, _v| {
            del_keys.push(k.to_vec());
            Ok(true)
        })?;
        drop(snap);

        let max_ops = (self.engine.store.limits().write_limit().operations / 2).max(16);
        let deleted_total = del_keys.len() as u64;
        self.engine.execute_write_tx(req.table_id, &ctx, |tx| {
            let latest_raw = tx.get(&ack_key)?;
            let latest_ack = decode_u64_meta(latest_raw.as_deref(), "invalid cdc_ack metadata")?;
            if req.up_to_sequence <= latest_ack {
                return Ok(());
            }
            tx.put(&ack_key, &req.up_to_sequence.to_be_bytes())?;
            let first = del_keys.len().min(max_ops.saturating_sub(2));
            for dk in &del_keys[..first] {
                if let Some(raw) = tx.get(dk)? {
                    crate::engine::codec::cleanup_chunked_blob_tx(tx, Some(&raw), 0)?;
                }
                tx.delete(dk)?;
            }
            let mut counters = load_counters_tx(tx, req.table_id)?;
            counters.cdc_events_pending = counters.cdc_events_pending.saturating_sub(deleted_total);
            save_counters_tx(tx, req.table_id, &counters)?;
            Ok(())
        })?;

        let first = del_keys.len().min(max_ops.saturating_sub(2));
        for chunk in del_keys[first..].chunks(max_ops) {
            self.engine.execute_write_tx(req.table_id, &ctx, |tx| {
                for dk in chunk {
                    if let Some(raw) = tx.get(dk)? {
                        crate::engine::codec::cleanup_chunked_blob_tx(tx, Some(&raw), 0)?;
                    }
                    tx.delete(dk)?;
                }
                Ok(())
            })?;
        }
        self.engine
            .bridge
            .after_commit(&ctx, self.engine.store.generation()?)?;
        Ok(())
    }

    /// Consumes up to `limit` unacknowledged CDC records from `table_id`, invokes `apply`, and
    /// advances the durable ack watermark idempotently.
    pub fn apply_cdc_batch<F>(&self, table_id: TableId, limit: usize, mut apply: F) -> Result<usize>
    where
        F: FnMut(&TableStreamRecord) -> Result<()>,
    {
        if limit == 0 {
            return Ok(0);
        }
        let snap = self.engine.store.snapshot()?;
        let ack_key = keys::meta_key(table_id, b"cdc_ack")?;
        let raw_ack = snap.get(&ack_key)?;
        let cur_ack = decode_u64_meta(raw_ack.as_deref(), "invalid cdc_ack metadata")?;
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
        let mut last_seq = cur_ack;
        for rec in &polled.records {
            apply(rec)?;
            last_seq = rec.sequence;
        }
        self.ack_cdc(&AckCdcReq {
            table_id,
            partition_id: self.engine.default_partition_id,
            up_to_sequence: last_seq,
        })?;
        Ok(polled.records.len())
    }

    /// Atomically materializes all GSI entries for a single CDC record into `volume::Store`.
    ///
    /// Deletes stale `/gsi/` keys when GSI key attributes change or the item is removed, and
    /// persists projected entries honoring `Projection::All | KeysOnly | Include`.
    pub fn apply_gsi_record(&self, schema: &TableSchema, record: &TableStreamRecord) -> Result<()> {
        if schema.gsis.is_empty() {
            return Ok(());
        }
        let mut deletions: Vec<Vec<u8>> = Vec::new();
        let mut puts: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for gsi in &schema.gsis {
            let gsi_id = keys::deterministic_index_id(&gsi.name);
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
                deletions.push(ok);
            }
            if let (Some(nk), Some(item)) = (new_k, record.new_image.as_ref()) {
                let projected = project_gsi_item(item, schema, gsi);
                puts.push((nk, encode_lsi_value(&projected)?));
            }
        }
        if deletions.is_empty() && puts.is_empty() {
            return Ok(());
        }
        let ctx = WriteContext {
            table_id: schema.id,
            kind: WriteOpKind::GsiApply,
        };
        self.engine.bridge.before_write(&ctx)?;
        let local_schema_key = keys::meta_key(schema.id, b"schema")?;
        self.engine.execute_write_tx(schema.id, &ctx, |tx| {
            if tx.get(&local_schema_key)?.is_none() {
                return Err(Error::NotFound);
            }
            for dk in &deletions {
                tx.delete(dk)?;
            }
            for (pk, val) in &puts {
                tx.put(pk, val)?;
            }
            Ok(())
        })?;
        self.engine
            .bridge
            .after_commit(&ctx, self.engine.store.generation()?)?;
        Ok(())
    }

    /// Consumes up to `limit` unacknowledged CDC records for `table_id` and materializes all
    /// declared GSIs locally into `volume::Store`.
    pub fn apply_local_gsi_batch(&self, table_id: TableId, limit: usize) -> Result<usize> {
        let schema = self.engine.get_table_schema(table_id)?;
        if schema.gsis.is_empty() {
            return Ok(0);
        }
        self.apply_cdc_batch(table_id, limit, |rec| self.apply_gsi_record(&schema, rec))
    }
}
