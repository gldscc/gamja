use super::decode_u64_meta;
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{
            decode_cdc_from_snapshot_with_limit, encode_lsi_value, encode_lsi_value_with_limit,
            release_slab_blob_tx,
        },
        projection::{extract_gsi_keys, load_counters_tx, project_gsi_item, save_counters_tx},
        store_io::scan_snapshot_range,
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
use volume::Snapshot;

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
        let schema = self.engine.get_table_schema(req.table_id)?;
        let snap = self.engine.store.snapshot()?;
        let high_watermark = snap
            .get_with(&keys::meta_key(req.table_id, b"cdc_seq")?, |raw| {
                decode_u64_meta(Some(raw), "invalid cdc_seq metadata")
            })?
            .unwrap_or(0);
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
        let cur_ack = snap
            .get_with(&ack_key, |raw| {
                decode_u64_meta(Some(raw), "invalid cdc_ack metadata")
            })?
            .unwrap_or(0);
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
        let first = del_keys.len().min(max_ops.saturating_sub(2));
        self.engine.execute_write_tx(req.table_id, &ctx, |tx| {
            let latest_raw = tx.get(&ack_key)?;
            let latest_ack = decode_u64_meta(latest_raw.as_deref(), "invalid cdc_ack metadata")?;
            if req.up_to_sequence <= latest_ack {
                return Ok(());
            }
            tx.put(&ack_key, &req.up_to_sequence.to_be_bytes())?;
            delete_cdc_keys_tx(tx, &del_keys[..first])?;
            let mut counters = load_counters_tx(tx, req.table_id)?;
            counters.cdc_events_pending = counters.cdc_events_pending.saturating_sub(deleted_total);
            save_counters_tx(tx, req.table_id, &counters)?;
            Ok(())
        })?;

        for chunk in del_keys[first..].chunks(max_ops) {
            self.engine.execute_write_tx(req.table_id, &ctx, |tx| {
                delete_cdc_keys_tx(tx, chunk)?;
                Ok(())
            })?;
        }
        self.engine
            .bridge
            .after_commit(&ctx, self.engine.store.generation()?)?;
        Ok(())
    }

    /// Consumes up to `limit` unacknowledged CDC records from `table_id`, invokes `apply` once
    /// with the polled batch, and advances the durable ack watermark idempotently.
    pub fn apply_cdc_batch<F>(&self, table_id: TableId, limit: usize, mut apply: F) -> Result<usize>
    where
        F: FnMut(&[TableStreamRecord]) -> Result<()>,
    {
        if limit == 0 {
            return Ok(0);
        }
        let snap = self.engine.store.snapshot()?;
        let ack_key = keys::meta_key(table_id, b"cdc_ack")?;
        let cur_ack = snap
            .get_with(&ack_key, |raw| {
                decode_u64_meta(Some(raw), "invalid cdc_ack metadata")
            })?
            .unwrap_or(0);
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
        self.ack_cdc(&AckCdcReq {
            table_id,
            partition_id: self.engine.default_partition_id,
            up_to_sequence: last_seq,
        })?;
        Ok(polled.records.len())
    }

    /// Atomically materializes all GSI entries across `records` into `volume::Store` in a
    /// single collapsed write transaction.
    ///
    /// Deletes stale `/gsi/` keys and persists projected entries in chronological sequence order,
    /// collapsing multiple updates/removals targeting the same GSI key so later records win.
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

    /// Polls up to `limit` unacknowledged CDC records for `table_id` and commits all collapsed
    /// GSI puts/deletes, `cdc_ack` watermark advance, drained CDC key deletions, and
    /// `counters.cdc_events_pending` decrement in one single atomic `execute_write_tx`.
    pub fn apply_local_gsi_batch(&self, table_id: TableId, limit: usize) -> Result<usize> {
        if limit == 0 {
            return Ok(0);
        }
        let schema = self.engine.get_table_schema(table_id)?;
        if schema.gsis.is_empty() {
            return Ok(0);
        }
        let snap = self.engine.store.snapshot()?;
        let ack_key = keys::meta_key(table_id, b"cdc_ack")?;
        let cur_ack = snap
            .get_with(&ack_key, |raw| {
                decode_u64_meta(Some(raw), "invalid cdc_ack metadata")
            })?
            .unwrap_or(0);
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
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::GsiApply,
        };
        self.engine.bridge.before_write(&ctx)?;
        let applied = self.engine.execute_write_tx(table_id, &ctx, |tx| {
            let _ = self.engine.get_table_schema_for_write(tx, table_id)?;
            let latest_raw = tx.get(&ack_key)?;
            let latest_ack = decode_u64_meta(latest_raw.as_deref(), "invalid cdc_ack metadata")?;
            if last_seq <= latest_ack {
                return Ok(0);
            }
            let (ops, keys_to_delete, applied_count) = if latest_ack == cur_ack {
                (initial_ops, cdc_keys.as_slice(), records.len())
            } else {
                let first_unacked = records.partition_point(|r| r.sequence <= latest_ack);
                (
                    collapse_gsi_ops(&schema, &records[first_unacked..])?,
                    &cdc_keys[first_unacked..],
                    records.len() - first_unacked,
                )
            };
            apply_collapsed_gsi_ops_tx(tx, ops)?;
            tx.put(&ack_key, &last_seq.to_be_bytes())?;
            let deleted = delete_cdc_keys_tx(tx, keys_to_delete)?;
            let mut counters = load_counters_tx(tx, table_id)?;
            counters.cdc_events_pending = counters.cdc_events_pending.saturating_sub(deleted);
            save_counters_tx(tx, table_id, &counters)?;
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

fn scan_cdc_after_snap(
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

fn delete_cdc_keys_tx(tx: &mut TableWriteTx, keys: &[Vec<u8>]) -> Result<u64> {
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
