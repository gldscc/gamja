use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        cdc_gate::CdcEmission,
        projection::{ItemTransition, apply_item_transition, load_row_tx},
        store_io::scan_snapshot_range,
        tx_2pc::enforce_no_active_2pc_lock,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{TableConflict, TableId, TableKey, TableSchema};
use model::Result;
use volume::AppendedPageBudgetExceeded;

/// Micro-batch TTL expiration worker scanning `/ttl/` up to `now_secs` without full-table scans.
pub struct TtlReaper<'a> {
    engine: &'a TableEngine,
}

impl<'a> TtlReaper<'a> {
    pub fn new(engine: &'a TableEngine) -> Self {
        Self { engine }
    }

    /// Reaps up to `batch_limit` expired items whose TTL timestamp `<= now_secs`, atomically
    /// deleting Primary row, LSIs, TTL entry, and `vec_delta` entries in one transaction.
    pub fn reap_expired_once(
        &self,
        table_id: TableId,
        now_secs: u64,
        batch_limit: usize,
    ) -> Result<usize> {
        if batch_limit == 0 {
            return Ok(0);
        }
        let schema = self.engine.get_table_schema(table_id)?;
        if !schema.ttl.as_ref().is_some_and(|t| t.enabled) {
            return Ok(0);
        }

        let expired = self.collect_expired_keys(table_id, now_secs, batch_limit)?;
        if expired.is_empty() {
            return Ok(0);
        }

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::TtlReap,
        };
        self.engine.bridge.before_write(&ctx)?;

        let mut chunk_limit =
            (self.engine.store.limits().write_limit().operations / 12).clamp(1, 64);
        let max_bytes = (self.engine.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        let mut reaped = 0usize;
        let now_ms = (self.engine.now_ms)();

        let mut pos = 0usize;
        while pos < expired.len() {
            let chunk = &expired[pos..];
            chunk_limit = chunk_limit.min(chunk.len());
            let attempt = self.engine.execute_write_tx(table_id, &ctx, |tx| {
                self.reap_chunk_tx(tx, table_id, chunk, chunk_limit, max_bytes, now_ms)
            });
            let (processed, count) = match attempt {
                // Retry only a definite rejection from the shared approval page guard.
                Err(error)
                    if chunk_limit > 1
                        && AppendedPageBudgetExceeded::from_error(&error).is_some() =>
                {
                    chunk_limit = chunk_limit.div_ceil(2);
                    continue;
                }
                result => result?,
            };
            reaped += count;
            self.engine
                .bridge
                .after_commit(&ctx, self.engine.store.generation()?)?;
            pos += processed;
        }
        Ok(reaped)
    }

    fn collect_expired_keys(
        &self,
        table_id: TableId,
        now_secs: u64,
        batch_limit: usize,
    ) -> Result<Vec<(Vec<u8>, TableKey)>> {
        let snap = self.engine.store.snapshot()?;
        let start = keys::ttl_prefix(table_id)?;
        let end = keys::ttl_upper_bound(table_id, now_secs)?;
        let mut expired = Vec::new();
        scan_snapshot_range(&snap, &start, Some(&end), None, true, |k, _v| {
            let (_ts, key) = keys::decode_ttl_key(table_id, k)?;
            expired.push((k.to_vec(), key));
            Ok(expired.len() < batch_limit)
        })?;
        Ok(expired)
    }

    fn reap_chunk_tx(
        &self,
        tx: &mut TableWriteTx,
        table_id: TableId,
        expired: &[(Vec<u8>, TableKey)],
        max_per_tx: usize,
        max_bytes: usize,
        now_ms: u64,
    ) -> Result<(usize, usize)> {
        let schema = self.engine.get_table_schema_for_write(tx, table_id)?;
        let mut processed = 0usize;
        let mut chunk_reaped = 0usize;
        for (ttl_k, key) in expired.iter().take(max_per_tx) {
            if self.reap_single_entry(tx, &schema, table_id, ttl_k, key, now_ms)? {
                chunk_reaped += 1;
            }
            processed += 1;
            if tx.estimated_tkv1_bytes() >= max_bytes {
                break;
            }
        }
        Ok((processed, chunk_reaped))
    }

    fn reap_single_entry(
        &self,
        tx: &mut TableWriteTx,
        schema: &TableSchema,
        table_id: TableId,
        ttl_k: &[u8],
        key: &TableKey,
        now_ms: u64,
    ) -> Result<bool> {
        if tx.get(ttl_k)?.is_none() {
            return Ok(false);
        }
        let r_key = keys::row_key(table_id, key)?;
        match enforce_no_active_2pc_lock(tx, &r_key, None, now_ms) {
            Ok(()) => {}
            Err(err) if TableConflict::of(&err) == Some(TableConflict::ItemLocked) => {
                return Ok(false);
            }
            Err(err) => return Err(err),
        }
        let Some((old_item, old_bytes)) = load_row_tx(tx, table_id, key)? else {
            tx.delete(ttl_k)?;
            return Ok(false);
        };
        apply_item_transition(
            tx,
            ItemTransition {
                schema,
                partition_id: self.engine.default_partition_id,
                key,
                old_item: Some(&old_item),
                old_logical_bytes: old_bytes,
                new_item: None,
                preencoded_raw: None,
                timestamp_ms: now_ms,
                cdc: CdcEmission::DemandGated,
            },
        )?;
        Ok(true)
    }
}
