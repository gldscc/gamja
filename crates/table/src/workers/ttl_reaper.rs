use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        projection::{ItemTransition, apply_item_transition, load_row_tx, load_schema_tx},
        store_io::scan_snapshot_range,
    },
    keys,
};
use contracts::table::{TableId, TableKey};
use model::Result;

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

        let snap = self.engine.store.snapshot()?;
        let start = keys::ttl_prefix(table_id)?;
        let end = keys::ttl_upper_bound(table_id, now_secs)?;
        let mut expired: Vec<(Vec<u8>, TableKey)> = Vec::new();
        scan_snapshot_range(&snap, &start, Some(&end), None, true, |k, _v| {
            let (_ts, key) = keys::decode_ttl_key(table_id, k)?;
            expired.push((k.to_vec(), key));
            Ok(expired.len() < batch_limit)
        })?;
        drop(snap);

        if expired.is_empty() {
            return Ok(0);
        }

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::TtlReap,
        };
        self.engine.bridge.before_write(&ctx)?;

        let max_per_tx = (self.engine.store.limits().write_limit().operations / 12).clamp(1, 64);
        let max_bytes = (self.engine.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        let mut reaped = 0usize;
        let now_ms = (self.engine.now_ms)();

        let mut pos = 0usize;
        while pos < expired.len() {
            let (next_pos, count) = self.engine.execute_write_tx(table_id, &ctx, |tx| {
                let schema = load_schema_tx(tx, table_id)?;
                let mut chunk_reaped = 0usize;
                let mut cur = pos;
                while cur < expired.len() && (cur - pos) < max_per_tx {
                    let (ttl_k, key) = &expired[cur];
                    if tx.get(ttl_k)?.is_some() {
                        if let Some((old_item, old_bytes)) = load_row_tx(tx, table_id, key)? {
                            apply_item_transition(
                                tx,
                                ItemTransition {
                                    schema: &schema,
                                    partition_id: self.engine.default_partition_id,
                                    key,
                                    old_item: Some(&old_item),
                                    old_logical_bytes: old_bytes,
                                    new_item: None,
                                    timestamp_ms: now_ms,
                                    emit_cdc: true,
                                },
                            )?;
                            chunk_reaped += 1;
                        } else {
                            tx.delete(ttl_k)?;
                        }
                    }
                    cur += 1;
                    if tx.estimated_tkv1_bytes() >= max_bytes {
                        break;
                    }
                }
                Ok((cur, chunk_reaped))
            })?;
            reaped += count;
            self.engine
                .bridge
                .after_commit(&ctx, self.engine.store.generation()?)?;
            pos = next_pos;
        }
        Ok(reaped)
    }
}
