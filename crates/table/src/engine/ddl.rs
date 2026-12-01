//! Table DDL lifecycle (`create_table`, `delete_table`) and cache invalidation.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{self, TableCounters},
        schema_cache::{global_table_id_key, global_table_name_key},
        store_io, write_tx,
    },
    keys,
};
use contracts::table::{TableId, TableSchema, decode_table_schema, encode_table_schema};
use model::{Error, Result};

struct DeleteTablePlan {
    schema_name: String,
    local_schema_key: Vec<u8>,
    global_id_key: Vec<u8>,
    global_name_key: Vec<u8>,
    data_keys: Vec<Vec<u8>>,
    deleted_extent_bytes: u64,
}

impl TableEngine {
    /// Creates a new logical table and persists its validated `TableSchema`.
    pub fn create_table(&self, schema: &TableSchema) -> Result<()> {
        schema.validate()?;
        let ctx = WriteContext {
            table_id: schema.id,
            kind: WriteOpKind::CreateTable,
        };
        self.bridge.before_write(&ctx)?;

        let encoded = encode_table_schema(schema)?;
        let global_id_key = global_table_id_key(schema.id)?;
        let global_name_key = global_table_name_key(&schema.name)?;
        let local_schema_key = keys::meta_key(schema.id, b"schema")?;
        let cdc_seq_key = keys::meta_key(schema.id, b"cdc_seq")?;
        let cdc_ack_key = keys::meta_key(schema.id, b"cdc_ack")?;
        let counters_key = keys::meta_key(schema.id, b"counters")?;
        let split_key = keys::meta_key(schema.id, b"split_state")?;
        let id_bytes = schema.id.get().to_be_bytes();
        let zero_u64 = 0u64.to_be_bytes();
        let counters_bytes = TableCounters::default().encode();
        let split_bytes = codec::SplitFenceState::default().encode()?;

        let commit_gen = {
            // Serialize global schema directory / name-pointer DDL across all tables while
            // acquiring the target table's write shard inside `execute_write_tx` (`ddl_lock` -> shard).
            let _ddl_guard = self.ddl_lock.lock();
            self.execute_write_tx(schema.id, &ctx, |tx| {
                if tx.get(&global_id_key)?.is_some() || tx.get(&global_name_key)?.is_some() {
                    return Err(Error::Conflict("table id or name already exists".into()));
                }
                tx.put(&global_id_key, &encoded)?;
                tx.put(&global_name_key, &id_bytes)?;
                tx.put(&local_schema_key, &encoded)?;
                tx.put(&cdc_seq_key, &zero_u64)?;
                tx.put(&cdc_ack_key, &zero_u64)?;
                tx.put(&counters_key, &counters_bytes)?;
                tx.put(&split_key, &split_bytes)?;
                Ok(())
            })?;
            let commit_gen = self.store.generation()?;
            self.schema_cache.record_created(schema, commit_gen);
            commit_gen
        };
        self.bridge.after_commit(&ctx, commit_gen)?;
        for vidx in &schema.vector_indexes {
            let vidx_id = keys::deterministic_index_id(&vidx.name);
            self.spfresh_gen_state(schema.id, vidx_id).bump();
            self.vec_delta_tracker(schema.id, vidx_id).reset_unknown();
        }
        Ok(())
    }

    /// Deletes a logical table, its global directory pointers, and all persisted `\x82tbl/<id>/` keys.
    pub fn delete_table(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::DeleteTable,
        };
        self.bridge.before_write(&ctx)?;

        {
            let _ddl_guard = self.ddl_lock.lock();
            let _write_guard = self.lock_write_shard(table_id);
            let plan = self.plan_table_delete(table_id)?;
            self.execute_table_delete_batches(table_id, &ctx, &plan)?;
            self.vector_perf
                .adjust_hot_extent_bytes(0, plan.deleted_extent_bytes);
        }

        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.purge_table_caches(table_id);
        Ok(())
    }

    fn plan_table_delete(&self, table_id: TableId) -> Result<DeleteTablePlan> {
        let snap = self.store.snapshot()?;
        let local_schema_key = keys::meta_key(table_id, b"schema")?;
        let raw_schema = snap.get(&local_schema_key)?.ok_or(Error::NotFound)?;
        let schema = decode_table_schema(&raw_schema)?;

        let global_id_key = global_table_id_key(table_id)?;
        let global_name_key = global_table_name_key(&schema.name)?;
        let prefix = keys::table_prefix(table_id)?;
        let vec_ext_prefix = keys::vec_list_extent_table_prefix(table_id)?;
        let raw_ext_prefix = keys::vec_raw_extent_table_prefix(table_id)?;
        let sparse_ext_prefix = keys::sparse_extent_table_prefix(table_id)?;
        let mv_ext_prefix = keys::mv_extent_table_prefix(table_id)?;

        let mut data_keys = Vec::new();
        let mut deleted_extent_bytes = 0u64;
        store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |k, _v| {
            if k != local_schema_key.as_slice() {
                data_keys.push(k.to_vec());
            }
            Ok(true)
        })?;
        for ext_pfx in [
            &vec_ext_prefix,
            &raw_ext_prefix,
            &sparse_ext_prefix,
            &mv_ext_prefix,
        ] {
            store_io::scan_snapshot_prefix(&snap, ext_pfx, None, true, |k, v| {
                if let Ok(ext) = volume::extent::ExtentRef::decode(v) {
                    deleted_extent_bytes =
                        deleted_extent_bytes.saturating_add(u64::from(ext.byte_len));
                }
                data_keys.push(k.to_vec());
                Ok(true)
            })?;
        }

        Ok(DeleteTablePlan {
            schema_name: schema.name,
            local_schema_key,
            global_id_key,
            global_name_key,
            data_keys,
            deleted_extent_bytes,
        })
    }

    fn execute_table_delete_batches(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        plan: &DeleteTablePlan,
    ) -> Result<()> {
        let max_ops = (self.store.limits().write_limit().operations / 2).max(16);
        let max_bytes = (self.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        let mut pos = 0usize;
        loop {
            let snap = self.store.snapshot()?;
            let mut wtx = write_tx::TableWriteTx::new(snap);
            while pos < plan.data_keys.len() {
                let k = &plan.data_keys[pos];
                if wtx.staged_len() >= max_ops.saturating_sub(3)
                    || (wtx.staged_len() > 0
                        && wtx.estimated_tkv1_bytes() + k.len() + 8 >= max_bytes)
                {
                    break;
                }
                wtx.delete(k)?;
                pos += 1;
            }
            let is_final_batch = pos == plan.data_keys.len();
            if is_final_batch {
                wtx.delete(&plan.local_schema_key)?;
                wtx.delete(&plan.global_id_key)?;
                wtx.delete(&plan.global_name_key)?;
                self.schema_cache.begin_delete(table_id);
            }
            self.commit_write_tx_locked(table_id, ctx, wtx)?;
            if is_final_batch {
                let commit_gen = self.store.generation()?;
                self.schema_cache
                    .finish_delete(table_id, &plan.schema_name, commit_gen);
                break;
            }
        }
        Ok(())
    }

    fn purge_table_caches(&self, table_id: TableId) {
        self.ops.remove(&table_id);
        self.spfresh_indexes.retain(|&(tid, _), _| tid != table_id);
        self.spfresh_gens.update_if(
            |gens| gens.keys().any(|&(tid, _)| tid == table_id),
            |gens| {
                for (&(tid, _), state) in gens.iter() {
                    if tid == table_id {
                        state.bump();
                    }
                }
                gens.retain(|&(tid, _), _| tid != table_id);
            },
        );
        self.vec_delta_trackers.update_if(
            |trackers| trackers.keys().any(|&(tid, _)| tid == table_id),
            |trackers| {
                for (&(tid, _), tracker) in trackers.iter() {
                    if tid == table_id {
                        tracker.reset_unknown();
                    }
                }
                trackers.retain(|&(tid, _), _| tid != table_id);
            },
        );
        self.payload_indexes.remove(&table_id);
        self.sparse_indexes.retain(|&(tid, _), _| tid != table_id);
        self.multivec_indexes.retain(|&(tid, _), _| tid != table_id);
        self.cold_cache.invalidate_table(table_id);
        self.cold_sparse_cache.invalidate_table(table_id);
    }
}
