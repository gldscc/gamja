//! Table DDL lifecycle (`create_table`, `delete_table`) and cache invalidation.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{self, TableCounters},
        schema_cache::{global_table_generation_key, global_table_id_key, global_table_name_key},
        store_io, stream_gen, write_tx,
    },
    keys::{self, ColdManifestKind},
};
use contracts::table::{
    LocalTableIds, TableConflict, TableGeneration, TableId, TableIdCatalog, TableSchema,
    TableSchemaUpdate, decode_table_schema, encode_table_schema,
};
use model::{Error, Result};

enum DeleteScope {
    Any,
    HiddenOnly,
}

struct DeleteTablePlan {
    schema_name: String,
    local_schema_key: Vec<u8>,
    global_id_key: Vec<u8>,
    global_name_key: Vec<u8>,
    global_generation_key: Vec<u8>,
    data_keys: Vec<Vec<u8>>,
    deleted_extent_bytes: u64,
}

/// Global key of the durable `TableId` watermark (#889); never deleted, so it outlives drops.
fn table_id_watermark_key() -> Result<Vec<u8>> {
    keys::global_meta_key(b"id_watermark")
}

fn decode_table_id_watermark(raw: &[u8]) -> Result<u64> {
    let bytes: [u8; 8] = raw
        .try_into()
        .map_err(|_| Error::corruption("invalid table id watermark"))?;
    Ok(u64::from_be_bytes(bytes))
}

impl LocalTableIds for TableEngine {
    fn table_id_floor(&self) -> Result<(u64, u64)> {
        let max_assigned = self
            .list_all_tables_including_hidden()?
            .iter()
            .map(|s| s.id.get())
            .max()
            .unwrap_or(0);
        Ok((self.table_id_watermark()?, max_assigned))
    }
}

impl TableEngine {
    /// Durable `TableId` watermark: strictly above every id this engine has ever created.
    pub fn table_id_watermark(&self) -> Result<u64> {
        let snap = self.store.snapshot()?;
        Ok(snap
            .get_with(&table_id_watermark_key()?, decode_table_id_watermark)?
            .unwrap_or(0))
    }

    /// Creates a new logical table and persists its validated `TableSchema`.
    pub fn create_table(&self, schema: &TableSchema) -> Result<()> {
        self.create_table_inner_validated(schema, None, true, &*self.now_ms)
    }

    /// Creates a new name-bound logical table with optional catalog [`TableGeneration`] metadata.
    pub fn create_table_with_generation(
        &self,
        schema: &TableSchema,
        generation: &TableGeneration,
        clock: &dyn Fn() -> u64,
    ) -> Result<()> {
        self.create_table_inner_validated(schema, Some(generation), true, clock)
    }

    /// Creates a hidden generation table with its own [`TableId`] and schema without binding
    /// `table_names/<name>`. Hidden tables are invisible to `list_tables()` until bound via
    /// [`Self::swap_table_name_binding`].
    pub fn create_hidden_generation_table(
        &self,
        schema: &TableSchema,
        generation: &TableGeneration,
    ) -> Result<()> {
        self.create_table_inner_validated(schema, Some(generation), false, &*self.now_ms)
    }

    fn create_table_inner_validated(
        &self,
        schema: &TableSchema,
        generation: Option<&TableGeneration>,
        bind_name: bool,
        clock: &dyn Fn() -> u64,
    ) -> Result<()> {
        schema.validate()?;
        if let Some(meta) = generation {
            meta.validate()?;
            if meta.activated_at_ms.is_some() {
                return Err(Error::InvalidArgument(
                    "new generation already has an activation timestamp".into(),
                ));
            }
        }
        self.with_table_io_class(schema, || {
            self.create_table_inner(schema, generation, bind_name, clock)
        })
    }

    fn create_table_inner(
        &self,
        schema: &TableSchema,
        generation: Option<&TableGeneration>,
        bind_name: bool,
        clock: &dyn Fn() -> u64,
    ) -> Result<()> {
        let mut persisted_owned;
        let schema = if schema.incarnation == 0 {
            persisted_owned = schema.clone();
            persisted_owned.incarnation = contracts::table::allocate_table_incarnation();
            &persisted_owned
        } else {
            schema
        };
        let ctx = WriteContext {
            table_id: schema.id,
            kind: WriteOpKind::CreateTable,
        };
        self.bridge.before_write(&ctx)?;

        let encoded = encode_table_schema(schema)?;
        let global_id_key = global_table_id_key(schema.id)?;
        let global_name_key = global_table_name_key(&schema.name)?;
        let global_gen_key = global_table_generation_key(schema.id)?;
        let local_schema_key = keys::meta_key(schema.id, b"schema")?;
        let counters_key = keys::meta_key(schema.id, b"counters")?;
        let split_key = keys::meta_key(schema.id, b"split_state")?;
        let id_bytes = schema.id.get().to_be_bytes();
        let counters_bytes = TableCounters::default().encode();
        let split_bytes = codec::SplitFenceState::default().encode()?;
        let watermark_key = table_id_watermark_key()?;

        let (commit_gen, pending) = {
            // Serialize global schema directory / name-pointer DDL across all tables while
            // holding the target table's write shard across commit + catalog registration
            // (`ddl_lock` -> shard) so writers never race ahead of `record_upserted`.
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _write_guard = self.lock_write_shard(schema.id);
            let (_, pending) = self.run_write_tx_locked_deferred(schema.id, &ctx, |tx| {
                if tx.get(&global_id_key)?.is_some()
                    || (bind_name && tx.get(&global_name_key)?.is_some())
                {
                    return Err(TableConflict::TableAlreadyExists.into());
                }
                tx.put(&global_id_key, &encoded)?;
                if bind_name {
                    tx.put(&global_name_key, &id_bytes)?;
                }
                if let Some(meta) = generation {
                    let mut meta = meta.clone();
                    if bind_name {
                        meta.activated_at_ms = Some(clock());
                    }
                    tx.put(&global_gen_key, &meta.encode()?)?;
                }
                tx.put(&local_schema_key, &encoded)?;
                tx.put(&counters_key, &counters_bytes)?;
                tx.put(&split_key, &split_bytes)?;
                if schema.stream_enabled() {
                    stream_gen::record_stream_transition_tx(
                        tx,
                        schema.id,
                        None,
                        schema.stream_specification.as_ref(),
                        (self.now_ms)(),
                    )?;
                }
                // #889: the id watermark advances in the same commit that installs the table, so
                // the embedded `TableIdCatalog` never mints this id again, even after a drop.
                let watermark = match tx.get(&watermark_key)? {
                    Some(raw) => decode_table_id_watermark(&raw)?,
                    None => 0,
                };
                let advanced = TableIdCatalog::advance_watermark(watermark, schema.id);
                tx.put(&watermark_key, &advanced.to_be_bytes())?;
                Ok(())
            })?;
            let commit_gen = self.store.generation()?;
            if bind_name {
                self.schema_catalog.record_upserted(schema, commit_gen);
            } else {
                self.schema_catalog
                    .record_hidden_created(schema, commit_gen);
            }
            (commit_gen, pending)
        };
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        for vidx in &schema.vector_indexes {
            let vidx_id = keys::deterministic_index_id(&vidx.name);
            self.spfresh_gen_state(schema.id, vidx_id).bump();
            self.vec_delta_tracker(schema.id, vidx_id).reset_unknown();
        }
        Ok(())
    }

    /// Apply an embedded catalog schema CAS through the same durable descriptor publication.
    pub fn update_table_schema(
        &self,
        id: TableId,
        expected: u64,
        update: &TableSchemaUpdate,
    ) -> Result<TableSchema> {
        self.mutate_table_schema(id, |current| {
            current.apply_schema_update(expected, update)?;
            Ok(())
        })
    }

    /// Install an already committed controller descriptor without allowing a stale revision or
    /// unrelated immutable fields to overwrite the existing table.
    pub fn sync_table_schema_revision(&self, schema: &TableSchema) -> Result<TableSchema> {
        schema.validate()?;
        self.mutate_table_schema(schema.id, |current| {
            current.validate_schema_revision(schema)?;
            *current = schema.clone();
            Ok(())
        })
    }

    fn mutate_table_schema(
        &self,
        table_id: TableId,
        mutate: impl FnOnce(&mut TableSchema) -> Result<()>,
    ) -> Result<TableSchema> {
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::UpdateTableSchema,
        };
        self.bridge.before_write(&ctx)?;
        let ddl_guard = self.schema_catalog.lock_ddl();
        let write_guard = self.lock_write_shard(table_id);
        let current = self.get_table_schema(table_id)?;
        let mut next = (*current).clone();
        mutate(&mut next)?;
        if next == *current {
            return Ok(next);
        }
        next.validate()?;
        let encoded = encode_table_schema(&next)?;
        let global_key = global_table_id_key(table_id)?;
        let local_key = keys::meta_key(table_id, b"schema")?;
        self.schema_catalog.begin_delete(table_id);
        let (_, pending) = self.run_write_tx_locked_deferred(table_id, &ctx, |tx| {
            tx.put(&global_key, &encoded)?;
            tx.put(&local_key, &encoded)?;
            if current.stream_specification != next.stream_specification {
                stream_gen::record_stream_transition_tx(
                    tx,
                    table_id,
                    current.stream_specification.as_ref(),
                    next.stream_specification.as_ref(),
                    (self.now_ms)(),
                )?;
            }
            Ok(())
        })?;
        let commit_gen = self.store.generation()?;
        self.schema_catalog.record_upserted(&next, commit_gen);
        drop(write_guard);
        drop(ddl_guard);
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        Ok(next)
    }

    /// Deletes a logical table, its global directory pointers, and all persisted `\x82tbl/<id>/` keys.
    pub fn delete_table(&self, table_id: TableId) -> Result<()> {
        self.delete_table_in_scope(table_id, DeleteScope::Any)
    }

    /// Drops a staging or retired generation, rejecting the active name binding.
    pub fn delete_hidden_generation_table(&self, table_id: TableId) -> Result<()> {
        self.delete_table_in_scope(table_id, DeleteScope::HiddenOnly)
    }

    fn delete_table_in_scope(&self, table_id: TableId, scope: DeleteScope) -> Result<()> {
        table_id.validate()?;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::DeleteTable,
        };
        self.bridge.before_write(&ctx)?;

        let is_platform = self
            .get_table_schema(table_id)
            .is_ok_and(|s| s.is_platform_managed());
        let run = || {
            let releases = {
                let _ddl_guard = self.schema_catalog.lock_ddl();
                let _write_guard = self.lock_write_shard(table_id);
                let local_schema_key = keys::meta_key(table_id, b"schema")?;
                let snap = self.store.snapshot()?;
                let raw_schema = snap.get(&local_schema_key)?.ok_or(Error::NotFound)?;
                let schema = decode_table_schema(&raw_schema)?;
                // Serialize eligibility with name swaps through the final delete batch.
                if matches!(scope, DeleteScope::HiddenOnly)
                    && snap.get(&global_table_name_key(&schema.name)?)?.as_deref()
                        == Some(&table_id.get().to_be_bytes()[..])
                {
                    return Err(Error::Conflict(
                        format!(
                            "cannot drop active generation table {} for '{}'",
                            table_id.get(),
                            schema.name
                        )
                        .into(),
                    ));
                }
                drop(snap);
                let migration = WriteContext {
                    table_id,
                    kind: WriteOpKind::VectorDirectoryMigration,
                };
                for spec in &schema.vector_indexes {
                    let index_id = keys::deterministic_index_id(&spec.name);
                    let prefix = keys::spfresh_dir_release_prefix(table_id, index_id)?;
                    self.drain_vector_directory_release_locked(&migration, &prefix)?;
                }
                let plan = self.plan_table_delete(table_id, schema, local_schema_key)?;
                let releases = self.execute_table_delete_batches(table_id, &ctx, &plan)?;
                self.cold_runtime
                    .perf()
                    .adjust_hot_extent_bytes(0, plan.deleted_extent_bytes);
                releases
            };
            Ok::<_, Error>(releases)
        };
        let releases = if is_platform {
            model::io::with_class(model::io::Class::Control, run)?
        } else {
            run()?
        };
        for pending in releases {
            pending.flush();
        }

        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.purge_table_caches(table_id);
        Ok(())
    }

    fn plan_table_delete(
        &self,
        table_id: TableId,
        schema: TableSchema,
        local_schema_key: Vec<u8>,
    ) -> Result<DeleteTablePlan> {
        let snap = self.store.snapshot()?;
        let global_id_key = global_table_id_key(table_id)?;
        let global_name_key = global_table_name_key(&schema.name)?;
        let global_generation_key = global_table_generation_key(table_id)?;
        let prefix = keys::table_prefix(table_id)?;
        let vec_ext_prefix = keys::vec_list_extent_table_prefix(table_id)?;
        let raw_ext_prefix = keys::vec_raw_extent_table_prefix(table_id)?;
        let sparse_ext_prefix = keys::sparse_extent_table_prefix(table_id)?;
        let mv_ext_prefix = keys::mv_extent_table_prefix(table_id)?;

        let mut data_keys = Vec::new();
        let mut deleted_extent_bytes = 0u64;
        store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |k, v| {
            if k != local_schema_key.as_slice() {
                if k.starts_with(&vec_ext_prefix)
                    || k.starts_with(&raw_ext_prefix)
                    || k.starts_with(&sparse_ext_prefix)
                    || k.starts_with(&mv_ext_prefix)
                {
                    let len = crate::engine::codec::stored_raw_or_slab_bytes(v)?;
                    deleted_extent_bytes = deleted_extent_bytes.saturating_add(len as u64);
                }
                data_keys.push(k.to_vec());
            }
            Ok(true)
        })?;

        Ok(DeleteTablePlan {
            schema_name: schema.name,
            local_schema_key,
            global_id_key,
            global_name_key,
            global_generation_key,
            data_keys,
            deleted_extent_bytes,
        })
    }

    fn execute_table_delete_batches(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        plan: &DeleteTablePlan,
    ) -> Result<Vec<write_tx::PendingSlabRelease>> {
        let max_ops = (self.store.limits().write_limit().operations / 2).max(16);
        let max_bytes = (self.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        let mut releases = Vec::new();
        let mut pos = 0usize;
        loop {
            let snap = self.store.snapshot()?;
            let mut wtx = write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
            while pos < plan.data_keys.len() {
                let k = &plan.data_keys[pos];
                if wtx.staged_len() >= max_ops.saturating_sub(3)
                    || (wtx.staged_len() > 0
                        && wtx.estimated_tkv1_bytes() + k.len() + 8 >= max_bytes)
                {
                    break;
                }
                if let Some(raw) = wtx.get(k)? {
                    for ptr in crate::engine::codec::decode_slab_row_ptrs(&raw)? {
                        wtx.schedule_slab_release(ptr);
                    }
                    let cold_kind = ColdManifestKind::from_key(k);
                    if matches!(cold_kind, Some(ColdManifestKind::Dense))
                        && let Ok(bytes) = crate::engine::codec::decode_raw_or_slab_tx(&wtx, &raw)
                        && let Ok(cm) =
                            crate::engine::vector_tiering::ColdVectorManifest::decode(&bytes)
                    {
                        for ext in cm.lists.values() {
                            wtx.schedule_slab_release(ext.posting_ptr);
                            for &raw_ptr in &ext.raw_ptrs {
                                wtx.schedule_slab_release(raw_ptr);
                            }
                        }
                    } else if matches!(cold_kind, Some(ColdManifestKind::Sparse))
                        && let Ok(bytes) = crate::engine::codec::decode_raw_or_slab_tx(&wtx, &raw)
                        && let Ok(sm) =
                            crate::engine::hybrid::codec::ColdSparseManifest::decode(&bytes)
                    {
                        for &ptr in sm.buckets.values() {
                            wtx.schedule_slab_release(ptr);
                        }
                    }
                }
                wtx.delete(k)?;
                pos += 1;
            }
            let is_final_batch = pos == plan.data_keys.len();
            if is_final_batch {
                wtx.delete(&plan.local_schema_key)?;
                wtx.delete(&plan.global_id_key)?;
                if wtx.get(&plan.global_generation_key)?.is_some() {
                    wtx.delete(&plan.global_generation_key)?;
                }
                if wtx.get(&plan.global_name_key)?.as_deref()
                    == Some(&table_id.get().to_be_bytes()[..])
                {
                    wtx.delete(&plan.global_name_key)?;
                }
                self.schema_catalog.begin_delete(table_id);
            }
            releases.push(self.commit_write_tx_locked_deferred(table_id, ctx, wtx)?);
            if is_final_batch {
                let commit_gen = self.store.generation()?;
                self.schema_catalog
                    .finish_delete(table_id, &plan.schema_name, commit_gen);
                break;
            }
        }
        Ok(releases)
    }

    fn purge_table_caches(&self, table_id: TableId) {
        self.ops.remove(&table_id);
        self.clear_cdc_reclaim_cursor(table_id);
        self.vector_registry.purge_table(table_id);
        self.cold_runtime.invalidate_table(table_id);
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        engine::TableEngine,
        keys,
        test_support::{simple_schema, temp_store},
    };
    use contracts::table::TableId;
    use model::{Error, Result};
    use std::sync::Arc;

    #[test]
    fn delete_table_fails_closed_on_corrupt_extent_ref() -> Result<()> {
        let (_dir, store) = temp_store("ddl.img", 16 << 20)?;
        let engine = TableEngine::new_for_test(Arc::clone(&store));
        let tid = TableId(77);
        let schema = simple_schema(tid, "corrupt_ext_tbl", "id", false);
        engine.create_table(&schema)?;

        let ext_key = keys::vec_list_extent_key(tid, 1, 1)?;
        let mut corrupt = vec![crate::engine::codec::ROW_TAG_SLAB];
        corrupt.extend_from_slice(b"corrupt-extent-ref");
        store.transaction(|tx| {
            tx.put(&ext_key, &corrupt)?;
            Ok(())
        })?;

        assert!(matches!(
            engine.delete_table(tid),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
