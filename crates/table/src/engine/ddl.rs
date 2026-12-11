//! Table DDL lifecycle (`create_table`, `delete_table`) and cache invalidation.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{self, TableCounters},
        schema_cache::{global_table_generation_key, global_table_id_key, global_table_name_key},
        store_io, write_tx,
    },
    keys::{self, ColdManifestKind},
};
use contracts::table::{
    LocalTableIds, TableConflict, TableGeneration, TableId, TableIdCatalog, TableName, TableSchema,
    TableSchemaUpdate,
    decode_table_schema, encode_table_schema,
};
use model::{Error, Result};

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
        self.create_table_with_generation(schema, None)
    }

    /// Creates a new name-bound logical table with optional catalog [`TableGeneration`] metadata.
    pub fn create_table_with_generation(
        &self,
        schema: &TableSchema,
        generation: Option<&TableGeneration>,
    ) -> Result<()> {
        schema.validate()?;
        if let Some(meta) = generation {
            meta.validate()?;
        }
        self.with_table_io_class(schema, || self.create_table_inner(schema, generation, true))
    }

    /// Creates a hidden generation table with its own [`TableId`] and schema without binding
    /// `table_names/<name>`. Hidden tables are invisible to `list_tables()` until bound via
    /// [`Self::swap_table_name_binding`].
    pub fn create_hidden_generation_table(
        &self,
        schema: &TableSchema,
        generation: &TableGeneration,
    ) -> Result<()> {
        schema.validate()?;
        generation.validate()?;
        self.with_table_io_class(schema, || {
            self.create_table_inner(schema, Some(generation), false)
        })
    }

    /// Records or updates [`TableGeneration`] metadata on an existing table.
    pub fn set_table_generation(
        &self,
        table_id: TableId,
        generation: &TableGeneration,
    ) -> Result<()> {
        table_id.validate()?;
        generation.validate()?;
        let gen_key = global_table_generation_key(table_id)?;
        let gen_bytes = generation.encode()?;
        let local_schema_key = keys::meta_key(table_id, b"schema")?;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::MigrateTable,
        };
        self.bridge.before_write(&ctx)?;
        let (commit_gen, pending) = {
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _write_guard = self.lock_write_shard(table_id);
            let (_, pending) = self.run_write_tx_locked_deferred(table_id, &ctx, |tx| {
                if tx.get(&local_schema_key)?.is_none() {
                    return Err(Error::NotFound);
                }
                tx.put(&gen_key, &gen_bytes)?;
                Ok(())
            })?;
            (self.store.generation()?, pending)
        };
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        Ok(())
    }

    /// Atomically CAS-swaps the catalog name binding `name: expected_old_id -> new_id` on `main`.
    ///
    /// Fails closed with [`Error::Conflict`] if the active binding does not equal
    /// `expected_old_id` or if `new_id` does not exist for `name`. When branches are active,
    /// `TableWriteTx` preserves the pre-image of `table_names/<name>` so forked branches keep
    /// their fork-time generation binding.
    pub fn swap_table_name_binding(
        &self,
        name: &TableName,
        expected_old_id: TableId,
        new_id: TableId,
    ) -> Result<TableSchema> {
        expected_old_id.validate()?;
        new_id.validate()?;
        if expected_old_id == new_id {
            return Err(Error::InvalidArgument(
                "generation swap requires distinct old and new TableIds".into(),
            ));
        }
        let global_name_key = global_table_name_key(name.as_str())?;
        let new_global_id_key = global_table_id_key(new_id)?;
        let expected_bytes = expected_old_id.get().to_be_bytes();
        let new_bytes = new_id.get().to_be_bytes();
        let ctx = WriteContext {
            table_id: new_id,
            kind: WriteOpKind::MigrateTable,
        };
        self.bridge.before_write(&ctx)?;
        let (new_schema, commit_gen, pending) = {
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _guards = self.lock_write_shards(&[expected_old_id, new_id]);
            let (new_schema, pending) = self.run_write_tx_locked_deferred(new_id, &ctx, |tx| {
                let current = tx.get(&global_name_key)?.ok_or(Error::NotFound)?;
                if current.as_slice() != expected_bytes.as_slice() {
                    return Err(Error::Conflict(
                        format!(
                            "table '{}' generation swap CAS mismatch (expected {})",
                            name.as_str(),
                            expected_old_id.get()
                        )
                        .into(),
                    ));
                }
                let raw_new = tx.get(&new_global_id_key)?.ok_or(Error::NotFound)?;
                let new_schema = decode_table_schema(&raw_new)?;
                if new_schema.name != name.as_str() {
                    return Err(Error::Conflict(
                        format!(
                            "generation table {} belongs to '{}', not '{}'",
                            new_id.get(),
                            new_schema.name,
                            name.as_str()
                        )
                        .into(),
                    ));
                }
                tx.put(&global_name_key, &new_bytes)?;
                Ok(new_schema)
            })?;
            let commit_gen = self.store.generation()?;
            self.schema_catalog
                .record_name_binding_swapped(name.as_str(), &new_schema, commit_gen);
            (new_schema, commit_gen, pending)
        };
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        Ok(new_schema)
    }

    /// Drops an unbound (staging or retired) hidden generation table.
    ///
    /// Fails closed if `table_id` is currently the active binding for its `TableName`.
    pub fn delete_hidden_generation_table(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        let schema = self.get_table_schema(table_id)?;
        let snap = self.store.snapshot()?;
        let global_name_key = global_table_name_key(&schema.name)?;
        if snap.get(&global_name_key)?.as_deref() == Some(&table_id.get().to_be_bytes()[..]) {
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
        self.delete_table(table_id)
    }

    /// Binds `table_names/<name> -> table_id` on this shard for a cross-shard generation swap.
    pub fn bind_table_name_for_generation(
        &self,
        name: &TableName,
        table_id: TableId,
    ) -> Result<TableSchema> {
        table_id.validate()?;
        let global_name_key = global_table_name_key(name.as_str())?;
        let global_id_key = global_table_id_key(table_id)?;
        let id_bytes = table_id.get().to_be_bytes();
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::MigrateTable,
        };
        self.bridge.before_write(&ctx)?;
        let (schema, commit_gen, pending) = {
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _write_guard = self.lock_write_shard(table_id);
            let (schema, pending) = self.run_write_tx_locked_deferred(table_id, &ctx, |tx| {
                let raw = tx.get(&global_id_key)?.ok_or(Error::NotFound)?;
                let schema = decode_table_schema(&raw)?;
                if schema.name != name.as_str() {
                    return Err(Error::Conflict(
                        format!("table {} name mismatch", table_id.get()).into(),
                    ));
                }
                tx.put(&global_name_key, &id_bytes)?;
                Ok(schema)
            })?;
            let commit_gen = self.store.generation()?;
            self.schema_catalog
                .record_name_binding_swapped(name.as_str(), &schema, commit_gen);
            (schema, commit_gen, pending)
        };
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        Ok(schema)
    }

    /// Unbinds `table_names/<name>` on this shard only when it currently points to `expected_id`.
    pub fn unbind_table_name_if(&self, name: &TableName, expected_id: TableId) -> Result<bool> {
        expected_id.validate()?;
        let global_name_key = global_table_name_key(name.as_str())?;
        let expected_bytes = expected_id.get().to_be_bytes();
        let ctx = WriteContext {
            table_id: expected_id,
            kind: WriteOpKind::MigrateTable,
        };
        self.bridge.before_write(&ctx)?;
        let (removed, commit_gen, pending) = {
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _write_guard = self.lock_write_shard(expected_id);
            let (removed, pending) =
                self.run_write_tx_locked_deferred(expected_id, &ctx, |tx| {
                    if tx.get(&global_name_key)?.as_deref() == Some(expected_bytes.as_slice()) {
                        tx.delete(&global_name_key)?;
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                })?;
            let commit_gen = self.store.generation()?;
            if removed {
                self.schema_catalog
                    .evict_name_if(name.as_str(), expected_id);
            }
            (removed, commit_gen, pending)
        };
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        Ok(removed)
    }

    fn create_table_inner(
        &self,
        schema: &TableSchema,
        generation: Option<&TableGeneration>,
        bind_name: bool,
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
        let gen_bytes = generation.map(TableGeneration::encode).transpose()?;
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
                if let Some(ref gbytes) = gen_bytes {
                    tx.put(&global_gen_key, gbytes)?;
                }
                tx.put(&local_schema_key, &encoded)?;
                tx.put(&counters_key, &counters_bytes)?;
                tx.put(&split_key, &split_bytes)?;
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
                let raw_schema = self
                    .store
                    .snapshot()?
                    .get(&local_schema_key)?
                    .ok_or(Error::NotFound)?;
                let schema = decode_table_schema(&raw_schema)?;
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
