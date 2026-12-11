//! Table generation catalog bindings (`swap_table_name_binding`, cross-shard bind/unbind,
//! hidden generation deletion, and atomic activation-boundary stamping).

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        schema_cache::{global_table_generation_key, global_table_id_key, global_table_name_key},
        write_tx,
    },
    keys,
};
use contracts::table::{TableGeneration, TableId, TableName, TableSchema, decode_table_schema};
use model::{Error, Result};

fn stamp_generation_activated_at(
    tx: &mut write_tx::TableWriteTx,
    table_id: TableId,
    activated_at_ms: u64,
    preserve_existing: bool,
) -> Result<()> {
    let gen_key = global_table_generation_key(table_id)?;
    if let Some(raw_gen) = tx.get(&gen_key)? {
        let mut meta = TableGeneration::decode(&raw_gen)?;
        if !preserve_existing || meta.activated_at_ms.is_none() {
            meta.activated_at_ms = Some(activated_at_ms);
            tx.put(&gen_key, &meta.encode()?)?;
        }
    }
    Ok(())
}

impl TableEngine {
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

    /// Atomically CAS-swaps the catalog name binding `name: expected_old_id -> new_id` on `main`
    /// and stamps `new_id`'s [`TableGeneration::activated_at_ms`] in the same committed write.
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
        activated_at_ms: u64,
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
                stamp_generation_activated_at(tx, new_id, activated_at_ms, false)?;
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

    /// Binds `table_names/<name> -> table_id` on this shard for a cross-shard generation swap
    /// and stamps [`TableGeneration::activated_at_ms`] in the same committed write.
    pub fn bind_table_name_for_generation(
        &self,
        name: &TableName,
        table_id: TableId,
        activated_at_ms: u64,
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
                stamp_generation_activated_at(tx, table_id, activated_at_ms, true)?;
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
}
