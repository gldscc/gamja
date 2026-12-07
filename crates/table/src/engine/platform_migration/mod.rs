//! Recoverable, idempotent schema migrations for persisted `PlatformManaged` tables.
//!
//! Migrations execute in-place on the existing `TableId` (preserving shard placement in
//! multi-shard routers) via a 4-phase persisted state machine (`Staging` -> `Switching` ->
//! `Applying` -> `Cleanup`) stored under `\x82tbl/<id>/meta/platform_migration` with
//! staged rows under `\x82tbl/<id>/mig/`. Every phase boundary is crash-safe and resumes
//! deterministically on subsequent `ensure_platform_tables` calls with zero data loss and
//! zero residual keys or slab extents.

mod specs;
#[cfg(test)]
mod tests;

use self::specs::{
    MIGRATION_META_SUFFIX, MigrationKind, MigrationPhase, MigrationState, detect_migration,
    transform_item,
};
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{self, TableCounters},
        platform::project_gsis_sync,
        schema_cache::global_table_id_key,
        store_io,
        write_tx::{self, PendingSlabRelease},
    },
    keys,
};
use contracts::table::{
    EnsurePlatformTableSpec, Item, TableId, TableKey, TableSchema, encode_table_schema,
};
use model::{Error, Result};

fn schedule_slab_releases_for_raw(wtx: &mut write_tx::TableWriteTx, raw: &[u8]) -> Result<()> {
    for ptr in codec::decode_slab_row_ptrs(raw)? {
        wtx.schedule_slab_release(ptr);
    }
    Ok(())
}

impl TableEngine {
    /// Verifies that an existing platform table matches `spec`, executing any registered
    /// recoverable schema migration (or completing an interrupted cleanup) in place on the
    /// same `TableId`.
    pub fn ensure_platform_table_migrated(
        &self,
        existing: &TableSchema,
        spec: &EnsurePlatformTableSpec,
    ) -> Result<TableSchema> {
        self.ensure_platform_table_migrated_until(existing, spec, None)
    }

    pub(crate) fn ensure_platform_table_migrated_until(
        &self,
        existing: &TableSchema,
        spec: &EnsurePlatformTableSpec,
        stop_after: Option<MigrationPhase>,
    ) -> Result<TableSchema> {
        let meta_key = keys::meta_key(existing.id, MIGRATION_META_SUFFIX)?;
        if spec.matches_existing(existing) {
            let snap = self.store.snapshot()?;
            let Some(raw_state) = snap.get(&meta_key)? else {
                return Ok(existing.clone());
            };
            let state = MigrationState::decode_bytes(&raw_state)?;
            if state.phase != MigrationPhase::Cleanup {
                return Err(Error::Corruption(
                    format!(
                        "platform table '{}' matches target schema but migration state is {:?}",
                        spec.name, state.phase
                    )
                    .into(),
                ));
            }
            let ctx = WriteContext {
                table_id: existing.id,
                kind: WriteOpKind::MigrateTable,
            };
            self.bridge.before_write(&ctx)?;
            let releases = {
                let _ddl_guard = self.schema_catalog.lock_ddl();
                let _write_guard = self.lock_write_shard(existing.id);
                self.cleanup_migration_staging(existing.id, &ctx, &meta_key)?
            };
            for pending in releases {
                pending.flush();
            }
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
            return Ok(existing.clone());
        }

        let Some(kind) = detect_migration(existing, spec) else {
            return Err(Error::Conflict(
                format!(
                    "platform table '{}' exists with conflicting schema",
                    spec.name
                )
                .into(),
            ));
        };

        let target_schema = spec.to_table_schema(existing.id, existing.created_at_ms)?;
        let ctx = WriteContext {
            table_id: existing.id,
            kind: WriteOpKind::MigrateTable,
        };
        self.bridge.before_write(&ctx)?;

        let releases = {
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _write_guard = self.lock_write_shard(existing.id);
            self.run_platform_migration_locked(
                existing,
                &target_schema,
                kind,
                &ctx,
                &meta_key,
                stop_after,
            )?
        };
        for pending in releases {
            pending.flush();
        }
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(target_schema)
    }

    fn run_platform_migration_locked(
        &self,
        existing: &TableSchema,
        target: &TableSchema,
        kind: MigrationKind,
        ctx: &WriteContext,
        meta_key: &[u8],
        stop_after: Option<MigrationPhase>,
    ) -> Result<Vec<PendingSlabRelease>> {
        let mut releases = Vec::new();
        let mut phase = {
            let snap = self.store.snapshot()?;
            match snap.get(meta_key)? {
                Some(raw) => {
                    let state = MigrationState::decode_bytes(&raw)?;
                    if state.kind != kind {
                        return Err(Error::Corruption(
                            format!(
                                "platform table '{}' has conflicting in-flight migration {:?}",
                                existing.name, state.kind
                            )
                            .into(),
                        ));
                    }
                    state.phase
                }
                None => MigrationPhase::Staging,
            }
        };

        if phase == MigrationPhase::Staging {
            releases.extend(self.migration_phase_stage(existing, target, kind, ctx, meta_key)?);
            if stop_after == Some(MigrationPhase::Staging) {
                return Ok(releases);
            }
            phase = MigrationPhase::Switching;
        }

        if phase == MigrationPhase::Switching {
            releases.extend(self.migration_phase_clear_legacy(existing.id, kind, ctx, meta_key)?);
            if stop_after == Some(MigrationPhase::Switching) {
                return Ok(releases);
            }
            phase = MigrationPhase::Applying;
        }

        if phase == MigrationPhase::Applying {
            releases.extend(self.migration_phase_apply_and_swap(target, kind, ctx, meta_key)?);
            if stop_after == Some(MigrationPhase::Applying) {
                return Ok(releases);
            }
            phase = MigrationPhase::Cleanup;
        }

        if phase == MigrationPhase::Cleanup {
            releases.extend(self.cleanup_migration_staging(existing.id, ctx, meta_key)?);
        }

        Ok(releases)
    }

    fn migration_batch_limits(&self) -> (usize, usize) {
        let max_ops = (self.store.limits().write_limit().operations / 2).max(16);
        let max_bytes = (self.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        (max_ops, max_bytes)
    }

    fn delete_prefix_keys_batched(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        prefixes: &[Vec<u8>],
        final_write: Option<(&[u8], Option<&[u8]>)>,
    ) -> Result<Vec<PendingSlabRelease>> {
        let (max_ops, max_bytes) = self.migration_batch_limits();
        let snap = self.store.snapshot()?;
        let mut keys_to_delete = Vec::new();
        for prefix in prefixes {
            store_io::scan_snapshot_prefix(&snap, prefix, None, true, |k, _| {
                keys_to_delete.push(k.to_vec());
                Ok(true)
            })?;
        }
        drop(snap);

        let mut releases = Vec::new();
        let mut pos = 0usize;
        loop {
            let snap = self.store.snapshot()?;
            let mut wtx = write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
            while pos < keys_to_delete.len() {
                let k = &keys_to_delete[pos];
                if wtx.staged_len() >= max_ops.saturating_sub(2)
                    || (wtx.staged_len() > 0
                        && wtx.estimated_tkv1_bytes() + k.len() + 8 >= max_bytes)
                {
                    break;
                }
                if let Some(raw) = wtx.get(k)? {
                    schedule_slab_releases_for_raw(&mut wtx, &raw)?;
                }
                wtx.delete(k)?;
                pos += 1;
            }
            let is_final = pos == keys_to_delete.len();
            if is_final && let Some((meta_k, meta_v)) = final_write {
                match meta_v {
                    Some(v) => wtx.put(meta_k, v)?,
                    None => wtx.delete(meta_k)?,
                }
            }
            if wtx.staged_len() > 0 {
                releases.push(self.commit_write_tx_locked_deferred(table_id, ctx, wtx)?);
            }
            if is_final {
                break;
            }
        }
        Ok(releases)
    }

    fn migration_phase_stage(
        &self,
        existing: &TableSchema,
        target: &TableSchema,
        kind: MigrationKind,
        ctx: &WriteContext,
        meta_key: &[u8],
    ) -> Result<Vec<PendingSlabRelease>> {
        let table_id = existing.id;
        let mig_pfx = keys::mig_prefix(table_id)?;
        let staging_bytes = MigrationState {
            kind,
            phase: MigrationPhase::Staging,
        }
        .encode_bytes()?;
        let mut releases = self.delete_prefix_keys_batched(
            table_id,
            ctx,
            &[mig_pfx],
            Some((meta_key, Some(&staging_bytes))),
        )?;

        let (max_ops, max_bytes) = self.migration_batch_limits();
        let old_max = existing.max_item_bytes();
        let new_max = target.max_item_bytes();
        let row_pfx = keys::row_prefix(table_id)?;

        let snap = self.store.snapshot()?;
        let mut staged_items: Vec<(TableKey, Item)> = Vec::new();
        store_io::scan_snapshot_prefix(&snap, &row_pfx, None, true, |_, v| {
            let item = codec::decode_row_from_snapshot_with_limit(
                &snap,
                self.cold_runtime.slab_port(),
                v,
                old_max,
            )?;
            staged_items.push(transform_item(kind, item)?);
            Ok(true)
        })?;
        drop(snap);

        let switching_bytes = MigrationState {
            kind,
            phase: MigrationPhase::Switching,
        }
        .encode_bytes()?;

        let mut pos = 0usize;
        loop {
            let snap = self.store.snapshot()?;
            let mut wtx = write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
            while pos < staged_items.len() {
                if wtx.staged_len() > 0 && wtx.staged_len() >= max_ops.saturating_sub(2) {
                    break;
                }
                let (key, item) = &staged_items[pos];
                let mk = keys::mig_key(table_id, key)?;
                let old_mig_raw = wtx.get(&mk)?;
                let encoded = codec::encode_row_for_write_tx_with_limit(
                    &mut wtx,
                    item,
                    old_mig_raw.as_deref(),
                    new_max,
                )?;
                wtx.put_owned(mk, encoded)?;
                pos += 1;
                if wtx.estimated_tkv1_bytes() >= max_bytes {
                    break;
                }
            }
            let is_final = pos == staged_items.len();
            if is_final {
                wtx.put(meta_key, &switching_bytes)?;
            }
            releases.push(self.commit_write_tx_locked_deferred(table_id, ctx, wtx)?);
            if is_final {
                break;
            }
        }

        Ok(releases)
    }

    fn migration_phase_clear_legacy(
        &self,
        table_id: TableId,
        kind: MigrationKind,
        ctx: &WriteContext,
        meta_key: &[u8],
    ) -> Result<Vec<PendingSlabRelease>> {
        let applying_bytes = MigrationState {
            kind,
            phase: MigrationPhase::Applying,
        }
        .encode_bytes()?;
        let prefixes = vec![
            keys::row_prefix(table_id)?,
            keys::gsi_table_prefix(table_id)?,
            keys::lsi_table_prefix(table_id)?,
            keys::ttl_prefix(table_id)?,
            keys::cdc_prefix(table_id)?,
        ];
        self.delete_prefix_keys_batched(
            table_id,
            ctx,
            &prefixes,
            Some((meta_key, Some(&applying_bytes))),
        )
    }

    fn migration_phase_apply_and_swap(
        &self,
        target: &TableSchema,
        kind: MigrationKind,
        ctx: &WriteContext,
        meta_key: &[u8],
    ) -> Result<Vec<PendingSlabRelease>> {
        let table_id = target.id;
        let (max_ops, max_bytes) = self.migration_batch_limits();
        let new_max = target.max_item_bytes();
        let mig_pfx = keys::mig_prefix(table_id)?;

        let snap = self.store.snapshot()?;
        let mut staged_items: Vec<(TableKey, Item)> = Vec::new();
        store_io::scan_snapshot_prefix(&snap, &mig_pfx, None, true, |k, v| {
            let key = keys::decode_mig_key(table_id, k)?;
            let item = codec::decode_row_from_snapshot_with_limit(
                &snap,
                self.cold_runtime.slab_port(),
                v,
                new_max,
            )?;
            staged_items.push((key, item));
            Ok(true)
        })?;
        drop(snap);

        let encoded_schema = encode_table_schema(target)?;
        let local_schema_key = keys::meta_key(table_id, b"schema")?;
        let global_id_key = global_table_id_key(table_id)?;
        let counters_key = keys::meta_key(table_id, b"counters")?;
        let cleanup_bytes = MigrationState {
            kind,
            phase: MigrationPhase::Cleanup,
        }
        .encode_bytes()?;
        let ops_per_row = 1usize.saturating_add(target.gsis.len());

        let mut releases = Vec::new();
        let mut item_count = 0u64;
        let mut total_bytes = 0u64;
        let mut pos = 0usize;
        loop {
            let snap = self.store.snapshot()?;
            let mut wtx = write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
            while pos < staged_items.len() {
                if wtx.staged_len() > 0 && wtx.staged_len() + ops_per_row + 5 >= max_ops {
                    break;
                }
                let (key, item) = &staged_items[pos];
                let rk = keys::row_key(table_id, key)?;
                let old_row_raw = wtx.get(&rk)?;
                let encoded = codec::encode_row_for_write_tx_with_limit(
                    &mut wtx,
                    item,
                    old_row_raw.as_deref(),
                    new_max,
                )?;
                let logical_bytes = codec::stored_row_logical_bytes(&encoded)? as u64;
                wtx.put_owned(rk, encoded)?;
                project_gsis_sync(&mut wtx, target, key, None, Some(item))?;
                item_count = item_count.saturating_add(1);
                total_bytes = total_bytes.saturating_add(logical_bytes);
                pos += 1;
                if wtx.estimated_tkv1_bytes() >= max_bytes {
                    break;
                }
            }
            let is_final = pos == staged_items.len();
            if is_final {
                let counters = TableCounters {
                    item_count,
                    total_bytes,
                    cdc_events_pending: 0,
                }
                .encode();
                wtx.put(&local_schema_key, &encoded_schema)?;
                wtx.put(&global_id_key, &encoded_schema)?;
                wtx.put(&counters_key, &counters)?;
                wtx.put(meta_key, &cleanup_bytes)?;
            }
            releases.push(self.commit_write_tx_locked_deferred(table_id, ctx, wtx)?);
            if is_final {
                let commit_gen = self.store.generation()?;
                self.schema_catalog.record_created(target, commit_gen);
                break;
            }
        }

        Ok(releases)
    }

    fn cleanup_migration_staging(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        meta_key: &[u8],
    ) -> Result<Vec<PendingSlabRelease>> {
        let mig_pfx = keys::mig_prefix(table_id)?;
        self.delete_prefix_keys_batched(table_id, ctx, &[mig_pfx], Some((meta_key, None)))
    }
}
