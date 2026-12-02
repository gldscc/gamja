//! Lock-free epoch-validated table schema catalog, DDL lock, and schema lookup operations.

use crate::{
    engine::{TableEngine, WriteContext, WriteOpKind, codec, registry::CowMap, store_io},
    keys,
};
use contracts::table::{TableId, TableName, TableSchema, decode_table_schema};
use model::{CachePadded, Error, Result};
use parking_lot::{Mutex, MutexGuard};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[derive(Clone)]
struct CachedTableSchema {
    schema: Arc<TableSchema>,
    verified_snap_gen: u64,
    ddl_epoch: u64,
}

/// Cohesive schema catalog subsystem: lock-free schema/name caches, DDL serialization lock,
/// and epoch/generation validation state.
#[derive(Clone)]
pub(super) struct SchemaCatalog {
    schemas: Arc<CowMap<TableId, CachedTableSchema>>,
    names: Arc<CowMap<String, TableId>>,
    ddl_lock: Arc<Mutex<()>>,
    ddl_epoch: Arc<CachePadded<AtomicU64>>,
    ddl_gen: Arc<CachePadded<AtomicU64>>,
    known_gen: Arc<CachePadded<AtomicU64>>,
    #[cfg(test)]
    snap_lookups: Arc<CachePadded<AtomicU64>>,
}

impl SchemaCatalog {
    pub(super) fn new() -> Self {
        Self {
            schemas: Arc::new(CowMap::new()),
            names: Arc::new(CowMap::new()),
            ddl_lock: Arc::new(Mutex::new(())),
            ddl_epoch: Arc::new(CachePadded::new(AtomicU64::new(0))),
            ddl_gen: Arc::new(CachePadded::new(AtomicU64::new(0))),
            known_gen: Arc::new(CachePadded::new(AtomicU64::new(0))),
            #[cfg(test)]
            snap_lookups: Arc::new(CachePadded::new(AtomicU64::new(0))),
        }
    }

    #[inline]
    pub(super) fn lock_ddl(&self) -> MutexGuard<'_, ()> {
        self.ddl_lock.lock()
    }

    pub(super) fn record_created(&self, schema: &TableSchema, commit_gen: u64) {
        let arc = Arc::new(schema.clone());
        self.ddl_gen.fetch_max(commit_gen, Ordering::AcqRel);
        self.known_gen.fetch_max(commit_gen, Ordering::AcqRel);
        let ddl_epoch = self
            .ddl_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        self.schemas.insert(
            schema.id,
            CachedTableSchema {
                schema: arc,
                verified_snap_gen: commit_gen,
                ddl_epoch,
            },
        );
        self.names.insert(schema.name.clone(), schema.id);
    }

    pub(super) fn begin_delete(&self, table_id: TableId) {
        // Bump DDL epoch and clear cached schema before committing deletion so
        // concurrent readers cannot re-populate a stale cache entry across commit.
        self.ddl_epoch.fetch_add(1, Ordering::AcqRel);
        self.schemas.remove(&table_id);
    }

    pub(super) fn finish_delete(&self, table_id: TableId, table_name: &str, commit_gen: u64) {
        self.ddl_gen.fetch_max(commit_gen, Ordering::AcqRel);
        self.known_gen.fetch_max(commit_gen, Ordering::AcqRel);
        self.ddl_epoch.fetch_add(1, Ordering::AcqRel);
        self.schemas.remove(&table_id);
        self.names.remove_if(table_name, |_| true);
    }

    pub(super) fn note_non_ddl_commit(&self, pre_gen: Option<u64>, post_gen: u64) {
        let known = self.known_gen.load(Ordering::Acquire);
        let safe_to_advance = if known == 0 {
            pre_gen.is_some_and(|g| post_gen == g.saturating_add(1))
        } else {
            pre_gen.is_some_and(|g| g <= known) && post_gen >= known
        };
        if safe_to_advance {
            self.known_gen.fetch_max(post_gen, Ordering::AcqRel);
        }
    }

    pub(super) fn get_from_snap(
        &self,
        snap: &volume::Snapshot,
        table_id: TableId,
    ) -> Result<Arc<TableSchema>> {
        table_id.validate()?;
        let snap_gen = snap.generation();
        let ddl_epoch = self.ddl_epoch.load(Ordering::Acquire);
        let known_gen = self.known_gen.load(Ordering::Acquire);
        let cached = {
            let schemas = self.schemas.load();
            if let Some(entry) = schemas.get(&table_id) {
                if entry.ddl_epoch == ddl_epoch
                    && snap_gen >= entry.verified_snap_gen
                    && (snap_gen == entry.verified_snap_gen || snap_gen <= known_gen)
                {
                    return Ok(Arc::clone(&entry.schema));
                }
                Some(entry.clone())
            } else {
                None
            }
        };

        let schema_key = keys::meta_key(table_id, b"schema")?;
        #[cfg(test)]
        self.snap_lookups.fetch_add(1, Ordering::AcqRel);
        let Some(raw) = snap.get(&schema_key)? else {
            // Only evict when the snapshot is at least as new as the cached entry;
            // historical `as_of` snapshots before `create_table` must not evict live schemas.
            if let Some(entry) = cached
                && snap_gen >= entry.verified_snap_gen
            {
                self.schemas
                    .remove_if(&table_id, |cur| cur.verified_snap_gen <= snap_gen);
                self.names
                    .remove_if(&entry.schema.name, |&cur_id| cur_id == table_id);
            }
            return Err(Error::NotFound);
        };

        let schema = Arc::new(decode_table_schema(&raw)?);
        let is_live_epoch = self.ddl_epoch.load(Ordering::Acquire) == ddl_epoch
            && snap_gen >= self.ddl_gen.load(Ordering::Acquire);
        if is_live_epoch {
            let inserted = self.schemas.update_if(
                |schemas| {
                    if self.ddl_epoch.load(Ordering::Acquire) != ddl_epoch {
                        return false;
                    }
                    match schemas.get(&table_id) {
                        Some(existing) if existing.ddl_epoch == ddl_epoch => {
                            snap_gen >= existing.verified_snap_gen
                        }
                        _ => true,
                    }
                },
                |schemas| {
                    schemas.insert(
                        table_id,
                        CachedTableSchema {
                            schema: Arc::clone(&schema),
                            verified_snap_gen: snap_gen,
                            ddl_epoch,
                        },
                    );
                },
            );
            if inserted && self.ddl_epoch.load(Ordering::Acquire) == ddl_epoch {
                self.names.insert(schema.name.clone(), table_id);
            }
        }
        Ok(schema)
    }

    pub(super) fn cached_id_by_name(&self, name: &str) -> Option<TableId> {
        self.names.load().get(name).copied()
    }

    pub(super) fn evict_name_if(&self, name: &str, expected_id: TableId) {
        self.names.remove_if(name, |&cur_id| cur_id == expected_id);
    }

    #[cfg(test)]
    pub(super) fn snap_lookups(&self) -> u64 {
        self.snap_lookups.load(Ordering::Acquire)
    }
}

pub(super) fn global_table_id_key(table_id: TableId) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(15);
    suffix.extend_from_slice(b"tables/");
    suffix.extend_from_slice(&table_id.get().to_be_bytes());
    keys::global_meta_key(&suffix)
}

pub(super) fn global_table_name_key(name: &str) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(12 + name.len());
    suffix.extend_from_slice(b"table_names/");
    suffix.extend_from_slice(name.as_bytes());
    keys::global_meta_key(&suffix)
}

impl TableEngine {
    /// Looks up a table schema by `TableId` (cached in memory, verified against `volume::Snapshot`).
    pub fn get_table_schema(&self, table_id: TableId) -> Result<Arc<TableSchema>> {
        table_id.validate()?;
        let snap = self.store.snapshot()?;
        self.get_table_schema_from_snap(&snap, table_id)
    }

    pub(crate) fn note_local_write_commit(&self, ctx: &WriteContext, pre_gen: Option<u64>) {
        if matches!(
            ctx.kind,
            WriteOpKind::CreateTable | WriteOpKind::DeleteTable
        ) {
            return;
        }
        let Ok(post_gen) = self.store.generation() else {
            return;
        };
        self.schema_catalog.note_non_ddl_commit(pre_gen, post_gen);
    }

    pub(crate) fn get_table_schema_from_snap(
        &self,
        snap: &volume::Snapshot,
        table_id: TableId,
    ) -> Result<Arc<TableSchema>> {
        self.schema_catalog.get_from_snap(snap, table_id)
    }

    /// Looks up a table schema by validated `TableName`.
    pub fn get_table_schema_by_name(&self, name: &TableName) -> Result<Arc<TableSchema>> {
        if let Some(id) = self.schema_catalog.cached_id_by_name(name.as_str()) {
            match self.get_table_schema(id) {
                Ok(schema) if schema.name == name.as_str() => return Ok(schema),
                Ok(_) | Err(Error::NotFound) => {
                    self.schema_catalog.evict_name_if(name.as_str(), id);
                }
                Err(err) => return Err(err),
            }
        }
        let snap = self.store.snapshot()?;
        let raw_id = snap
            .get(&global_table_name_key(name.as_str())?)?
            .ok_or(Error::NotFound)?;
        if raw_id.len() != 8 {
            return Err(codec::corrupt("invalid table_name id pointer"));
        }
        let id = TableId(model::binary::read_u64_be(raw_id.as_ref())?);
        self.get_table_schema(id)
    }

    /// Lists all persisted table schemas in ascending `TableId` order.
    pub fn list_tables(&self) -> Result<Vec<TableSchema>> {
        let snap = self.store.snapshot()?;
        let prefix = keys::global_meta_key(b"tables/")?;
        let mut out = Vec::new();
        store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |_k, v| {
            out.push(decode_table_schema(v)?);
            Ok(true)
        })?;
        Ok(out)
    }
}
