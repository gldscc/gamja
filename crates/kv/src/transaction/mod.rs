mod backend;
mod overlay_tx;

use crate::{
    Database, Error, Key, Result, TableDefinition, Value,
    database::{CachedTable, WRITE_SHARDS},
    encoding::{self, Registry},
    table::{ReadOnlyTable, Table},
};
pub use backend::RawKv;
pub(crate) use backend::Source;
#[cfg(test)]
pub(crate) use backend::source_scan_calls;
use backend::{CallbackGuard, KvWriteOps, WriterBackend};
use overlay_tx::OverlayWriter;
pub(crate) use overlay_tx::ScanBatch;
use std::{
    cell::{Cell, RefCell, RefMut},
    collections::HashMap,
    sync::Arc,
    time::Duration,
};
use volume::budget::WriteCost;

const NATIVE_WRITE_WAIT: Duration = Duration::from_secs(2);

pub struct ReadTransaction {
    context: Arc<ReadContext>,
}

pub(crate) struct ReadContext {
    pub snapshot: volume::Snapshot,
    pub namespace: Vec<u8>,
    #[allow(clippy::disallowed_types)] // Shared bounded table schema cache from Database.
    table_schemas: Option<Arc<std::sync::RwLock<HashMap<String, CachedTable>>>>,
}

pub struct WriteTransaction<'db> {
    writer: Box<RawWriter<'db>>,
}

pub(crate) struct RawWriter<'db> {
    pub backend: RefCell<WriterBackend<'db>>,
    store: Option<&'db volume::Store>,
    pub namespace: Vec<u8>,
    pub tables: RefCell<Vec<TableState>>,
    pub failed: Cell<bool>,
    #[allow(clippy::disallowed_types)] // Shared bounded table schema cache from Database.
    table_schemas: Option<Arc<std::sync::RwLock<HashMap<String, CachedTable>>>>,
    #[allow(clippy::disallowed_types)] // Serializes registry commits fail-closed across writers.
    registry_commit_lock: Option<Arc<std::sync::Mutex<()>>>,
    sharded: bool,
    // Drop the writer backend and guards before releasing exclusive/shard write locks.
    #[allow(clippy::disallowed_types)]
    _shard_guard: Option<std::sync::MutexGuard<'db, ()>>,
    #[allow(clippy::disallowed_types)] // Held across transaction lifetime until backend drops.
    _shared_guard: Option<std::sync::RwLockReadGuard<'db, ()>>,
    #[allow(clippy::disallowed_types)] // Held across exclusive CoW transaction until drop.
    _exclusive_guard: Option<std::sync::RwLockWriteGuard<'db, ()>>,
}

struct WriterParts<'db> {
    backend: WriterBackend<'db>,
    store: Option<&'db volume::Store>,
    namespace: Vec<u8>,
    #[allow(clippy::disallowed_types)] // Shared bounded table schema cache from Database.
    table_schemas: Option<Arc<std::sync::RwLock<HashMap<String, CachedTable>>>>,
    #[allow(clippy::disallowed_types)] // Serializes registry commits fail-closed across writers.
    registry_commit_lock: Option<Arc<std::sync::Mutex<()>>>,
    sharded: bool,
    #[allow(clippy::disallowed_types)] // Shard write lock guard transferred to RawWriter.
    shard_guard: Option<std::sync::MutexGuard<'db, ()>>,
    #[allow(clippy::disallowed_types)] // Shared CoW lock guard transferred to RawWriter.
    shared_guard: Option<std::sync::RwLockReadGuard<'db, ()>>,
    #[allow(clippy::disallowed_types)] // Exclusive CoW lock guard transferred to RawWriter.
    exclusive_guard: Option<std::sync::RwLockWriteGuard<'db, ()>>,
}

pub(crate) struct TableState {
    pub name: String,
    pub prefix: Vec<u8>,
    pub registry_key: Vec<u8>,
    pub initial_rows: u64,
    pub registry: Registry,
    pub dirty: bool,
    pub created: bool,
    pub opened: bool,
}

impl Database {
    /// Read an already admitted immutable root, including during exclusive maintenance.
    /// Opening typed tables still verifies their persisted registries and codecs.
    pub fn read_from_snapshot(
        snapshot: volume::Snapshot,
        namespace: &[u8],
    ) -> Result<ReadTransaction> {
        Ok(ReadTransaction {
            context: Arc::new(ReadContext {
                snapshot,
                namespace: encoding::namespace(namespace)?,
                table_schemas: None,
            }),
        })
    }

    /// Consume one already-admitted view from this exact native owner, without cloning its permit.
    pub fn begin_read_at(&self, snapshot: volume::Snapshot) -> Result<ReadTransaction> {
        if !snapshot.belongs_to(&self.store) {
            return Err(Error::InvalidArgument(
                "snapshot belongs to another native owner".into(),
            ));
        }
        Ok(ReadTransaction {
            context: Arc::new(ReadContext {
                snapshot,
                namespace: self.namespace.clone(),
                table_schemas: Some(self.table_schemas.clone()),
            }),
        })
    }

    pub fn begin_read(&self) -> Result<ReadTransaction> {
        Ok(ReadTransaction {
            context: Arc::new(ReadContext {
                snapshot: self.store.snapshot()?,
                namespace: self.namespace.clone(),
                table_schemas: Some(self.table_schemas.clone()),
            }),
        })
    }

    /// Begin a sharded WAL-backed KV write transaction (`Store::commit_kv_ops` on commit).
    /// Disjoint `shard_key` values run concurrently over `OverlayWal` without global contention.
    pub fn begin_write_for(&self, shard_key: u64) -> Result<WriteTransaction<'_>> {
        let shared_guard = self
            .exclusive_lock
            .read()
            .map_err(|_| Error::Conflict("native database write lock poisoned".into()))?;
        let shard_idx = (shard_key.wrapping_mul(0x9e37_79b9_7f4a_7c15) as usize) % WRITE_SHARDS;
        let shard_guard = self.write_shards[shard_idx]
            .lock()
            .map_err(|_| Error::Conflict("native database shard write lock poisoned".into()))?;
        let overlay_guard = self.store.begin_overlay_write_wait(NATIVE_WRITE_WAIT)?;
        let snapshot = self.store.snapshot()?;
        let overlay = OverlayWriter::new(&self.store, snapshot, overlay_guard);
        Ok(WriteTransaction {
            writer: Box::new(RawWriter::new(WriterParts {
                backend: WriterBackend::Overlay(overlay),
                store: Some(&self.store),
                namespace: self.namespace.clone(),
                table_schemas: Some(self.table_schemas.clone()),
                registry_commit_lock: Some(self.registry_commit_lock.clone()),
                sharded: true,
                shard_guard: Some(shard_guard),
                shared_guard: Some(shared_guard),
                exclusive_guard: None,
            })),
        })
    }

    /// Begin a WAL-backed KV write transaction (`Store::commit_kv_ops` on commit).
    pub fn begin_write(&self) -> Result<WriteTransaction<'_>> {
        let guard = self
            .exclusive_lock
            .write()
            .map_err(|_| Error::Conflict("native database write lock poisoned".into()))?;
        let overlay_guard = self.store.begin_overlay_write_wait(NATIVE_WRITE_WAIT)?;
        let snapshot = self.store.snapshot()?;
        let overlay = OverlayWriter::new(&self.store, snapshot, overlay_guard);
        Ok(WriteTransaction {
            writer: Box::new(RawWriter::new(WriterParts {
                backend: WriterBackend::Overlay(overlay),
                store: Some(&self.store),
                namespace: self.namespace.clone(),
                table_schemas: Some(self.table_schemas.clone()),
                registry_commit_lock: Some(self.registry_commit_lock.clone()),
                sharded: false,
                shard_guard: None,
                shared_guard: None,
                exclusive_guard: Some(guard),
            })),
        })
    }

    /// Begin a physical CoW `volume::Transaction` for callers composing with `NativeBlob`
    /// (`with_native`, `into_staged_native`, `native_commit_budget`).
    pub fn begin_native_write(&self) -> Result<WriteTransaction<'_>> {
        let guard = self
            .exclusive_lock
            .write()
            .map_err(|_| Error::Conflict("native database write lock poisoned".into()))?;
        let tx = self.store.begin_write_wait(NATIVE_WRITE_WAIT)?;
        Ok(WriteTransaction {
            writer: Box::new(RawWriter::new(WriterParts {
                backend: WriterBackend::Native(tx),
                store: Some(&self.store),
                namespace: self.namespace.clone(),
                table_schemas: Some(self.table_schemas.clone()),
                registry_commit_lock: Some(self.registry_commit_lock.clone()),
                sharded: false,
                shard_guard: None,
                shared_guard: None,
                exclusive_guard: Some(guard),
            })),
        })
    }

    /// Start typed staging in this namespace using the same admitted native writer.
    pub fn adopt_native_write<'db>(
        &self,
        tx: volume::Transaction<'db>,
    ) -> Result<WriteTransaction<'db>> {
        if !tx.belongs_to(&self.store) {
            return Err(Error::InvalidArgument(
                "native writer belongs to another owner".into(),
            ));
        }
        Ok(WriteTransaction {
            writer: Box::new(RawWriter::new(WriterParts {
                backend: WriterBackend::Native(tx),
                store: None,
                namespace: self.namespace.clone(),
                table_schemas: Some(self.table_schemas.clone()),
                registry_commit_lock: None,
                sharded: false,
                shard_guard: None,
                shared_guard: None,
                exclusive_guard: None,
            })),
        })
    }
}

impl ReadTransaction {
    pub fn native_snapshot(&self) -> &volume::Snapshot {
        &self.context.snapshot
    }

    /// All typed tables/ranges must drop before returning the one owned view to a body reader.
    pub fn into_snapshot(self) -> Result<volume::Snapshot> {
        Arc::try_unwrap(self.context)
            .map(|context| context.snapshot)
            .map_err(|_| Error::Conflict("typed read guards still retain the snapshot".into()))
    }

    pub fn open_table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<'_, K, V>,
    ) -> Result<ReadOnlyTable<K, V>> {
        let cow_gen = self.context.snapshot.generation();
        if let Some(schemas) = &self.context.table_schemas
            && let Ok(guard) = schemas.read()
            && let Some(cached) = guard.get(definition.name())
            && cached.verified_cow_gen == cow_gen
        {
            cached.schema.verify::<K, V>()?;
            let prefix = Arc::new(self.context.snapshot.retain_bytes(&cached.prefix)?);
            return Ok(ReadOnlyTable::raw(
                self.context.clone(),
                Arc::clone(&cached.registry_key),
                prefix,
                cached.schema.clone(),
            ));
        }
        let registry_key = Arc::new(encoding::table_prefix(
            &self.context.namespace,
            definition.name(),
            true,
        )?);
        let registry = self
            .context
            .snapshot
            .get(&registry_key)?
            .ok_or_else(|| Error::corruption("native table does not exist"))?;
        let registry = Registry::decode(registry.as_slice())?;
        registry.verify::<K, V>()?;
        let raw_prefix = encoding::table_prefix(&self.context.namespace, definition.name(), false)?;
        let prefix = Arc::new(self.context.snapshot.retain_bytes(&raw_prefix)?);
        if let Some(schemas) = &self.context.table_schemas
            && let Ok(mut guard) = schemas.write()
        {
            guard.insert(
                definition.name().to_owned(),
                CachedTable {
                    registry_key: Arc::clone(&registry_key),
                    prefix: Arc::new(raw_prefix),
                    schema: registry.clone(),
                    verified_cow_gen: cow_gen,
                },
            );
        }
        Ok(ReadOnlyTable::raw(
            self.context.clone(),
            registry_key,
            prefix,
            registry,
        ))
    }
}

impl<'db> WriteTransaction<'db> {
    /// Execute a raw KV mutation callback over either `OverlayWriter` (`begin_write` /
    /// `begin_write_for`) or `volume::Transaction` (`begin_native_write`).
    pub fn with_raw_kv<T>(&self, operation: impl FnOnce(&mut dyn RawKv) -> Result<T>) -> Result<T> {
        let mut backend = self.writer.transaction_ref()?;
        let mut callback = CallbackGuard {
            failed: &self.writer.failed,
            armed: true,
        };
        let result = operation(backend.as_raw_kv_mut());
        callback.armed = result.is_err();
        result
    }

    /// Trusted native-pool participants only. Do not mutate this facade's table keys
    /// directly or wait for client input; table registry row counts are maintained here.
    pub fn with_native<T>(
        &self,
        operation: impl FnOnce(&mut volume::Transaction<'db>) -> Result<T>,
    ) -> Result<T> {
        let mut backend = self.writer.transaction_ref()?;
        let WriterBackend::Native(transaction) = &mut *backend else {
            return Err(Error::InvalidArgument(
                "with_native requires Database::begin_native_write or adopt_native_write".into(),
            ));
        };
        let mut callback = CallbackGuard {
            failed: &self.writer.failed,
            armed: true,
        };
        let result = operation(transaction);
        callback.armed = result.is_err();
        result
    }

    pub fn open_table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<'_, K, V>,
    ) -> Result<Table<'_, 'db, K, V>> {
        let index = self.writer.open::<K, V>(definition.name())?;
        Ok(Table::raw(&self.writer, index))
    }

    pub fn commit(self) -> Result<()> {
        self.writer.commit()
    }

    /// Stage dirty table registries and return the writer without publishing its root.
    pub fn into_staged_native(self) -> Result<volume::Transaction<'db>> {
        self.writer.into_staged_native()
    }

    /// Logical charges at this point plus the registry puts deferred to commit.
    /// This budget does not estimate physical COW pages or temporary allocations.
    pub fn native_commit_budget(&self) -> Result<(WriteCost, WriteCost)> {
        let backend = self.writer.transaction_ref()?;
        let tables =
            self.writer.tables.try_borrow().map_err(|_| {
                Error::ResourceExhausted("native table registry is borrowed".into())
            })?;
        let registries =
            tables
                .iter()
                .filter(|state| state.dirty)
                .fold(WriteCost::default(), |cost, state| {
                    cost + WriteCost {
                        operations: 1,
                        bytes: state.registry_key.len() + state.registry.encoded_len(),
                    }
                });
        let (used, limit) = backend.write_budget();
        Ok((used + registries, limit))
    }
}

impl<'db> RawWriter<'db> {
    fn new(parts: WriterParts<'db>) -> Self {
        Self {
            backend: RefCell::new(parts.backend),
            store: parts.store,
            namespace: parts.namespace,
            tables: RefCell::new(Vec::new()),
            failed: Cell::new(false),
            table_schemas: parts.table_schemas,
            registry_commit_lock: parts.registry_commit_lock,
            sharded: parts.sharded,
            _shard_guard: parts.shard_guard,
            _shared_guard: parts.shared_guard,
            _exclusive_guard: parts.exclusive_guard,
        }
    }

    fn stage_dirty_registries(backend: &mut dyn KvWriteOps, tables: &[TableState]) -> Result<()> {
        for state in tables {
            if state.dirty {
                let encoded = state.registry.encode()?;
                backend.put(&state.registry_key, &encoded)?;
            }
        }
        Ok(())
    }

    fn commit(self) -> Result<()> {
        let Self {
            backend,
            store,
            tables,
            failed,
            table_schemas,
            registry_commit_lock,
            sharded,
            _shard_guard,
            _shared_guard,
            _exclusive_guard,
            ..
        } = self;
        let mut backend = backend.into_inner();
        let mut tables = tables.into_inner();
        if failed.get() {
            return backend.abort_failed();
        }
        let has_dirty = tables.iter().any(|state| state.dirty || state.created);
        let _reg_guard = if sharded && has_dirty {
            Some(
                registry_commit_lock
                    .as_ref()
                    .map(|lock| lock.lock())
                    .transpose()
                    .map_err(|_| {
                        Error::Conflict("native database registry lock poisoned".into())
                    })?,
            )
        } else {
            None
        };
        if _reg_guard.is_some() {
            backend.release_overlay_read_view();
            let store = store.ok_or_else(|| {
                Error::Conflict("sharded native writer missing backing store".into())
            })?;
            for state in &mut tables {
                if state.dirty && !state.created {
                    let live_raw = store
                        .get(&state.registry_key)?
                        .ok_or_else(|| Error::corruption("native table registry missing"))?;
                    let live_registry = Registry::decode(live_raw.as_slice())?;
                    let delta = state.registry.rows as i128 - state.initial_rows as i128;
                    let next_rows = live_registry.rows as i128 + delta;
                    if next_rows < 0 || next_rows > u64::MAX as i128 {
                        return Err(Error::corruption("native row count overflow"));
                    }
                    state.registry.rows = next_rows as u64;
                }
            }
        }
        Self::stage_dirty_registries(&mut *backend, &tables)?;
        let cow_gen = backend.commit_backend()?;
        if let Some(schemas) = &table_schemas
            && !tables.is_empty()
            && let Ok(mut guard) = schemas.write()
        {
            for state in tables {
                guard.entry(state.name).or_insert_with(|| CachedTable {
                    registry_key: Arc::new(state.registry_key),
                    prefix: Arc::new(state.prefix),
                    schema: state.registry,
                    verified_cow_gen: cow_gen,
                });
            }
        }
        drop(_reg_guard);
        drop(_shard_guard);
        drop(_shared_guard);
        drop(_exclusive_guard);
        Ok(())
    }

    fn into_staged_native(self) -> Result<volume::Transaction<'db>> {
        let WriterBackend::Native(mut transaction) = self.backend.into_inner() else {
            return Err(Error::InvalidArgument(
                "into_staged_native requires Database::begin_native_write or adopt_native_write"
                    .into(),
            ));
        };
        if self.failed.get() {
            transaction.abort()?;
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        let tables = self.tables.into_inner();
        Self::stage_dirty_registries(&mut transaction, &tables)?;
        Ok(transaction)
    }

    pub fn transaction_ref(&self) -> Result<RefMut<'_, WriterBackend<'db>>> {
        if self.failed.get() {
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        self.backend.try_borrow_mut().map_err(|_| {
            Error::ResourceExhausted("native table transaction is already borrowed".into())
        })
    }

    fn open<K: Key + 'static, V: Value + 'static>(&self, name: &str) -> Result<usize> {
        let mut tables = self
            .tables
            .try_borrow_mut()
            .map_err(|_| Error::ResourceExhausted("native table registry is borrowed".into()))?;
        if let Some((index, state)) = tables
            .iter_mut()
            .enumerate()
            .find(|(_, state)| state.name == name)
        {
            state.registry.verify::<K, V>()?;
            if state.opened {
                return Err(Error::Conflict(
                    "native table is already open for writing".into(),
                ));
            }
            state.opened = true;
            return Ok(index);
        }
        if tables.len() >= encoding::MAX_TABLES {
            return Err(Error::ResourceExhausted(
                "native transaction table limit reached".into(),
            ));
        }
        let mut backend = self.transaction_ref()?;
        let cached_paths = if let Some(schemas) = &self.table_schemas
            && let Ok(guard) = schemas.read()
        {
            guard
                .get(name)
                .map(|c| {
                    c.schema.verify::<K, V>()?;
                    Ok::<_, Error>(((*c.registry_key).clone(), (*c.prefix).clone()))
                })
                .transpose()?
        } else {
            None
        };
        let (registry_key, prefix, already_verified) = match cached_paths {
            Some((rk, p)) => (rk, p, true),
            None => (
                encoding::table_prefix(&self.namespace, name, true)?,
                encoding::table_prefix(&self.namespace, name, false)?,
                false,
            ),
        };
        let existing = backend.get(&registry_key)?;
        let (registry, created) = if let Some(value) = existing {
            let registry = Registry::decode(value.as_slice())?;
            if !already_verified {
                registry.verify::<K, V>()?;
            }
            (registry, false)
        } else {
            let registry = Registry::new::<K, V>()?;
            let encoded = registry.encode()?;
            backend.put(&registry_key, &encoded)?;
            (registry, true)
        };
        let index = tables.len();
        tables.push(TableState {
            name: name.to_owned(),
            prefix,
            registry_key,
            initial_rows: registry.rows,
            registry,
            dirty: false,
            created,
            opened: true,
        });
        Ok(index)
    }
}
