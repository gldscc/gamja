mod overlay_tx;

use crate::{
    Database, Error, Key, Result, TableDefinition, Value,
    encoding::{self, Registry},
    table::{ReadOnlyTable, Table},
};
use overlay_tx::OverlayWriter;
pub(crate) use overlay_tx::ScanBatch;
use std::{
    cell::{Cell, RefCell, RefMut},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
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
    pub write_epoch: u64,
}

/// The base of a typed native read and the memory charged for its retained result.
pub struct NativeReadStamp<'db> {
    database: &'db Database,
    generation: u64,
    root: Option<volume::Address>,
    write_epoch: u64,
    _memory: volume::budget::MemoryLease,
}

pub struct WriteTransaction<'db> {
    writer: Box<RawWriter<'db>>,
}

pub(crate) enum WriterBackend<'db> {
    Overlay(OverlayWriter<'db>),
    Native(volume::Transaction<'db>),
}

impl WriterBackend<'_> {
    pub fn get(&mut self, key: &[u8]) -> Result<Option<volume::Value>> {
        match self {
            Self::Overlay(overlay) => overlay.get(key),
            Self::Native(tx) => tx.get(key),
        }
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        match self {
            Self::Overlay(overlay) => overlay.put(key, value),
            Self::Native(tx) => tx.put(key, value),
        }
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        match self {
            Self::Overlay(overlay) => overlay.delete(key),
            Self::Native(tx) => tx.delete(key),
        }
    }

    pub fn scan(&mut self, cursor: &[u8], reverse: bool, limit: usize) -> Result<ScanBatch> {
        match self {
            Self::Overlay(overlay) => overlay.scan(cursor, reverse, limit),
            Self::Native(tx) => {
                let scan = if reverse {
                    tx.scan_reverse(Some(cursor), limit)?
                } else {
                    tx.scan(Some(cursor), limit)?
                };
                Ok(ScanBatch::Volume(Arc::new(scan)))
            }
        }
    }

    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<volume::Value> {
        match self {
            Self::Overlay(overlay) => overlay.retain_bytes(bytes),
            Self::Native(tx) => tx.retain_bytes(bytes),
        }
    }

    fn write_budget(&self) -> (WriteCost, WriteCost) {
        match self {
            Self::Overlay(overlay) => (overlay.write_cost(), overlay.write_limit()),
            Self::Native(tx) => (tx.write_cost(), tx.limits().write_limit()),
        }
    }
}

pub(crate) struct RawWriter<'db> {
    pub backend: RefCell<WriterBackend<'db>>,
    pub namespace: Vec<u8>,
    pub tables: RefCell<Vec<TableState>>,
    pub failed: Cell<bool>,
    write_epoch: Arc<AtomicU64>,
    // Drop the writer backend before releasing the per-Database write lock.
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence matching `Database::write_lock`.
    _write_guard: Option<std::sync::MutexGuard<'db, ()>>,
}

pub(crate) struct TableState {
    pub name: String,
    pub prefix: Vec<u8>,
    pub registry_key: Vec<u8>,
    pub registry: Registry,
    pub dirty: bool,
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
                write_epoch: 0,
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
                write_epoch: self.write_epoch.load(Ordering::Acquire),
            }),
        })
    }

    /// Retain the base identity and budget for a prepared value without retaining its read view.
    pub fn native_read_stamp(
        &self,
        read: &ReadTransaction,
        retained_bytes: usize,
    ) -> Option<NativeReadStamp<'_>> {
        if !read.context.snapshot.belongs_to(&self.store)
            || read.context.namespace != self.namespace
        {
            return None;
        }
        Some(NativeReadStamp {
            database: self,
            generation: read.context.snapshot.generation(),
            root: read.context.snapshot.root(),
            write_epoch: read.context.write_epoch,
            _memory: read.context.snapshot.reserve_memory(retained_bytes).ok()?,
        })
    }

    pub fn begin_read(&self) -> Result<ReadTransaction> {
        let write_epoch = self.write_epoch.load(Ordering::Acquire);
        Ok(ReadTransaction {
            context: Arc::new(ReadContext {
                snapshot: self.store.snapshot()?,
                namespace: self.namespace.clone(),
                write_epoch,
            }),
        })
    }

    /// Begin a WAL-backed KV write transaction (`Store::commit_kv_ops` on commit).
    pub fn begin_write(&self) -> Result<WriteTransaction<'_>> {
        let guard = self
            .write_lock
            .lock()
            .map_err(|_| Error::Conflict("native database write lock poisoned".into()))?;
        let overlay_guard = self.store.begin_overlay_write_wait(NATIVE_WRITE_WAIT)?;
        let snapshot = self.store.snapshot()?;
        let overlay = OverlayWriter::new(&self.store, snapshot, overlay_guard);
        Ok(WriteTransaction {
            writer: Box::new(RawWriter::new(
                WriterBackend::Overlay(overlay),
                self.namespace.clone(),
                self.write_epoch.clone(),
                Some(guard),
            )),
        })
    }

    /// Begin a physical CoW `volume::Transaction` for callers composing with `NativeBlob`
    /// (`with_native`, `into_staged_native`, `native_commit_budget`).
    pub fn begin_native_write(&self) -> Result<WriteTransaction<'_>> {
        let guard = self
            .write_lock
            .lock()
            .map_err(|_| Error::Conflict("native database write lock poisoned".into()))?;
        let tx = self.store.begin_write_wait(NATIVE_WRITE_WAIT)?;
        Ok(WriteTransaction {
            writer: Box::new(RawWriter::new(
                WriterBackend::Native(tx),
                self.namespace.clone(),
                self.write_epoch.clone(),
                Some(guard),
            )),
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
            writer: Box::new(RawWriter::new(
                WriterBackend::Native(tx),
                self.namespace.clone(),
                self.write_epoch.clone(),
                None,
            )),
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
        let registry_key =
            encoding::table_prefix(&self.context.namespace, definition.name(), true)?;
        let registry = self
            .context
            .snapshot
            .get(&registry_key)?
            .ok_or_else(|| Error::corruption("native table does not exist"))?;
        let registry = Registry::decode(registry.as_slice())?;
        registry.verify::<K, V>()?;
        let prefix = encoding::table_prefix(&self.context.namespace, definition.name(), false)?;
        let prefix = Arc::new(self.context.snapshot.retain_bytes(&prefix)?);
        Ok(ReadOnlyTable::raw(self.context.clone(), prefix, registry))
    }
}

impl<'db> WriteTransaction<'db> {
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

    /// Reuse a prepared read only while this namespace still sees that immutable base.
    pub fn can_reuse_native_read(&self, stamp: &NativeReadStamp<'_>) -> bool {
        let (Ok(backend), Ok(tables)) = (
            self.writer.backend.try_borrow(),
            self.writer.tables.try_borrow(),
        ) else {
            return false;
        };
        if self.writer.namespace != stamp.database.namespace
            || stamp.database.write_epoch.load(Ordering::Acquire) != stamp.write_epoch
            || tables.iter().any(|table| table.dirty)
        {
            return false;
        }
        match &*backend {
            WriterBackend::Native(transaction) => {
                transaction.belongs_to(&stamp.database.store)
                    && transaction.generation() == stamp.generation
                    && transaction.root() == stamp.root
                    && !transaction.has_pending_prefix(&stamp.database.namespace)
            }
            WriterBackend::Overlay(overlay) => {
                let snapshot = overlay.snapshot();
                snapshot.belongs_to(&stamp.database.store)
                    && snapshot.generation() == stamp.generation
                    && snapshot.root() == stamp.root
                    && !overlay.has_pending_prefix(&stamp.database.namespace)
            }
        }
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

struct CallbackGuard<'a> {
    failed: &'a Cell<bool>,
    armed: bool,
}

impl Drop for CallbackGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.failed.set(true);
        }
    }
}

impl<'db> RawWriter<'db> {
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence matching `Database::write_lock`.
    fn new(
        backend: WriterBackend<'db>,
        namespace: Vec<u8>,
        write_epoch: Arc<AtomicU64>,
        write_guard: Option<std::sync::MutexGuard<'db, ()>>,
    ) -> Self {
        Self {
            backend: RefCell::new(backend),
            namespace,
            tables: RefCell::new(Vec::new()),
            failed: Cell::new(false),
            write_epoch,
            _write_guard: write_guard,
        }
    }

    fn stage_dirty_registries(
        backend: &mut WriterBackend<'db>,
        tables: Vec<TableState>,
    ) -> Result<()> {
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
            tables,
            failed,
            write_epoch,
            _write_guard,
            ..
        } = self;
        let backend = backend.into_inner();
        let tables = tables.into_inner();
        let failed = failed.get();
        match backend {
            WriterBackend::Overlay(mut overlay) => {
                if failed {
                    return Err(Error::Conflict("native facade transaction failed".into()));
                }
                for state in tables {
                    if state.dirty {
                        let encoded = state.registry.encode()?;
                        overlay.put(&state.registry_key, &encoded)?;
                    }
                }
                let committed = overlay.commit()?;
                if committed {
                    write_epoch.fetch_add(1, Ordering::AcqRel);
                }
                drop(_write_guard);
                Ok(())
            }
            WriterBackend::Native(transaction) => {
                if failed {
                    transaction.abort()?;
                    return Err(Error::Conflict("native facade transaction failed".into()));
                }
                let mut native_backend = WriterBackend::Native(transaction);
                Self::stage_dirty_registries(&mut native_backend, tables)?;
                let WriterBackend::Native(transaction) = native_backend else {
                    return Err(Error::Conflict("unexpected writer backend".into()));
                };
                let prev_gen = transaction.generation();
                let next_gen = transaction.commit()?;
                if next_gen != prev_gen {
                    write_epoch.fetch_add(1, Ordering::AcqRel);
                }
                drop(_write_guard);
                Ok(())
            }
        }
    }

    fn into_staged_native(self) -> Result<volume::Transaction<'db>> {
        let mut backend = self.backend.into_inner();
        if !matches!(backend, WriterBackend::Native(_)) {
            return Err(Error::InvalidArgument(
                "into_staged_native requires Database::begin_native_write or adopt_native_write"
                    .into(),
            ));
        }
        if self.failed.get() {
            if let WriterBackend::Native(transaction) = backend {
                transaction.abort()?;
            }
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        Self::stage_dirty_registries(&mut backend, self.tables.into_inner())?;
        let WriterBackend::Native(transaction) = backend else {
            return Err(Error::Conflict("unexpected writer backend".into()));
        };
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
        let registry_key = encoding::table_prefix(&self.namespace, name, true)?;
        let prefix = encoding::table_prefix(&self.namespace, name, false)?;
        let mut backend = self.transaction_ref()?;
        let existing = backend.get(&registry_key)?;
        let registry = if let Some(value) = existing {
            let registry = Registry::decode(value.as_slice())?;
            registry.verify::<K, V>()?;
            registry
        } else {
            let registry = Registry::new::<K, V>()?;
            let encoded = registry.encode()?;
            backend.put(&registry_key, &encoded)?;
            registry
        };
        let index = tables.len();
        tables.push(TableState {
            name: name.to_owned(),
            prefix,
            registry_key,
            registry,
            dirty: false,
            opened: true,
        });
        Ok(index)
    }
}

#[cfg(test)]
std::thread_local! {
    static SOURCE_SCAN_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn source_scan_calls() -> usize {
    SOURCE_SCAN_CALLS.with(std::cell::Cell::get)
}

pub(crate) enum Source<'table, 'db> {
    Read(Arc<ReadContext>),
    Write(&'table RawWriter<'db>),
}

impl Source<'_, '_> {
    pub fn get(&self, key: &[u8]) -> Result<Option<volume::Value>> {
        match self {
            Self::Read(context) => context.snapshot.get(key),
            Self::Write(writer) => writer.transaction_ref()?.get(key),
        }
    }

    pub fn scan(&self, cursor: &[u8], reverse: bool, limit: usize) -> Result<ScanBatch> {
        #[cfg(test)]
        SOURCE_SCAN_CALLS.with(|calls| calls.set(calls.get() + 1));
        match self {
            Self::Read(context) => {
                let scan = if reverse {
                    context.snapshot.scan_reverse(Some(cursor), limit)?
                } else {
                    context.snapshot.scan(Some(cursor), limit)?
                };
                Ok(ScanBatch::Volume(Arc::new(scan)))
            }
            Self::Write(writer) => writer.transaction_ref()?.scan(cursor, reverse, limit),
        }
    }

    pub fn retain(&self, bytes: &[u8]) -> Result<volume::Value> {
        match self {
            Self::Read(context) => context.snapshot.retain_bytes(bytes),
            Self::Write(writer) => writer.transaction_ref()?.retain_bytes(bytes),
        }
    }
}
