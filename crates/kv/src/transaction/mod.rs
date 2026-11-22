use crate::{
    Database, Durability, Error, Key, Result, TableDefinition, TableHandle, Value, backend,
    database::Backend,
    encoding::{self, Registry},
    table::{ReadOnlyTable, Table},
};
use std::{
    cell::{Cell, RefCell, RefMut},
    sync::Arc,
};

pub struct ReadTransaction {
    pub(crate) inner: ReadBackend,
}
pub(crate) enum ReadBackend {
    File(redb::ReadTransaction),
    Raw(Arc<ReadContext>),
}
pub(crate) struct ReadContext {
    pub snapshot: volume::Snapshot,
    pub namespace: Vec<u8>,
}

#[derive(Clone, Copy)]
pub(crate) struct NativeReadBase<'db> {
    database: &'db Database,
    generation: u64,
    root: Option<volume::Address>,
}

impl NativeReadBase<'_> {
    pub(crate) fn matches_view(&self, view: &ReadContext) -> bool {
        let Backend::Raw { store, namespace } = &self.database.inner else {
            return false;
        };
        &view.namespace == namespace
            && view.snapshot.belongs_to(store)
            && view.snapshot.generation() == self.generation
            && view.snapshot.root() == self.root
    }

    pub(crate) fn matches_writer(
        &self,
        writer: &RawWriter<'_>,
        tx: &volume::Transaction<'_>,
    ) -> bool {
        let Backend::Raw { store, namespace } = &self.database.inner else {
            return false;
        };
        &writer.namespace == namespace
            && tx.belongs_to(store)
            && tx.generation() == self.generation
            && tx.root() == self.root
    }
}

/// The base of a typed native read and the memory charged for its retained result.
pub struct NativeReadStamp<'db> {
    pub(crate) base: NativeReadBase<'db>,
    _memory: volume::budget::MemoryLease,
}

pub struct WriteTransaction<'db> {
    pub(crate) inner: WriteBackend<'db>,
}
pub(crate) enum WriteBackend<'db> {
    File(Box<redb::WriteTransaction>),
    Raw(Box<RawWriter<'db>>),
}
pub(crate) struct RawWriter<'db> {
    pub transaction: RefCell<volume::Transaction<'db>>,
    pub namespace: Vec<u8>,
    pub tables: RefCell<Vec<TableState>>,
    pub failed: Cell<bool>,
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
            inner: ReadBackend::Raw(Arc::new(ReadContext {
                snapshot,
                namespace: encoding::namespace(namespace)?,
            })),
        })
    }
    /// Consume one already-admitted view from this exact native owner, without cloning its permit.
    pub fn begin_read_at(&self, snapshot: volume::Snapshot) -> Result<ReadTransaction> {
        let Backend::Raw { store, namespace } = &self.inner else {
            return Err(Error::InvalidArgument(
                "snapshot reads require a native database",
            ));
        };
        if !snapshot.belongs_to(store) {
            return Err(Error::InvalidArgument(
                "snapshot belongs to another native owner",
            ));
        }
        Ok(ReadTransaction {
            inner: ReadBackend::Raw(Arc::new(ReadContext {
                snapshot,
                namespace: namespace.clone(),
            })),
        })
    }
    /// Retain the base identity and budget for a prepared value without retaining its read view.
    pub fn native_read_stamp(
        &self,
        read: &ReadTransaction,
        retained_bytes: usize,
    ) -> Option<NativeReadStamp<'_>> {
        let ReadBackend::Raw(view) = &read.inner else {
            return None;
        };
        let base = NativeReadBase {
            database: self,
            generation: view.snapshot.generation(),
            root: view.snapshot.root(),
        };
        if !base.matches_view(view) {
            return None;
        }
        Some(NativeReadStamp {
            base,
            _memory: view.snapshot.reserve_memory(retained_bytes).ok()?,
        })
    }

    pub fn begin_read(&self) -> Result<ReadTransaction> {
        let inner = match &self.inner {
            Backend::File(database) => {
                ReadBackend::File(redb::ReadableDatabase::begin_read(database).map_err(backend)?)
            }
            Backend::Raw { store, namespace } => ReadBackend::Raw(Arc::new(ReadContext {
                snapshot: store.snapshot()?,
                namespace: namespace.clone(),
            })),
        };
        Ok(ReadTransaction { inner })
    }
    pub fn begin_write(&self) -> Result<WriteTransaction<'_>> {
        let inner = match &self.inner {
            Backend::File(database) => {
                WriteBackend::File(Box::new(database.begin_write().map_err(backend)?))
            }
            Backend::Raw { store, namespace } => WriteBackend::Raw(Box::new(RawWriter::new(
                store.begin_write_wait(std::time::Duration::from_secs(2))?,
                namespace.clone(),
            ))),
        };
        Ok(WriteTransaction { inner })
    }

    /// Start typed staging in this namespace using the same admitted native writer.
    pub fn adopt_native_write<'db>(
        &self,
        tx: volume::Transaction<'db>,
    ) -> Result<WriteTransaction<'db>> {
        let Backend::Raw { store, namespace } = &self.inner else {
            return Err(Error::InvalidArgument(
                "adopting a native writer requires a native database",
            ));
        };
        if !tx.belongs_to(store) {
            return Err(Error::InvalidArgument(
                "native writer belongs to another owner",
            ));
        }
        Ok(WriteTransaction {
            inner: WriteBackend::Raw(Box::new(RawWriter::new(tx, namespace.clone()))),
        })
    }
}
impl ReadTransaction {
    pub fn native_snapshot(&self) -> Option<&volume::Snapshot> {
        match &self.inner {
            ReadBackend::Raw(context) => Some(&context.snapshot),
            ReadBackend::File(_) => None,
        }
    }

    /// All typed tables/ranges must drop before returning the one owned view to a body reader.
    pub fn into_snapshot(self) -> Result<volume::Snapshot> {
        match self.inner {
            ReadBackend::Raw(context) => Arc::try_unwrap(context)
                .map(|context| context.snapshot)
                .map_err(|_| Error::Conflict("typed read guards still retain the snapshot".into())),
            ReadBackend::File(_) => {
                Err(Error::InvalidArgument("file reads have no native snapshot"))
            }
        }
    }
    pub fn open_table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<'_, K, V>,
    ) -> Result<ReadOnlyTable<K, V>> {
        match &self.inner {
            ReadBackend::File(transaction) => Ok(ReadOnlyTable::file(
                transaction.open_table(definition).map_err(backend)?,
            )),
            ReadBackend::Raw(context) => {
                let registry_key =
                    encoding::table_prefix(&context.namespace, definition.name(), true)?;
                let registry = context
                    .snapshot
                    .get(&registry_key)?
                    .ok_or_else(|| encoding::corrupt("native table does not exist"))?;
                let registry = Registry::decode(registry.as_slice())?;
                registry.verify::<K, V>()?;
                let prefix = encoding::table_prefix(&context.namespace, definition.name(), false)?;
                let prefix = Arc::new(context.snapshot.retain_bytes(&prefix)?);
                Ok(ReadOnlyTable::raw(context.clone(), prefix, registry))
            }
        }
    }
}
impl<'db> WriteTransaction<'db> {
    /// Trusted native-pool participants only. Do not mutate this facade's table keys
    /// directly or wait for client input; table registry row counts are maintained here.
    pub fn with_native<T>(
        &self,
        operation: impl FnOnce(&mut volume::Transaction<'db>) -> Result<T>,
    ) -> Result<T> {
        match &self.inner {
            WriteBackend::File(_) => Err(Error::InvalidArgument(
                "native transaction hook requires a native database",
            )),
            WriteBackend::Raw(writer) => {
                let mut transaction = writer.transaction_ref()?;
                let mut callback = CallbackGuard {
                    failed: &writer.failed,
                    armed: true,
                };
                let result = operation(&mut transaction);
                callback.armed = result.is_err();
                result
            }
        }
    }
    /// Reuse a prepared read only while this namespace still sees that immutable base.
    pub fn can_reuse_native_read(&self, stamp: &NativeReadStamp<'_>) -> bool {
        let WriteBackend::Raw(writer) = &self.inner else {
            return false;
        };
        let (Ok(transaction), Ok(tables)) =
            (writer.transaction.try_borrow(), writer.tables.try_borrow())
        else {
            return false;
        };
        stamp.base.matches_writer(writer, &transaction)
            && !tables.iter().any(|table| table.dirty)
            && !transaction.has_pending_prefix(&writer.namespace)
    }

    pub fn set_durability(&mut self, durability: Durability) -> Result<()> {
        match &mut self.inner {
            WriteBackend::File(transaction) => {
                transaction.set_durability(durability).map_err(backend)
            }
            WriteBackend::Raw(_) => {
                if matches!(durability, Durability::Immediate) {
                    Ok(())
                } else {
                    Err(Error::InvalidArgument(
                        "native tables require Immediate durability",
                    ))
                }
            }
        }
    }
    pub fn open_table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<'_, K, V>,
    ) -> Result<Table<'_, 'db, K, V>> {
        match &self.inner {
            WriteBackend::File(transaction) => Ok(Table::file(
                transaction.open_table(definition).map_err(backend)?,
            )),
            WriteBackend::Raw(writer) => {
                let index = writer.open::<K, V>(definition.name())?;
                Ok(Table::raw(writer, index))
            }
        }
    }
    pub fn commit(self) -> Result<()> {
        match self.inner {
            WriteBackend::File(transaction) => (*transaction)
                .commit()
                .map_err(|error| Error::OutcomeUnknown(error.to_string())),
            WriteBackend::Raw(writer) => writer.into_staged()?.commit().map(|_| ()),
        }
    }

    /// Stage dirty table registries and return the writer without publishing its root.
    pub fn into_staged_native(self) -> Result<volume::Transaction<'db>> {
        match self.inner {
            WriteBackend::Raw(writer) => writer.into_staged(),
            WriteBackend::File(_) => {
                Err(Error::InvalidArgument("file writes have no native writer"))
            }
        }
    }

    /// Logical charges at this point plus the registry puts deferred to commit.
    /// This budget does not estimate physical COW pages or temporary allocations.
    pub fn native_commit_budget(
        &self,
    ) -> Result<(volume::budget::WriteCost, volume::budget::WriteCost)> {
        use volume::budget::WriteCost;
        let WriteBackend::Raw(writer) = &self.inner else {
            return Err(Error::InvalidArgument(
                "logical budget requires a native writer",
            ));
        };
        let transaction = writer.transaction_ref()?;
        let tables = writer
            .tables
            .try_borrow()
            .map_err(|_| Error::ResourceExhausted("native table registry is borrowed".into()))?;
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
        Ok((
            transaction.write_cost() + registries,
            transaction.limits().write_limit(),
        ))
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
    fn new(transaction: volume::Transaction<'db>, namespace: Vec<u8>) -> Self {
        Self {
            transaction: RefCell::new(transaction),
            namespace,
            tables: RefCell::new(Vec::new()),
            failed: Cell::new(false),
        }
    }

    fn into_staged(self) -> Result<volume::Transaction<'db>> {
        let mut transaction = self.transaction.into_inner();
        if self.failed.get() {
            transaction.abort()?;
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        for state in self.tables.into_inner() {
            if state.dirty {
                transaction.put(&state.registry_key, &state.registry.encode())?;
            }
        }
        Ok(transaction)
    }

    pub fn transaction_ref(&self) -> Result<RefMut<'_, volume::Transaction<'db>>> {
        if self.failed.get() {
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        self.transaction.try_borrow_mut().map_err(|_| {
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
        let mut transaction = self.transaction_ref()?;
        let existing = transaction.get(&registry_key)?;
        let registry = if let Some(value) = existing {
            let registry = Registry::decode(value.as_slice())?;
            registry.verify::<K, V>()?;
            registry
        } else {
            let registry = Registry::new::<K, V>()?;
            transaction.put(&registry_key, &registry.encode())?;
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
    pub fn scan(&self, cursor: &[u8], reverse: bool) -> Result<volume::Scan> {
        match self {
            Self::Read(context) => {
                if reverse {
                    context.snapshot.scan_reverse(Some(cursor), 1)
                } else {
                    context.snapshot.scan(Some(cursor), 1)
                }
            }
            Self::Write(writer) => {
                if reverse {
                    writer.transaction_ref()?.scan_reverse(Some(cursor), 1)
                } else {
                    writer.transaction_ref()?.scan(Some(cursor), 1)
                }
            }
        }
    }
    pub fn retain(&self, bytes: &[u8]) -> Result<volume::Value> {
        match self {
            Self::Read(context) => context.snapshot.retain_bytes(bytes),
            Self::Write(writer) => writer.transaction_ref()?.retain_bytes(bytes),
        }
    }
}
