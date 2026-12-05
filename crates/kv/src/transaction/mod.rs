use crate::{
    Database, Error, Key, Result, TableDefinition, Value,
    encoding::{self, Registry},
    table::{ReadOnlyTable, Table},
};
use std::{
    cell::{Cell, RefCell, RefMut},
    sync::Arc,
};

pub struct ReadTransaction {
    context: Arc<ReadContext>,
}

pub(crate) struct ReadContext {
    pub snapshot: volume::Snapshot,
    pub namespace: Vec<u8>,
}

/// The base of a typed native read and the memory charged for its retained result.
pub struct NativeReadStamp<'db> {
    database: &'db Database,
    generation: u64,
    root: Option<volume::Address>,
    _memory: volume::budget::MemoryLease,
}

pub struct WriteTransaction<'db> {
    writer: Box<RawWriter<'db>>,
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
            context: Arc::new(ReadContext {
                snapshot,
                namespace: encoding::namespace(namespace)?,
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
            _memory: read.context.snapshot.reserve_memory(retained_bytes).ok()?,
        })
    }

    pub fn begin_read(&self) -> Result<ReadTransaction> {
        Ok(ReadTransaction {
            context: Arc::new(ReadContext {
                snapshot: self.store.snapshot()?,
                namespace: self.namespace.clone(),
            }),
        })
    }

    pub fn begin_write(&self) -> Result<WriteTransaction<'_>> {
        Ok(WriteTransaction {
            writer: Box::new(RawWriter::new(
                self.store
                    .begin_write_wait(std::time::Duration::from_secs(2))?,
                self.namespace.clone(),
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
            writer: Box::new(RawWriter::new(tx, self.namespace.clone())),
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
        let mut transaction = self.writer.transaction_ref()?;
        let mut callback = CallbackGuard {
            failed: &self.writer.failed,
            armed: true,
        };
        let result = operation(&mut transaction);
        callback.armed = result.is_err();
        result
    }

    /// Reuse a prepared read only while this namespace still sees that immutable base.
    pub fn can_reuse_native_read(&self, stamp: &NativeReadStamp<'_>) -> bool {
        let (Ok(transaction), Ok(tables)) = (
            self.writer.transaction.try_borrow(),
            self.writer.tables.try_borrow(),
        ) else {
            return false;
        };
        self.writer.namespace == stamp.database.namespace
            && transaction.belongs_to(&stamp.database.store)
            && transaction.generation() == stamp.generation
            && transaction.root() == stamp.root
            && !tables.iter().any(|table| table.dirty)
            && !transaction.has_pending_prefix(&stamp.database.namespace)
    }

    pub fn open_table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<'_, K, V>,
    ) -> Result<Table<'_, 'db, K, V>> {
        let index = self.writer.open::<K, V>(definition.name())?;
        Ok(Table::raw(&self.writer, index))
    }

    pub fn commit(self) -> Result<()> {
        self.writer.into_staged()?.commit().map(|_| ())
    }

    /// Stage dirty table registries and return the writer without publishing its root.
    pub fn into_staged_native(self) -> Result<volume::Transaction<'db>> {
        self.writer.into_staged()
    }

    /// Logical charges at this point plus the registry puts deferred to commit.
    /// This budget does not estimate physical COW pages or temporary allocations.
    pub fn native_commit_budget(
        &self,
    ) -> Result<(volume::budget::WriteCost, volume::budget::WriteCost)> {
        use volume::budget::WriteCost;
        let transaction = self.writer.transaction_ref()?;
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
                let encoded = state.registry.encode()?;
                transaction.put(&state.registry_key, &encoded)?;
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
            let encoded = registry.encode()?;
            transaction.put(&registry_key, &encoded)?;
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

    pub fn scan(&self, cursor: &[u8], reverse: bool, limit: usize) -> Result<volume::Scan> {
        #[cfg(test)]
        SOURCE_SCAN_CALLS.with(|calls| calls.set(calls.get() + 1));
        match self {
            Self::Read(context) => {
                if reverse {
                    context.snapshot.scan_reverse(Some(cursor), limit)
                } else {
                    context.snapshot.scan(Some(cursor), limit)
                }
            }
            Self::Write(writer) => {
                if reverse {
                    writer.transaction_ref()?.scan_reverse(Some(cursor), limit)
                } else {
                    writer.transaction_ref()?.scan(Some(cursor), limit)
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
