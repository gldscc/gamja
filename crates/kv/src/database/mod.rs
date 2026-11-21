use crate::{Error, Key, Result, TableDefinition, TableHandle, Value, backend, encoding};
use std::{path::Path, sync::Arc};
use volume::budget::WriteCost;

pub struct Database {
    pub(crate) inner: Backend,
}
pub(crate) enum Backend {
    File(redb::Database),
    Raw {
        store: Arc<volume::Store>,
        namespace: Vec<u8>,
    },
}
pub struct Builder {
    inner: redb::Builder,
}
impl Database {
    /// Byte prefix shared by the table registry and all rows of a native namespace.
    pub fn native_namespace_prefix(namespace: &[u8]) -> Result<Vec<u8>> {
        crate::encoding::namespace(namespace)
    }
    /// Budget for one lookup from a typed write transaction and its first table open.
    pub fn native_lookup_cost<K: Key + 'static, V: Value + 'static>(
        &self,
        table: TableDefinition<'_, K, V>,
        key_bytes: usize,
    ) -> Result<(WriteCost, WriteCost)> {
        let (registry, registry_value, key) = self.native_key_sizes(table, key_bytes)?;
        Ok((
            WriteCost {
                operations: 2,
                bytes: 2 * registry + registry_value,
            },
            WriteCost {
                operations: 1,
                bytes: key,
            },
        ))
    }

    /// Upper bound for one explicit lookup followed by a raw table insert.
    /// The registry allowance is charged once per table in a transaction.
    pub fn native_checked_insert_cost<K: Key + 'static, V: Value + 'static>(
        &self,
        table: TableDefinition<'_, K, V>,
        key_bytes: usize,
        value_bytes: usize,
    ) -> Result<(WriteCost, WriteCost)> {
        let (registry, registry_value, key) = self.native_key_sizes(table, key_bytes)?;
        // One registry lookup, possibly a creation write, and the final row count.
        let registry = WriteCost {
            operations: 3,
            bytes: 3 * registry + 2 * registry_value,
        };
        // The caller reads the row once, then insert reads its previous value and writes.
        let row = WriteCost {
            operations: 3,
            bytes: 3 * key + value_bytes,
        };
        Ok((registry, row))
    }

    fn native_key_sizes<K: Key + 'static, V: Value + 'static>(
        &self,
        table: TableDefinition<'_, K, V>,
        key_bytes: usize,
    ) -> Result<(usize, usize, usize)> {
        let Backend::Raw { namespace, .. } = &self.inner else {
            return Err(Error::InvalidArgument(
                "write cost requires a native database",
            ));
        };
        let name = table.name();
        let registry = encoding::table_prefix(namespace, name, true)?.len();
        let registry_value = encoding::Registry::new::<K, V>()?.encode().len();
        let key = encoding::table_prefix(namespace, name, false)?.len() + key_bytes;
        Ok((registry, registry_value, key))
    }

    pub fn is_native(&self) -> bool {
        matches!(self.inner, Backend::Raw { .. })
    }
    pub fn raw_store(&self) -> Option<Arc<volume::Store>> {
        match &self.inner {
            Backend::Raw { store, .. } => Some(store.clone()),
            Backend::File(_) => None,
        }
    }
    pub fn builder() -> Builder {
        Builder {
            inner: redb::Database::builder(),
        }
    }
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        Self::builder().create(path)
    }
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::builder().open(path)
    }
    pub fn raw(store: Arc<volume::Store>, namespace: &[u8]) -> Result<Self> {
        Ok(Self {
            inner: Backend::Raw {
                store,
                namespace: encoding::namespace(namespace)?,
            },
        })
    }
}
impl Builder {
    pub fn set_cache_size(&mut self, bytes: usize) -> &mut Self {
        self.inner.set_cache_size(bytes);
        self
    }
    pub fn create(&self, path: impl AsRef<Path>) -> Result<Database> {
        Ok(Database {
            inner: Backend::File(self.inner.create(path).map_err(backend)?),
        })
    }
    pub fn open(&self, path: impl AsRef<Path>) -> Result<Database> {
        Ok(Database {
            inner: Backend::File(self.inner.open(path).map_err(backend)?),
        })
    }
    pub fn create_with_backend(&self, backend: impl redb::StorageBackend) -> Result<Database> {
        Ok(Database {
            inner: Backend::File(
                self.inner
                    .create_with_backend(backend)
                    .map_err(crate::backend)?,
            ),
        })
    }
}
