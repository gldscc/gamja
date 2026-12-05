use crate::{Key, Result, TableDefinition, Value, encoding};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use volume::budget::WriteCost;

pub struct Database {
    pub(crate) store: Arc<volume::Store>,
    pub(crate) namespace: Vec<u8>,
    // Deliberate fail-closed panic fence for per-Database write serialization.
    #[allow(clippy::disallowed_types)]
    pub(crate) write_lock: Arc<std::sync::Mutex<()>>,
    pub(crate) write_epoch: Arc<AtomicU64>,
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
        let name = table.name();
        let registry = encoding::table_prefix(&self.namespace, name, true)?.len();
        let registry_value = encoding::Registry::new::<K, V>()?.encode()?.len();
        let key = encoding::table_prefix(&self.namespace, name, false)?.len() + key_bytes;
        Ok((registry, registry_value, key))
    }

    pub fn raw_store(&self) -> Arc<volume::Store> {
        self.store.clone()
    }

    /// Monotonic count of committed write transactions on this `Database`.
    pub fn write_epoch(&self) -> u64 {
        self.write_epoch.load(Ordering::Acquire)
    }

    pub fn raw(store: Arc<volume::Store>, namespace: &[u8]) -> Result<Self> {
        Ok(Self {
            store,
            namespace: encoding::namespace(namespace)?,
            // Deliberate fail-closed panic fence for per-Database write serialization.
            #[allow(clippy::disallowed_types)]
            write_lock: Arc::new(std::sync::Mutex::new(())),
            write_epoch: Arc::new(AtomicU64::new(0)),
        })
    }
}
