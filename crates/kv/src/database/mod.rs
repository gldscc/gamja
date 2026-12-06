use crate::{Result, encoding, encoding::Registry};
use model::CachePadded;
use std::{collections::HashMap, sync::Arc};

pub(crate) const WRITE_SHARDS: usize = 64;

pub(crate) struct CachedTable {
    pub(crate) registry_key: Arc<Vec<u8>>,
    pub(crate) prefix: Arc<Vec<u8>>,
    pub(crate) schema: Registry,
    pub(crate) verified_cow_gen: u64,
}

pub struct Database {
    pub(crate) store: Arc<volume::Store>,
    pub(crate) namespace: Vec<u8>,
    // Deliberate fail-closed panic fences for exclusive CoW vs sharded WAL serialization.
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed std::sync lock fence for exclusive CoW.
    pub(crate) exclusive_lock: Arc<std::sync::RwLock<()>>,
    #[allow(clippy::disallowed_types)] // Per-shard write locks inside fail-closed WAL fence.
    pub(crate) write_shards: Arc<[CachePadded<std::sync::Mutex<()>>; WRITE_SHARDS]>,
    #[allow(clippy::disallowed_types)] // Serializes registry metadata table commits fail-closed.
    pub(crate) registry_commit_lock: Arc<std::sync::Mutex<()>>,
    #[allow(clippy::disallowed_types)]
    // Bounded cache of verified table schemas keyed by table name.
    pub(crate) table_schemas: Arc<std::sync::RwLock<HashMap<String, CachedTable>>>,
}

impl Database {
    /// Byte prefix shared by the table registry and all rows of a native namespace.
    pub fn native_namespace_prefix(namespace: &[u8]) -> Result<Vec<u8>> {
        crate::encoding::namespace(namespace)
    }

    pub fn raw_store(&self) -> Arc<volume::Store> {
        self.store.clone()
    }

    pub fn raw(store: Arc<volume::Store>, namespace: &[u8]) -> Result<Self> {
        Ok(Self {
            store,
            namespace: encoding::namespace(namespace)?,
            // Deliberate fail-closed panic fences matching `Database` write serialization.
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed std::sync lock fence for exclusive CoW.
            exclusive_lock: Arc::new(std::sync::RwLock::new(())),
            #[allow(clippy::disallowed_types)] // Per-shard write locks inside fail-closed WAL fence.
            write_shards: Arc::new(std::array::from_fn(|_| {
                CachePadded::new(std::sync::Mutex::new(()))
            })),
            #[allow(clippy::disallowed_types)] // Serializes registry metadata table commits fail-closed.
            registry_commit_lock: Arc::new(std::sync::Mutex::new(())),
            #[allow(clippy::disallowed_types)] // Bounded cache of verified table schemas keyed by table name.
            table_schemas: Arc::new(std::sync::RwLock::new(HashMap::new())),
        })
    }
}
