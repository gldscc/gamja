use crate::{Result, encoding};
use model::{CachePadded, cache::ShardedCache};
use std::sync::Arc;

pub(crate) const WRITE_SHARDS: usize = 64;
/// Bound on distinct table names whose derived key paths stay resident per `Database`.
pub(crate) const TABLE_PATH_CACHE_CAPACITY: usize = 1024;

/// Pure key derivation for one table name; never proof that the table exists in any view.
/// Existence, codec types and corruption are always verified against the caller's own
/// immutable read view (or writer), which covers both CoW generation and WAL overlay state.
pub(crate) struct TablePaths {
    pub(crate) registry_key: Arc<Vec<u8>>,
    pub(crate) prefix: Arc<Vec<u8>>,
    pub(crate) delta_prefix: Arc<Vec<u8>>,
}

pub(crate) type TablePathCache = Arc<ShardedCache<String, Arc<TablePaths>>>;

impl TablePaths {
    fn derive(namespace: &[u8], name: &str) -> Result<Self> {
        Ok(Self {
            registry_key: Arc::new(encoding::table_prefix(namespace, name, true)?),
            prefix: Arc::new(encoding::table_prefix(namespace, name, false)?),
            delta_prefix: Arc::new(encoding::table_delta_prefix(namespace, name)?),
        })
    }

    /// Canonical resolver for table key paths, memoized in the bounded per-owner cache.
    pub(crate) fn resolve(
        cache: Option<&TablePathCache>,
        namespace: &[u8],
        name: &str,
    ) -> Result<Arc<TablePaths>> {
        match cache {
            Some(cache) => {
                cache.get_or_try_insert_with(name, || Self::derive(namespace, name).map(Arc::new))
            }
            None => Self::derive(namespace, name).map(Arc::new),
        }
    }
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
    pub(crate) table_paths: TablePathCache,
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
            table_paths: Arc::new(ShardedCache::new(TABLE_PATH_CACHE_CAPACITY)),
        })
    }
}

#[cfg(test)]
mod tests;
