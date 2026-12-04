//! Sharded bounded CLOCK (`RwLock<ClockCache>`) directory/schema cache (`CachePadded`)
//! and wait-free `ArcSwap` client cache.

use super::TableClient;
use arc_swap::ArcSwap;
use contracts::table::{PartitionDirectorySnapshot, PartitionId, ReplicaGroupId, TableId};
use model::{CachePadded, Result, cache::ClockCache};
use parking_lot::{Mutex, RwLock};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

/// Default bounded capacity for on-demand table directories and schemas.
pub const DEFAULT_LRU_CAP: usize = 4096;

const TABLE_CACHE_SHARDS: usize = 16;

/// Custom callback for refreshing a table's [`PartitionDirectorySnapshot`] on cache miss or
/// split-fence rejection ([`contracts::table::is_partition_moved_error`]).
pub type DirectoryFetcher = dyn Fn(TableId) -> Result<PartitionDirectorySnapshot> + Send + Sync;

type CachedClientsByAddr = BTreeMap<SocketAddr, (u64, Arc<TableClient>)>;

pub(super) struct ShardedBoundedLru<V> {
    total_capacity: usize,
    shards: [CachePadded<RwLock<ClockCache<TableId, V>>>; TABLE_CACHE_SHARDS],
}

impl<V> ShardedBoundedLru<V> {
    pub(super) fn new(total_capacity: usize) -> Self {
        let total_capacity = total_capacity.max(1);
        let shards = if total_capacity < TABLE_CACHE_SHARDS {
            std::array::from_fn(|idx| {
                let cap = if idx == 0 { total_capacity } else { 1 };
                CachePadded::new(RwLock::new(ClockCache::new(cap)))
            })
        } else {
            let base = total_capacity / TABLE_CACHE_SHARDS;
            let rem = total_capacity % TABLE_CACHE_SHARDS;
            std::array::from_fn(|idx| {
                let cap = base + usize::from(idx < rem);
                CachePadded::new(RwLock::new(ClockCache::new(cap)))
            })
        };
        Self {
            total_capacity,
            shards,
        }
    }

    #[inline]
    fn active_shards(&self) -> usize {
        if self.total_capacity < TABLE_CACHE_SHARDS {
            1
        } else {
            TABLE_CACHE_SHARDS
        }
    }

    #[inline]
    fn shard_index(&self, table_id: TableId) -> usize {
        if self.total_capacity < TABLE_CACHE_SHARDS {
            0
        } else {
            (table_id.0 as usize) & (TABLE_CACHE_SHARDS - 1)
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.shards[..self.active_shards()]
            .iter()
            .map(|shard| shard.read().capacity())
            .sum()
    }

    pub(super) fn len(&self) -> usize {
        self.shards[..self.active_shards()]
            .iter()
            .map(|shard| shard.read().len())
            .sum()
    }

    pub(super) fn get_cloned(&self, table_id: TableId) -> Option<V>
    where
        V: Clone,
    {
        self.shards[self.shard_index(table_id)]
            .read()
            .get(&table_id)
            .cloned()
    }

    pub(super) fn insert(&self, table_id: TableId, value: V) {
        self.shards[self.shard_index(table_id)]
            .write()
            .insert(table_id, value);
    }

    pub(super) fn remove(&self, table_id: TableId) {
        self.shards[self.shard_index(table_id)]
            .write()
            .remove(&table_id);
    }
}

pub(super) struct PartitionOwnerCache {
    owners: RwLock<ClockCache<PartitionId, (TableId, ReplicaGroupId)>>,
}

impl PartitionOwnerCache {
    pub(super) fn new(directory_capacity: usize) -> Self {
        let cap = directory_capacity
            .saturating_mul(4)
            .clamp(64, DEFAULT_LRU_CAP * 4);
        Self {
            owners: RwLock::new(ClockCache::new(cap)),
        }
    }

    pub(super) fn record_directory(&self, dir: &PartitionDirectorySnapshot) {
        let mut guard = self.owners.write();
        for part in &dir.partitions {
            guard.insert(part.id, (dir.table_id, part.group_id));
        }
    }

    pub(super) fn get(&self, pid: PartitionId) -> Option<(TableId, ReplicaGroupId)> {
        self.owners.read().get(&pid).copied()
    }
}

pub(super) struct ClientCache {
    pub(super) map: ArcSwap<CachedClientsByAddr>,
    write_lock: Mutex<()>,
}

impl ClientCache {
    pub(super) fn new() -> Self {
        Self {
            map: ArcSwap::from_pointee(BTreeMap::new()),
            write_lock: Mutex::new(()),
        }
    }

    pub(super) fn get_or_insert(
        &self,
        addr: SocketAddr,
        generation: u64,
        build: impl FnOnce() -> Result<TableClient>,
    ) -> Result<Arc<TableClient>> {
        if let Some((cached_gen, client)) = self.map.load().get(&addr)
            && *cached_gen == generation
        {
            return Ok(Arc::clone(client));
        }
        let client = Arc::new(build()?);
        let _write = self.write_lock.lock();
        let current = self.map.load();
        if let Some((cached_gen, existing)) = current.get(&addr)
            && *cached_gen >= generation
        {
            return Ok(Arc::clone(existing));
        }
        let mut next = (**current).clone();
        next.insert(addr, (generation, Arc::clone(&client)));
        self.map.store(Arc::new(next));
        Ok(client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharded_bounded_lru_distributes_across_16_shards_and_enforces_total_cap() {
        let cache = ShardedBoundedLru::new(32);
        assert_eq!(cache.capacity(), 32);

        for id in 0..16u64 {
            cache.insert(TableId(id), id * 10);
        }
        assert_eq!(cache.len(), 16);
        for shard in &cache.shards {
            assert_eq!(shard.read().len(), 1);
        }

        // Insert 32 more entries (2 per shard), evicting the initial 16 entries.
        for id in 16..48u64 {
            cache.insert(TableId(id), id * 10);
        }
        assert_eq!(cache.len(), 32);
        for id in 0..16u64 {
            assert!(cache.get_cloned(TableId(id)).is_none());
        }
        for id in 16..48u64 {
            assert_eq!(cache.get_cloned(TableId(id)), Some(id * 10));
        }
    }
}
