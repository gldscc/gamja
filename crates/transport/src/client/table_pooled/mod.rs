//! Partition-aware hot-swapping [`PooledTableClient`] backed by [`AgentPool`] with
//! bounded O(1) on-demand LRU `PartitionDirectorySnapshot` + `TableSchema` caching and
//! transparent 1-hop split-fence (`PARTITION_OUT_OF_SPLIT_RANGE`) retry.

mod cache;
mod fanout;
#[cfg(test)]
mod fanout_tests;
mod ports;
#[cfg(test)]
mod tests;

pub use self::cache::{DEFAULT_LRU_CAP, DirectoryFetcher};

use self::cache::{ClientCache, PartitionOwnerCache, ShardedBoundedLru};
use super::{AgentPool, TableClient};
use crate::{
    bootstrap::agents_to_endpoints_with_groups,
    control::{ControllerClient, DescribeTableRequest, TableDirectoryRequest},
};
use contracts::{
    controller::DiscoverRequest,
    table::{
        Item, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId, PartitionRange,
        TableId, TableSchema, is_partition_moved_error,
    },
};
use model::{Error, Result};
use std::{net::SocketAddr, sync::Arc};

/// Live hot-swapping, partition-routed [`contracts::table::TablePort`] +
/// [`contracts::table::VectorSearchPort`] + [`contracts::table::StreamConsumerPort`] +
/// [`PartitionDirectoryPort`] + [`crate::TableSplitPort`] backed by
/// an explicit O(1) bounded on-demand LRU cache.
#[derive(Clone)]
pub struct PooledTableClient {
    pool: AgentPool,
    controller: Option<ControllerClient>,
    directory_fetcher: Option<Arc<DirectoryFetcher>>,
    directories: Arc<ShardedBoundedLru<Arc<PartitionDirectorySnapshot>>>,
    schemas: Arc<ShardedBoundedLru<Arc<TableSchema>>>,
    partition_owners: Arc<PartitionOwnerCache>,
    clients: Arc<ClientCache>,
}

impl PooledTableClient {
    pub(crate) fn new(pool: AgentPool, controller: Option<ControllerClient>) -> Self {
        Self::with_capacity(pool, controller, DEFAULT_LRU_CAP)
    }

    pub fn with_capacity(
        pool: AgentPool,
        controller: Option<ControllerClient>,
        lru_capacity: usize,
    ) -> Self {
        let cap = lru_capacity.max(1);
        Self {
            pool,
            controller,
            directory_fetcher: None,
            directories: Arc::new(ShardedBoundedLru::new(cap)),
            schemas: Arc::new(ShardedBoundedLru::new(cap)),
            partition_owners: Arc::new(PartitionOwnerCache::new(cap)),
            clients: Arc::new(ClientCache::new()),
        }
    }

    pub fn with_cache_capacity(mut self, lru_capacity: usize) -> Self {
        let cap = lru_capacity.max(1);
        self.directories = Arc::new(ShardedBoundedLru::new(cap));
        self.schemas = Arc::new(ShardedBoundedLru::new(cap));
        self.partition_owners = Arc::new(PartitionOwnerCache::new(cap));
        self
    }

    pub fn with_controller(mut self, controller: ControllerClient) -> Self {
        self.controller = Some(controller);
        self
    }

    pub fn with_directory_fetcher(mut self, fetcher: Arc<DirectoryFetcher>) -> Self {
        self.directory_fetcher = Some(fetcher);
        self
    }

    pub fn cache_capacity(&self) -> usize {
        self.directories.capacity()
    }

    pub fn directory_cache_len(&self) -> usize {
        self.directories.len()
    }

    pub fn schema_cache_len(&self) -> usize {
        self.schemas.len()
    }

    pub fn cached_directory(&self, table_id: TableId) -> Option<Arc<PartitionDirectorySnapshot>> {
        self.directories.get_cloned(table_id)
    }

    pub fn cached_schema(&self, table_id: TableId) -> Option<Arc<TableSchema>> {
        self.schemas.get_cloned(table_id)
    }

    pub fn put_cached_directory(&self, directory: PartitionDirectorySnapshot) -> Result<()> {
        directory.validate()?;
        self.partition_owners.record_directory(&directory);
        self.directories
            .insert(directory.table_id, Arc::new(directory));
        Ok(())
    }

    pub fn put_cached_schema(&self, schema: TableSchema) -> Result<()> {
        schema.validate()?;
        self.schemas.insert(schema.id, Arc::new(schema));
        Ok(())
    }

    pub fn invalidate_directory(&self, table_id: TableId) {
        self.directories.remove(table_id);
    }

    pub fn invalidate_table(&self, table_id: TableId) {
        self.directories.remove(table_id);
        self.schemas.remove(table_id);
    }

    /// Refresh ONLY `table_id`'s cached [`PartitionDirectorySnapshot`] on demand from the
    /// fetcher, controller, or peer, replacing its LRU entry in O(1).
    pub fn refresh_directory(&self, table_id: TableId) -> Result<Arc<PartitionDirectorySnapshot>> {
        table_id.validate()?;
        self.invalidate_directory(table_id);
        let fresh = if let Some(fetcher) = &self.directory_fetcher {
            fetcher(table_id)?
        } else if let Some(ctrl) = &self.controller {
            if let Ok(reply) = ctrl.discover(&DiscoverRequest {
                since_revision: 0,
                wait_timeout_ms: 0,
            }) {
                let eps = agents_to_endpoints_with_groups(&reply.agents, &reply.replica_groups);
                if !eps.is_empty() {
                    let _ = self
                        .pool
                        .replace_topology(reply.revision, eps, &reply.replica_groups);
                }
            }
            ctrl.table_directory(&TableDirectoryRequest::by_id(table_id))?
        } else {
            self.primary_client()?.get_directory(table_id)?
        };
        fresh.validate()?;
        self.partition_owners.record_directory(&fresh);
        let arc = Arc::new(fresh);
        self.directories.insert(table_id, Arc::clone(&arc));
        Ok(arc)
    }

    pub(super) fn directory_for(
        &self,
        table_id: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>> {
        if let Some(cached) = self.cached_directory(table_id) {
            return Ok(cached);
        }
        self.refresh_directory(table_id)
    }

    pub(super) fn schema_for(&self, table_id: TableId) -> Result<Arc<TableSchema>> {
        if let Some(cached) = self.cached_schema(table_id) {
            return Ok(cached);
        }
        let fetched = if let Some(ctrl) = &self.controller {
            let desc = ctrl.describe_table(&DescribeTableRequest::by_id(table_id))?;
            let _ = self.put_cached_directory(desc.directory);
            desc.schema
        } else {
            self.primary_client()?.get_table_schema(table_id)?
        };
        let arc = Arc::new(fetched);
        self.schemas.insert(table_id, Arc::clone(&arc));
        Ok(arc)
    }

    pub(super) fn partition_key_for_item(&self, table_id: TableId, item: &Item) -> Result<Vec<u8>> {
        let schema = self.schema_for(table_id)?;
        let val = item
            .get(&schema.key_schema.partition_key.name)
            .ok_or(Error::InvalidArgument("item missing partition key".into()))?;
        let scalar = val.as_key_scalar(schema.key_schema.partition_key.kind)?;
        scalar.encode_order_key()
    }

    pub(super) fn primary_client(&self) -> Result<Arc<TableClient>> {
        let ep = self.pool.primary_endpoint()?;
        self.client_at(ep.address)
    }

    fn client_at(&self, addr: SocketAddr) -> Result<Arc<TableClient>> {
        let generation = self.pool.generation();
        self.clients
            .get_or_insert(addr, generation, || self.pool.table_client_at(addr))
    }

    pub(super) fn client_for_range(&self, range: &PartitionRange) -> Result<Arc<TableClient>> {
        let ep = self.pool.group_endpoint(range.group_id)?;
        self.client_at(ep.address)
    }

    fn resolve_key_client(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<Arc<TableClient>> {
        let dir = self.directory_for(table_id)?;
        let range = dir.locate(pk_bytes)?;
        self.client_for_range(range)
    }

    fn resolve_partition_client(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> Result<Arc<TableClient>> {
        let dir = self.directory_for(table_id)?;
        let range = dir
            .partitions
            .iter()
            .find(|p| p.id == partition_id)
            .ok_or(Error::NotFound)?;
        self.client_for_range(range)
    }

    pub(super) fn execute_for_partition_id<T>(
        &self,
        partition_id: PartitionId,
        op: impl Fn(&TableClient) -> Result<T>,
    ) -> Result<T> {
        if let Some((table_id, group_id)) = self.partition_owners.get(partition_id) {
            let client = match self.resolve_partition_client(table_id, partition_id) {
                Ok(c) => c,
                Err(_) => match self.pool.group_endpoint(group_id) {
                    Ok(ep) => self.client_at(ep.address)?,
                    Err(_) => self.primary_client()?,
                },
            };
            return match op(&client) {
                Err(err) if is_partition_moved_error(&err) => {
                    self.invalidate_directory(table_id);
                    let _ = self.refresh_directory(table_id)?;
                    let refreshed = self.resolve_partition_client(table_id, partition_id)?;
                    op(&refreshed)
                }
                other => other,
            };
        }
        let client = self.primary_client()?;
        op(&client)
    }

    pub(super) fn execute_for_key<T>(
        &self,
        table_id: TableId,
        pk_bytes: &[u8],
        op: impl Fn(&TableClient) -> Result<T>,
    ) -> Result<T> {
        let client = match self.resolve_key_client(table_id, pk_bytes) {
            Ok(c) => c,
            Err(_) => self.primary_client()?,
        };
        match op(&client) {
            Err(err) if is_partition_moved_error(&err) => {
                self.invalidate_directory(table_id);
                let _ = self.refresh_directory(table_id)?;
                let refreshed = self.resolve_key_client(table_id, pk_bytes)?;
                op(&refreshed)
            }
            other => other,
        }
    }

    pub(super) fn execute_for_partition<T>(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
        op: impl Fn(&TableClient) -> Result<T>,
    ) -> Result<T> {
        let client = match self.resolve_partition_client(table_id, partition_id) {
            Ok(c) => c,
            Err(_) => self.primary_client()?,
        };
        match op(&client) {
            Err(err) if is_partition_moved_error(&err) => {
                self.invalidate_directory(table_id);
                let _ = self.refresh_directory(table_id)?;
                let refreshed = self.resolve_partition_client(table_id, partition_id)?;
                op(&refreshed)
            }
            other => other,
        }
    }

    pub(super) fn execute_primary_with_retry<T>(
        &self,
        table_id: TableId,
        op: impl Fn(&TableClient) -> Result<T>,
    ) -> Result<T> {
        let client = self.primary_client()?;
        match op(&client) {
            Err(err) if is_partition_moved_error(&err) => {
                self.invalidate_directory(table_id);
                let _ = self.refresh_directory(table_id)?;
                let refreshed = self.primary_client()?;
                op(&refreshed)
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod sharded_cache_tests {
    use super::*;
    use crate::{AgentEndpoint, AgentPoolConfig};
    use std::{net::Ipv4Addr, sync::Barrier, thread};

    #[test]
    fn pooled_table_client_arcswap_clients_cow_updates_and_concurrent_reads() -> Result<()> {
        let addr1 = SocketAddr::from((Ipv4Addr::LOCALHOST, 17001));
        let addr2 = SocketAddr::from((Ipv4Addr::LOCALHOST, 17002));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(addr1),
            AgentPoolConfig::loopback("table-pooled-arcswap-test-token-32b!"),
        )?;
        let table = pool.pooled_table();

        let initial = table.client_at(addr1)?;
        assert_eq!(table.clients.map.load().len(), 1);
        assert!(Arc::ptr_eq(&initial, &table.client_at(addr1)?));

        let barrier = Arc::new(Barrier::new(5));
        thread::scope(|scope| {
            for _ in 0..4 {
                let table_c = table.clone();
                let addr = addr1;
                let b = Arc::clone(&barrier);
                scope.spawn(move || {
                    b.wait();
                    for _ in 0..64 {
                        let c = table_c.client_at(addr).unwrap();
                        assert!(Arc::strong_count(&c) >= 1);
                    }
                });
            }
            barrier.wait();
            pool.replace_endpoints(1, vec![AgentEndpoint::direct(addr2)])
                .unwrap();
        });

        let rotated = table.client_at(addr1)?;
        assert!(!Arc::ptr_eq(&initial, &rotated));
        assert!(Arc::ptr_eq(&rotated, &table.client_at(addr1)?));
        Ok(())
    }
}
