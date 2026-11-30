//! Partition-aware hot-swapping [`PooledTableClient`] backed by [`AgentPool`] with
//! bounded O(1) on-demand LRU `PartitionDirectorySnapshot` + `TableSchema` caching and
//! transparent 1-hop `PartitionEpochMismatch` / `PartitionMoved` retry.

mod lru;
#[cfg(test)]
mod tests;

use self::lru::BoundedLru;
use super::{AgentPool, TableClient};
use crate::{
    bootstrap::agents_to_endpoints_with_groups,
    control::{ControllerClient, DescribeTableRequest, TableDirectoryRequest},
    server::TableSplitPort,
    wire::table::is_partition_moved_error,
};
use arc_swap::ArcSwap;
use contracts::{
    controller::DiscoverRequest,
    table::{
        AbortTransactReq, AckCdcReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
        GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, Item, MultiVectorQueryReq,
        MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp,
        PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp, StreamConsumerPort,
        TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp,
        VectorSearchPort,
    },
};
use model::{CachePadded, Error, MutexExt, Result};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

/// Default bounded LRU capacity for on-demand table directories and schemas.
pub const DEFAULT_LRU_CAP: usize = 4096;

const TABLE_CACHE_SHARDS: usize = 16;

/// Custom callback for refreshing a table's [`PartitionDirectorySnapshot`] on cache miss or
/// `PartitionMoved` / `PartitionEpochMismatch`.
pub type DirectoryFetcher = dyn Fn(TableId) -> Result<PartitionDirectorySnapshot> + Send + Sync;

type CachedClientsByAddr = BTreeMap<SocketAddr, (u64, Arc<TableClient>)>;

struct ShardedBoundedLru<V> {
    total_capacity: usize,
    shards: [CachePadded<Mutex<BoundedLru<TableId, V>>>; TABLE_CACHE_SHARDS],
}

impl<V> ShardedBoundedLru<V> {
    fn new(total_capacity: usize) -> Self {
        let total_capacity = total_capacity.max(1);
        let shards = if total_capacity < TABLE_CACHE_SHARDS {
            std::array::from_fn(|idx| {
                let cap = if idx == 0 { total_capacity } else { 1 };
                CachePadded::new(Mutex::new(BoundedLru::new(cap)))
            })
        } else {
            let base = total_capacity / TABLE_CACHE_SHARDS;
            let rem = total_capacity % TABLE_CACHE_SHARDS;
            std::array::from_fn(|idx| {
                let cap = base + usize::from(idx < rem);
                CachePadded::new(Mutex::new(BoundedLru::new(cap)))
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

    fn capacity(&self) -> usize {
        self.shards[..self.active_shards()]
            .iter()
            .map(|shard| shard.lock_or_recover().capacity())
            .sum()
    }

    fn len(&self) -> usize {
        self.shards[..self.active_shards()]
            .iter()
            .map(|shard| shard.lock_or_recover().len())
            .sum()
    }

    fn get_cloned(&self, table_id: TableId) -> Option<V>
    where
        V: Clone,
    {
        self.shards[self.shard_index(table_id)]
            .lock_or_recover()
            .get(&table_id)
            .cloned()
    }

    fn insert(&self, table_id: TableId, value: V) {
        self.shards[self.shard_index(table_id)]
            .lock_or_recover()
            .insert(table_id, value);
    }

    fn remove(&self, table_id: TableId) {
        self.shards[self.shard_index(table_id)]
            .lock_or_recover()
            .remove(&table_id);
    }
}

struct ClientCache {
    map: ArcSwap<CachedClientsByAddr>,
    write_lock: Mutex<()>,
}

impl ClientCache {
    fn new() -> Self {
        Self {
            map: ArcSwap::from_pointee(BTreeMap::new()),
            write_lock: Mutex::new(()),
        }
    }
}

fn is_partition_retryable_error(error: &Error) -> bool {
    if is_partition_moved_error(error) {
        return true;
    }
    let Error::Conflict(msg) = error else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    lower.contains("partitionepochmismatch")
        || lower.contains("partition_epoch_mismatch")
        || lower.contains("partition epoch")
        || lower.contains("epoch mismatch")
        || lower.contains("split range")
}

/// Live hot-swapping, partition-routed [`TablePort`] + [`VectorSearchPort`] +
/// [`StreamConsumerPort`] + [`PartitionDirectoryPort`] + [`TableSplitPort`] backed by
/// an explicit O(1) bounded on-demand LRU cache.
#[derive(Clone)]
pub struct PooledTableClient {
    pool: AgentPool,
    controller: Option<ControllerClient>,
    directory_fetcher: Option<Arc<DirectoryFetcher>>,
    directories: Arc<ShardedBoundedLru<Arc<PartitionDirectorySnapshot>>>,
    schemas: Arc<ShardedBoundedLru<Arc<TableSchema>>>,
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
            clients: Arc::new(ClientCache::new()),
        }
    }

    pub fn with_cache_capacity(mut self, lru_capacity: usize) -> Self {
        let cap = lru_capacity.max(1);
        self.directories = Arc::new(ShardedBoundedLru::new(cap));
        self.schemas = Arc::new(ShardedBoundedLru::new(cap));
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
        let arc = Arc::new(fresh);
        self.directories.insert(table_id, Arc::clone(&arc));
        Ok(arc)
    }

    fn directory_for(&self, table_id: TableId) -> Result<Arc<PartitionDirectorySnapshot>> {
        if let Some(cached) = self.cached_directory(table_id) {
            return Ok(cached);
        }
        self.refresh_directory(table_id)
    }

    fn schema_for(&self, table_id: TableId) -> Result<Arc<TableSchema>> {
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

    fn partition_key_for_item(&self, table_id: TableId, item: &Item) -> Result<Vec<u8>> {
        let schema = self.schema_for(table_id)?;
        let val = item
            .get(&schema.key_schema.partition_key.name)
            .ok_or(Error::InvalidArgument("item missing partition key"))?;
        let scalar = val.as_key_scalar(schema.key_schema.partition_key.kind)?;
        scalar.encode_order_key()
    }

    fn primary_client(&self) -> Result<Arc<TableClient>> {
        let ep = self.pool.primary_endpoint()?;
        self.client_at(ep.address)
    }

    fn client_at(&self, addr: SocketAddr) -> Result<Arc<TableClient>> {
        let generation = self.pool.generation();
        if let Some((cached_gen, client)) = self.clients.map.load().get(&addr)
            && *cached_gen == generation
        {
            return Ok(Arc::clone(client));
        }
        let client = Arc::new(self.pool.table_client_at(addr)?);
        let _write = self.clients.write_lock.lock_or_recover();
        let current = self.clients.map.load();
        if let Some((cached_gen, existing)) = current.get(&addr)
            && *cached_gen >= generation
        {
            return Ok(Arc::clone(existing));
        }
        let mut next = (**current).clone();
        next.insert(addr, (generation, Arc::clone(&client)));
        self.clients.map.store(Arc::new(next));
        Ok(client)
    }

    fn resolve_key_client(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<Arc<TableClient>> {
        let dir = self.directory_for(table_id)?;
        let range = dir.locate(pk_bytes)?;
        let ep = self.pool.group_endpoint(range.group_id)?;
        self.client_at(ep.address)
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
        let ep = self.pool.group_endpoint(range.group_id)?;
        self.client_at(ep.address)
    }

    fn execute_for_key<T>(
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
            Err(err) if is_partition_retryable_error(&err) => {
                self.invalidate_directory(table_id);
                let _ = self.refresh_directory(table_id)?;
                let refreshed = self.resolve_key_client(table_id, pk_bytes)?;
                op(&refreshed)
            }
            other => other,
        }
    }

    fn execute_for_partition<T>(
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
            Err(err) if is_partition_retryable_error(&err) => {
                self.invalidate_directory(table_id);
                let _ = self.refresh_directory(table_id)?;
                let refreshed = self.resolve_partition_client(table_id, partition_id)?;
                op(&refreshed)
            }
            other => other,
        }
    }

    fn execute_primary_with_retry<T>(
        &self,
        table_id: TableId,
        op: impl Fn(&TableClient) -> Result<T>,
    ) -> Result<T> {
        let client = self.primary_client()?;
        match op(&client) {
            Err(err) if is_partition_retryable_error(&err) => {
                self.invalidate_directory(table_id);
                let _ = self.refresh_directory(table_id)?;
                let refreshed = self.primary_client()?;
                op(&refreshed)
            }
            other => other,
        }
    }
}

impl TablePort for PooledTableClient {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        req.validate()?;
        if let Ok(pk_bytes) = self.partition_key_for_item(req.table_id, &req.item) {
            return self.execute_for_key(req.table_id, &pk_bytes, |c| c.put_item(req));
        }
        self.execute_primary_with_retry(req.table_id, |c| c.put_item(req))
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        req.validate()?;
        let pk_bytes = req.key.encode_partition_key()?;
        self.execute_for_key(req.table_id, &pk_bytes, |c| c.get_item(req))
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        req.validate()?;
        let pk_bytes = req.key.encode_partition_key()?;
        self.execute_for_key(req.table_id, &pk_bytes, |c| c.update_item(req))
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        req.validate()?;
        let pk_bytes = req.key.encode_partition_key()?;
        self.execute_for_key(req.table_id, &pk_bytes, |c| c.delete_item(req))
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        req.validate()?;
        self.execute_primary_with_retry(req.table_id, |c| c.query(req))
    }

    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        req.validate()?;
        self.execute_primary_with_retry(req.table_id, |c| c.scan(req))
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        req.validate()?;
        self.primary_client()?.batch_get(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        req.validate()?;
        self.primary_client()?.batch_write(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        req.validate()?;
        self.primary_client()?.transact_write(req)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        req.validate()?;
        let table_id = match &req.action {
            contracts::table::TransactWriteAction::ConditionCheck { table_id, .. }
            | contracts::table::TransactWriteAction::Put { table_id, .. }
            | contracts::table::TransactWriteAction::Update { table_id, .. }
            | contracts::table::TransactWriteAction::Delete { table_id, .. } => *table_id,
        };
        self.execute_for_partition(table_id, req.partition_id, |c| c.prepare_transact_item(req))
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.primary_client()?.commit_transact(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.primary_client()?.abort_transact(req)
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.primary_client()?.table_metrics(table_id)
    }
}

impl VectorSearchPort for PooledTableClient {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        req.validate()?;
        if let Some(pk) = &req.partition_key
            && let Ok(schema) = self.schema_for(req.table_id)
            && let Ok(scalar) = pk.as_key_scalar(schema.key_schema.partition_key.kind)
            && let Ok(pk_bytes) = scalar.encode_order_key()
        {
            return self.execute_for_key(req.table_id, &pk_bytes, |c| c.vector_query(req));
        }
        self.execute_primary_with_retry(req.table_id, |c| c.vector_query(req))
    }

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        req.validate()?;
        if let Some(pid) = req.partition_id {
            return self.execute_for_partition(req.table_id, pid, |c| c.compact_vectors(req));
        }
        self.execute_primary_with_retry(req.table_id, |c| c.compact_vectors(req))
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        req.validate()?;
        self.execute_primary_with_retry(req.table_id, |c| c.hybrid_query(req))
    }

    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        req.validate()?;
        self.execute_primary_with_retry(req.table_id, |c| c.multi_vector_query(req))
    }
}

impl StreamConsumerPort for PooledTableClient {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        req.validate()?;
        self.execute_for_partition(req.table_id, req.partition_id, |c| c.poll_cdc(req))
    }

    fn ack_cdc(&self, req: &AckCdcReq) -> Result<()> {
        req.validate()?;
        self.execute_for_partition(req.table_id, req.partition_id, |c| c.ack_cdc(req))
    }
}

impl PartitionDirectoryPort for PooledTableClient {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        let schema = self.schema_for(table_id)?;
        Ok((*schema).clone())
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let schema = self.primary_client()?.get_table_schema_by_name(name)?;
        let _ = self.put_cached_schema(schema.clone());
        Ok(schema)
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        let dir = self.refresh_directory(table_id)?;
        Ok((*dir).clone())
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        let dir = self.directory_for(table_id)?;
        dir.locate(pk_bytes).cloned()
    }
}

impl TableSplitPort for PooledTableClient {
    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.execute_for_key(table_id, start_pk, |c| {
            c.find_median_split_key(table_id, start_pk, end_pk)
        })
    }

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.execute_for_key(table_id, start_pk, |c| {
            c.export_range_snapshot(table_id, start_pk, end_pk)
        })
    }

    fn import_range_snapshot(&self, bytes: &[u8]) -> Result<usize> {
        self.primary_client()?.import_range_snapshot(bytes)
    }

    fn seal_split_range(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<u64> {
        self.execute_for_key(table_id, start_pk, |c| {
            c.seal_split_range(table_id, start_pk, end_pk)
        })
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        self.primary_client()?.sync_table_schema(schema)
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        self.invalidate_table(table_id);
        self.primary_client()?.drop_table_schema(table_id)
    }
}

#[cfg(test)]
mod sharded_cache_tests {
    use super::*;
    use crate::{AgentEndpoint, AgentPoolConfig};
    use std::{net::Ipv4Addr, sync::Barrier, thread};

    #[test]
    fn sharded_bounded_lru_distributes_across_16_shards_and_enforces_total_cap() {
        let cache = ShardedBoundedLru::new(32);
        assert_eq!(cache.capacity(), 32);

        for id in 0..16u64 {
            cache.insert(TableId(id), id * 10);
        }
        assert_eq!(cache.len(), 16);
        for shard in &cache.shards {
            assert_eq!(shard.lock_or_recover().len(), 1);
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
