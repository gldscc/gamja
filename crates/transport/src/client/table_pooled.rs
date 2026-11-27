//! Partition-aware hot-swapping [`PooledTableClient`] backed by [`AgentPool`] with
//! bounded O(1) on-demand LRU `PartitionDirectorySnapshot` + `TableSchema` caching and
//! transparent 1-hop `PartitionEpochMismatch` / `PartitionMoved` retry.

use super::{AgentPool, TableClient};
use crate::{
    bootstrap::agents_to_endpoints_with_groups,
    control::{ControllerClient, DescribeTableRequest, TableDirectoryRequest},
    server::TableSplitPort,
    wire::table::is_partition_moved_error,
};
use contracts::{
    controller::DiscoverRequest,
    table::{
        AbortTransactReq, AckCdcReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
        GetItemReq, GetItemResp, Item, PartitionDirectoryPort, PartitionDirectorySnapshot,
        PartitionId, PartitionRange, PollCdcReq, PollCdcResp, PrepareTransactReq,
        PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp,
        StreamConsumerPort, TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq,
        VectorQueryResp, VectorSearchPort,
    },
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, HashMap},
    hash::Hash,
    net::SocketAddr,
    sync::{Arc, Mutex, RwLock},
};

/// Default bounded LRU capacity for on-demand table directories and schemas.
pub const DEFAULT_LRU_CAP: usize = 4096;

/// Custom callback for refreshing a table's [`PartitionDirectorySnapshot`] on cache miss or
/// `PartitionMoved` / `PartitionEpochMismatch`.
pub type DirectoryFetcher = dyn Fn(TableId) -> Result<PartitionDirectorySnapshot> + Send + Sync;

type CachedClientsByAddr = BTreeMap<SocketAddr, (u64, Arc<TableClient>)>;

struct LruNode<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Pure safe O(1) bounded LRU cache backed by an index-linked free-list slab and `HashMap`.
struct BoundedLru<K, V> {
    capacity: usize,
    index: HashMap<K, usize>,
    nodes: Vec<Option<LruNode<K, V>>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<K: Eq + Hash + Clone, V> BoundedLru<K, V> {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            index: HashMap::with_capacity(cap.min(256)),
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }

    fn capacity(&self) -> usize {
        self.capacity
    }

    fn len(&self) -> usize {
        self.index.len()
    }

    fn get(&mut self, key: &K) -> Option<&V> {
        let idx = *self.index.get(key)?;
        self.move_to_front(idx);
        self.nodes[idx].as_ref().map(|n| &n.value)
    }

    fn insert(&mut self, key: K, value: V) {
        if let Some(&idx) = self.index.get(&key) {
            if let Some(node) = self.nodes[idx].as_mut() {
                node.value = value;
            }
            self.move_to_front(idx);
            return;
        }
        if self.index.len() >= self.capacity {
            self.evict_lru();
        }
        let idx = if let Some(slot) = self.free.pop() {
            slot
        } else {
            self.nodes.push(None);
            self.nodes.len() - 1
        };
        self.nodes[idx] = Some(LruNode {
            key: key.clone(),
            value,
            prev: None,
            next: self.head,
        });
        if let Some(old_head) = self.head {
            if let Some(node) = self.nodes[old_head].as_mut() {
                node.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
        self.index.insert(key, idx);
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.index.remove(key)?;
        self.unlink(idx);
        let node = self.nodes[idx].take();
        self.free.push(idx);
        node.map(|n| n.value)
    }

    fn evict_lru(&mut self) {
        let Some(tail_idx) = self.tail else {
            return;
        };
        self.unlink(tail_idx);
        if let Some(node) = self.nodes[tail_idx].take() {
            self.index.remove(&node.key);
        }
        self.free.push(tail_idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        if let Some(node) = self.nodes[idx].as_mut() {
            node.prev = None;
            node.next = self.head;
        }
        if let Some(old_head) = self.head {
            if let Some(node) = self.nodes[old_head].as_mut() {
                node.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn unlink(&mut self, idx: usize) {
        let (prev, next) = match self.nodes[idx].as_ref() {
            Some(node) => (node.prev, node.next),
            None => return,
        };
        match prev {
            Some(p) => {
                if let Some(p_node) = self.nodes[p].as_mut() {
                    p_node.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(n) => {
                if let Some(n_node) = self.nodes[n].as_mut() {
                    n_node.prev = prev;
                }
            }
            None => self.tail = prev,
        }
        if let Some(node) = self.nodes[idx].as_mut() {
            node.prev = None;
            node.next = None;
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
    directories: Arc<Mutex<BoundedLru<TableId, Arc<PartitionDirectorySnapshot>>>>,
    schemas: Arc<Mutex<BoundedLru<TableId, Arc<TableSchema>>>>,
    clients: Arc<RwLock<CachedClientsByAddr>>,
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
            directories: Arc::new(Mutex::new(BoundedLru::new(cap))),
            schemas: Arc::new(Mutex::new(BoundedLru::new(cap))),
            clients: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub fn with_cache_capacity(mut self, lru_capacity: usize) -> Self {
        let cap = lru_capacity.max(1);
        self.directories = Arc::new(Mutex::new(BoundedLru::new(cap)));
        self.schemas = Arc::new(Mutex::new(BoundedLru::new(cap)));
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
        self.directories.lock().map_or(0, |guard| guard.capacity())
    }

    pub fn directory_cache_len(&self) -> usize {
        self.directories.lock().map_or(0, |guard| guard.len())
    }

    pub fn schema_cache_len(&self) -> usize {
        self.schemas.lock().map_or(0, |guard| guard.len())
    }

    pub fn cached_directory(&self, table_id: TableId) -> Option<Arc<PartitionDirectorySnapshot>> {
        self.directories
            .lock()
            .ok()
            .and_then(|mut map| map.get(&table_id).cloned())
    }

    pub fn cached_schema(&self, table_id: TableId) -> Option<Arc<TableSchema>> {
        self.schemas
            .lock()
            .ok()
            .and_then(|mut map| map.get(&table_id).cloned())
    }

    pub fn put_cached_directory(&self, directory: PartitionDirectorySnapshot) -> Result<()> {
        directory.validate()?;
        let mut guard = self
            .directories
            .lock()
            .map_err(|_| Error::ResourceExhausted("directory cache lock poisoned".into()))?;
        guard.insert(directory.table_id, Arc::new(directory));
        Ok(())
    }

    pub fn put_cached_schema(&self, schema: TableSchema) -> Result<()> {
        schema.validate()?;
        let mut guard = self
            .schemas
            .lock()
            .map_err(|_| Error::ResourceExhausted("schema cache lock poisoned".into()))?;
        guard.insert(schema.id, Arc::new(schema));
        Ok(())
    }

    pub fn invalidate_directory(&self, table_id: TableId) {
        if let Ok(mut guard) = self.directories.lock() {
            guard.remove(&table_id);
        }
    }

    pub fn invalidate_table(&self, table_id: TableId) {
        if let Ok(mut guard) = self.directories.lock() {
            guard.remove(&table_id);
        }
        if let Ok(mut guard) = self.schemas.lock() {
            guard.remove(&table_id);
        }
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
        let mut guard = self
            .directories
            .lock()
            .map_err(|_| Error::ResourceExhausted("directory cache lock poisoned".into()))?;
        guard.insert(table_id, arc.clone());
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
        if let Ok(mut guard) = self.schemas.lock() {
            guard.insert(table_id, arc.clone());
        }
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
        if let Ok(guard) = self.clients.read()
            && let Some((cached_gen, client)) = guard.get(&addr)
            && *cached_gen == generation
        {
            return Ok(client.clone());
        }
        let client = Arc::new(self.pool.table_client_at(addr)?);
        if let Ok(mut guard) = self.clients.write() {
            guard.insert(addr, (generation, client.clone()));
        }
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
mod tests {
    use super::*;
    use crate::{
        AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
        start_multiplex,
    };
    use contracts::{
        replication::ReplicaGroupId,
        table::{
            AttributeType, AttributeValue, KeyAttribute, KeyScalar, KeySchema,
            ProvisionedThroughput, ReturnValues, TableKey,
        },
    };
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    };

    const TEST_TOKEN: &str = "table-pooled-lru-test-token-32bytes!";

    fn sample_dir(table_id: u64, epoch: u64, group_id: u8) -> PartitionDirectorySnapshot {
        PartitionDirectorySnapshot {
            table_id: TableId(table_id),
            epoch,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id: TableId(table_id),
                start_key: Vec::new(),
                end_key: None,
                group_id: ReplicaGroupId([group_id; 16]),
                epoch,
            }],
        }
    }

    fn sample_schema(table_id: u64) -> TableSchema {
        TableSchema {
            id: TableId(table_id),
            name: format!("tbl_{table_id}"),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput {
                read_capacity_units: 10,
                write_capacity_units: 10,
            },
            created_at_ms: 1_700_000_000_000,
        }
    }

    struct MockPartitionPort {
        epoch: AtomicU64,
        calls: AtomicUsize,
        schema_calls: AtomicUsize,
    }

    impl MockPartitionPort {
        fn new(epoch: u64) -> Self {
            Self {
                epoch: AtomicU64::new(epoch),
                calls: AtomicUsize::new(0),
                schema_calls: AtomicUsize::new(0),
            }
        }
    }

    impl TablePort for MockPartitionPort {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.epoch.load(Ordering::Acquire) == 1 {
                return Err(Error::Conflict(format!(
                    "PartitionEpochMismatch for table {}",
                    req.table_id
                )));
            }
            Ok(PutItemResp { attributes: None })
        }

        fn get_item(&self, _req: &GetItemReq) -> Result<GetItemResp> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(GetItemResp {
                item: Some(BTreeMap::from([(
                    "pk".to_owned(),
                    AttributeValue::S("k1".into()),
                )])),
            })
        }

        fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
            Err(Error::NotFound)
        }
        fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
            Err(Error::NotFound)
        }
        fn query(&self, _: &QueryReq) -> Result<QueryResp> {
            Err(Error::NotFound)
        }
        fn scan(&self, _: &ScanReq) -> Result<ScanResp> {
            Err(Error::NotFound)
        }
        fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
            Err(Error::NotFound)
        }
        fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
            Err(Error::NotFound)
        }
        fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
            Err(Error::NotFound)
        }
        fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            Err(Error::NotFound)
        }
        fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
            Ok(())
        }
        fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
            Ok(())
        }
        fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
            Err(Error::NotFound)
        }
    }

    impl VectorSearchPort for MockPartitionPort {
        fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
            Err(Error::NotFound)
        }
        fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
            Err(Error::NotFound)
        }
    }

    impl StreamConsumerPort for MockPartitionPort {
        fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
            Err(Error::NotFound)
        }
        fn ack_cdc(&self, _: &AckCdcReq) -> Result<()> {
            Ok(())
        }
    }

    impl PartitionDirectoryPort for MockPartitionPort {
        fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
            self.schema_calls.fetch_add(1, Ordering::Relaxed);
            Ok(sample_schema(table_id.0))
        }

        fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
            let mut s = sample_schema(1);
            s.name = name.as_str().to_owned();
            Ok(s)
        }

        fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
            Ok(sample_dir(
                table_id.0,
                self.epoch.load(Ordering::Acquire),
                1,
            ))
        }

        fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
            self.get_directory(table_id)?.locate(pk_bytes).cloned()
        }
    }

    #[test]
    fn bounded_lru_evicts_cold_entries_and_preserves_hot_in_o1() {
        let mut lru = BoundedLru::new(3);
        lru.insert(TableId(1), 10);
        lru.insert(TableId(2), 20);
        lru.insert(TableId(3), 30);
        assert_eq!(lru.len(), 3);

        // Touch TableId(1) so TableId(2) becomes the cold LRU victim.
        assert_eq!(lru.get(&TableId(1)), Some(&10));
        lru.insert(TableId(4), 40);

        assert_eq!(lru.len(), 3);
        assert!(lru.get(&TableId(2)).is_none());
        assert_eq!(lru.get(&TableId(1)), Some(&10));
        assert_eq!(lru.get(&TableId(3)), Some(&30));
        assert_eq!(lru.get(&TableId(4)), Some(&40));

        // Removing only TableId(3) leaves the rest intact.
        assert_eq!(lru.remove(&TableId(3)), Some(30));
        assert_eq!(lru.len(), 2);
        assert!(lru.get(&TableId(3)).is_none());
    }

    #[test]
    fn pooled_table_lru_steady_state_hits_bounded_eviction_and_epoch_mismatch_retry() -> Result<()>
    {
        let port = Arc::new(MockPartitionPort::new(1));
        let services = MultiplexServices::default().with_table(
            TableServices::from_ports(port.clone(), port.clone(), port.clone())
                .with_directory(port.clone()),
        );
        let srv = start_multiplex(ServerConfig::loopback(0, TEST_TOKEN), services)?;

        let ep = AgentEndpoint::direct(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            srv.address().port(),
        )));
        let pool = AgentPool::direct(ep, AgentPoolConfig::loopback(TEST_TOKEN))?;

        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let epoch_state = Arc::new(AtomicU64::new(1));
        let fetch_calls_cb = fetch_calls.clone();
        let epoch_cb = epoch_state.clone();
        let port_for_cb = port.clone();

        let client = pool
            .pooled_table()
            .with_cache_capacity(2)
            .with_directory_fetcher(Arc::new(move |table_id| {
                fetch_calls_cb.fetch_add(1, Ordering::Relaxed);
                let cur_epoch = epoch_cb.load(Ordering::Acquire);
                port_for_cb.epoch.store(cur_epoch, Ordering::Release);
                Ok(sample_dir(table_id.0, cur_epoch, 1))
            }));
        assert_eq!(client.cache_capacity(), 2);

        // 1. Steady-state on-demand lookups hit LRU with 0 additional fetcher RPCs.
        let pk = KeyScalar::String("k1".into()).encode_order_key()?;
        let r1 = client.route_key(TableId(10), &pk)?;
        assert_eq!(r1.epoch, 1);
        assert_eq!(fetch_calls.load(Ordering::Relaxed), 1);

        for _ in 0..8 {
            let hit = client.route_key(TableId(10), &pk)?;
            assert_eq!(hit.epoch, 1);
            let _ = client.get_item(&GetItemReq {
                table_id: TableId(10),
                key: TableKey {
                    pk: KeyScalar::String("k1".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?;
        }
        assert_eq!(fetch_calls.load(Ordering::Relaxed), 1);
        assert_eq!(client.directory_cache_len(), 1);

        // 2. Bounded eviction (`len <= cap = 2`): TableId(10) kept hot, TableId(20) evicted on TableId(30).
        client.route_key(TableId(20), &pk)?;
        assert_eq!(client.directory_cache_len(), 2);
        // Refresh recency of TableId(10) so TableId(20) is coldest.
        client.route_key(TableId(10), &pk)?;
        client.route_key(TableId(30), &pk)?;
        assert_eq!(client.directory_cache_len(), 2);
        assert!(client.cached_directory(TableId(20)).is_none());
        assert!(client.cached_directory(TableId(10)).is_some());
        assert!(client.cached_directory(TableId(30)).is_some());
        assert_eq!(fetch_calls.load(Ordering::Relaxed), 3);

        // 3. SplitPartition -> PartitionEpochMismatch invalidates ONLY TableId(10), refreshes once,
        //    and retries transparently!
        epoch_state.store(2, Ordering::Release);
        port.epoch.store(1, Ordering::Release);
        client.put_item(&PutItemReq {
            table_id: TableId(10),
            item: BTreeMap::from([("pk".to_owned(), AttributeValue::S("k1".into()))]),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        // Exactly 1 refresh RPC triggered for TableId(10), TableId(30) untouched in cache.
        assert_eq!(fetch_calls.load(Ordering::Relaxed), 4);
        assert_eq!(client.cached_directory(TableId(10)).unwrap().epoch, 2);
        assert_eq!(client.cached_directory(TableId(30)).unwrap().epoch, 1);
        assert_eq!(client.schema_cache_len(), 1);
        assert_eq!(port.schema_calls.load(Ordering::Relaxed), 1);

        srv.shutdown()?;
        Ok(())
    }
}
