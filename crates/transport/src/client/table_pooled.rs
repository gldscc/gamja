//! Partition-aware hot-swapping [`PooledTableClient`] backed by [`AgentPool`] with
//! per-table `PartitionDirectorySnapshot` caching and transparent 1-hop `PartitionMoved` retry.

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
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, RwLock},
};

/// Custom callback for refreshing a table's [`PartitionDirectorySnapshot`] on cache miss or
/// `PartitionMoved`.
pub type DirectoryFetcher = dyn Fn(TableId) -> Result<PartitionDirectorySnapshot> + Send + Sync;

type CachedClientsByAddr = BTreeMap<SocketAddr, (u64, Arc<TableClient>)>;

/// Live hot-swapping, partition-routed [`TablePort`] + [`VectorSearchPort`] +
/// [`StreamConsumerPort`] + [`PartitionDirectoryPort`] + [`TableSplitPort`].
#[derive(Clone)]
pub struct PooledTableClient {
    pool: AgentPool,
    controller: Option<ControllerClient>,
    directory_fetcher: Option<Arc<DirectoryFetcher>>,
    directories: Arc<RwLock<BTreeMap<TableId, Arc<PartitionDirectorySnapshot>>>>,
    schemas: Arc<RwLock<BTreeMap<TableId, Arc<TableSchema>>>>,
    clients: Arc<RwLock<CachedClientsByAddr>>,
}

impl PooledTableClient {
    pub(crate) fn new(pool: AgentPool, controller: Option<ControllerClient>) -> Self {
        Self {
            pool,
            controller,
            directory_fetcher: None,
            directories: Arc::new(RwLock::new(BTreeMap::new())),
            schemas: Arc::new(RwLock::new(BTreeMap::new())),
            clients: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub fn with_controller(mut self, controller: ControllerClient) -> Self {
        self.controller = Some(controller);
        self
    }

    pub fn with_directory_fetcher(mut self, fetcher: Arc<DirectoryFetcher>) -> Self {
        self.directory_fetcher = Some(fetcher);
        self
    }

    pub fn cached_directory(&self, table_id: TableId) -> Option<Arc<PartitionDirectorySnapshot>> {
        self.directories
            .read()
            .ok()
            .and_then(|map| map.get(&table_id).cloned())
    }

    pub fn put_cached_directory(&self, directory: PartitionDirectorySnapshot) -> Result<()> {
        directory.validate()?;
        let mut guard = self
            .directories
            .write()
            .map_err(|_| Error::ResourceExhausted("directory cache lock poisoned".into()))?;
        guard.insert(directory.table_id, Arc::new(directory));
        Ok(())
    }

    pub fn invalidate_directory(&self, table_id: TableId) {
        if let Ok(mut guard) = self.directories.write() {
            guard.remove(&table_id);
        }
    }

    /// Refresh the cached [`PartitionDirectorySnapshot`] from the fetcher, controller, or peer.
    pub fn refresh_directory(&self, table_id: TableId) -> Result<Arc<PartitionDirectorySnapshot>> {
        table_id.validate()?;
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
            .write()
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
        if let Ok(guard) = self.schemas.read()
            && let Some(schema) = guard.get(&table_id)
        {
            return Ok(schema.clone());
        }
        let fetched = if let Some(ctrl) = &self.controller {
            let desc = ctrl.describe_table(&DescribeTableRequest::by_id(table_id))?;
            let _ = self.put_cached_directory(desc.directory);
            desc.schema
        } else {
            self.primary_client()?.get_table_schema(table_id)?
        };
        let arc = Arc::new(fetched);
        if let Ok(mut guard) = self.schemas.write() {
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
            Err(err) if is_partition_moved_error(&err) => {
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
            Err(err) if is_partition_moved_error(&err) => {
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
            Err(err) if is_partition_moved_error(&err) => {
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
        self.primary_client()?.get_table_schema(table_id)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.primary_client()?.get_table_schema_by_name(name)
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
        self.primary_client()?.drop_table_schema(table_id)
    }
}
