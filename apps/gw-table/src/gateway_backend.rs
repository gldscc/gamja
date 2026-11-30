//! Live cluster backend wiring `ControllerClient` + `AgentPool` + `PooledTableClient`
//! with an explicit O(1) bounded on-demand CLOCK cache for table schemas and directories.

use crate::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorMapper},
    mapper::TableControlPlane,
    vector_http::VectorGatewayBackend,
};
use contracts::table::{
    CompactVectorsReq, CompactVectorsResp, PartitionDirectoryPort, PartitionDirectorySnapshot,
    PartitionId, PartitionRange, TableId, TableName, TablePort, TableSchema, VectorSearchPort,
};
use model::{CachePadded, ClockCache, Error};
use std::{
    borrow::Borrow,
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
};
use transport::{
    AgentPool, ControllerClient, CreateTableReply, CreateTableRequest, DeleteTableReply,
    DeleteTableRequest, DescribeTableReply, DescribeTableRequest, DirectoryFetcher,
    ListTablesReply, ListTablesRequest, PooledTableClient, is_partition_moved_error,
};

/// Default bounded cache capacity for on-demand table directories and schemas.
pub const DEFAULT_LRU_CAP: usize = 4096;
const CLOCK_CACHE_SHARDS: usize = 16;

/// 16-shard cache-line-padded bounded CLOCK cache for concurrent read-mostly lookups.
pub(crate) struct ShardedClockCache<K, V> {
    shard_mask: usize,
    shards: [CachePadded<RwLock<ClockCache<K, V>>>; CLOCK_CACHE_SHARDS],
}

impl<K: Eq + Hash, V> ShardedClockCache<K, V> {
    pub(crate) fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let use_multi = cap >= CLOCK_CACHE_SHARDS;
        let shard_mask = if use_multi { CLOCK_CACHE_SHARDS - 1 } else { 0 };
        let shards = if use_multi {
            let base = cap / CLOCK_CACHE_SHARDS;
            let rem = cap % CLOCK_CACHE_SHARDS;
            std::array::from_fn(|idx| {
                CachePadded::new(RwLock::new(ClockCache::new(base + usize::from(idx < rem))))
            })
        } else {
            std::array::from_fn(|idx| {
                let shard_cap = if idx == 0 { cap } else { 1 };
                CachePadded::new(RwLock::new(ClockCache::new(shard_cap)))
            })
        };
        Self { shard_mask, shards }
    }

    #[inline]
    fn shard_index<Q: Hash + ?Sized>(&self, key: &Q) -> usize {
        if self.shard_mask == 0 {
            return 0;
        }
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let h = hasher.finish();
        ((h ^ (h >> 32)) as usize) & self.shard_mask
    }

    #[inline]
    fn read_shard<Q: Hash + ?Sized>(&self, key: &Q) -> RwLockReadGuard<'_, ClockCache<K, V>> {
        self.shards[self.shard_index(key)]
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    fn write_shard<Q: Hash + ?Sized>(&self, key: &Q) -> RwLockWriteGuard<'_, ClockCache<K, V>> {
        self.shards[self.shard_index(key)]
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn len(&self) -> usize {
        (0..=self.shard_mask)
            .map(|idx| {
                self.shards[idx]
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len()
            })
            .sum()
    }

    pub(crate) fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
        V: Clone,
    {
        self.read_shard(key).get(key).cloned()
    }

    pub(crate) fn insert(&self, key: K, value: V) -> Option<V>
    where
        K: Clone,
    {
        self.write_shard(&key).insert(key, value)
    }

    pub(crate) fn remove<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.write_shard(key).remove(key)
    }

    #[cfg(test)]
    pub(crate) fn total_capacity(&self) -> usize {
        (0..=self.shard_mask)
            .map(|idx| {
                self.shards[idx]
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .capacity()
            })
            .sum()
    }
}

pub(crate) fn is_partition_retryable_error(error: &Error) -> bool {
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

/// Live cluster backend wiring `ControllerClient` + `AgentPool` + `PooledTableClient`
/// with bounded on-demand CLOCK directory and schema caching.
pub struct LiveTableBackend {
    pub(crate) pool: AgentPool,
    controller: Option<ControllerClient>,
    pooled: PooledTableClient,
    schemas_by_name: ShardedClockCache<Arc<str>, Arc<TableSchema>>,
    schemas_by_id: ShardedClockCache<TableId, Arc<TableSchema>>,
}

impl LiveTableBackend {
    pub fn new(pool: AgentPool, controller: Option<ControllerClient>) -> Self {
        Self::with_cache_capacity(pool, controller, DEFAULT_LRU_CAP)
    }

    pub fn with_cache_capacity(
        pool: AgentPool,
        controller: Option<ControllerClient>,
        cache_capacity: usize,
    ) -> Self {
        let cap = cache_capacity.max(1);
        let pooled = match &controller {
            Some(ctrl) => pool.pooled_table_with_controller(ctrl.clone()),
            None => pool.pooled_table(),
        }
        .with_cache_capacity(cap);
        Self {
            pool,
            controller,
            pooled,
            schemas_by_name: ShardedClockCache::new(cap),
            schemas_by_id: ShardedClockCache::new(cap),
        }
    }

    pub fn with_directory_fetcher(mut self, fetcher: Arc<DirectoryFetcher>) -> Self {
        self.pooled = self.pooled.with_directory_fetcher(fetcher);
        self
    }

    pub fn cache_capacity(&self) -> usize {
        self.pooled.cache_capacity()
    }

    pub fn directory_cache_len(&self) -> usize {
        self.pooled.directory_cache_len()
    }

    pub fn schema_cache_len(&self) -> usize {
        self.schemas_by_id.len()
    }

    pub fn cached_directory(&self, table_id: TableId) -> Option<Arc<PartitionDirectorySnapshot>> {
        self.pooled.cached_directory(table_id)
    }

    pub fn put_cached_directory(&self, directory: PartitionDirectorySnapshot) -> model::Result<()> {
        self.pooled.put_cached_directory(directory)
    }

    pub fn put_cached_schema(&self, schema: TableSchema) -> Arc<TableSchema> {
        self.cache_schema(schema)
    }

    fn cache_schema(&self, schema: TableSchema) -> Arc<TableSchema> {
        let arc = Arc::new(schema);
        self.schemas_by_name
            .insert(Arc::from(arc.name.as_str()), Arc::clone(&arc));
        self.schemas_by_id.insert(arc.id, Arc::clone(&arc));
        let _ = self.pooled.put_cached_schema((*arc).clone());
        arc
    }

    fn invalidate_schema_name(&self, name: &str) {
        if let Some(removed) = self.schemas_by_name.remove(name) {
            self.schemas_by_id.remove(&removed.id);
            self.pooled.invalidate_table(removed.id);
        }
    }

    fn partition_range(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<PartitionRange, DynamoError> {
        let dir = self.directory(table_id)?;
        if let Some(found) = dir.partitions.iter().find(|p| p.id == partition_id) {
            return Ok(found.clone());
        }
        let fresh = self.refresh_directory(table_id)?;
        fresh
            .partitions
            .iter()
            .find(|p| p.id == partition_id)
            .cloned()
            .ok_or_else(|| {
                DynamoError::not_found(format!(
                    "partition {partition_id} not found for table {table_id}"
                ))
            })
    }
}

impl TableControlPlane for LiveTableBackend {
    fn create_table(
        &self,
        req: &CreateTableRequest,
    ) -> std::result::Result<CreateTableReply, DynamoError> {
        let ctrl = self.controller.as_ref().ok_or_else(|| {
            DynamoError::validation("CreateTable requires gamja-controller connection")
        })?;
        let reply = ctrl
            .create_table(req)
            .map_err(DynamoErrorMapper::from_model_error)?;
        self.cache_schema(reply.schema.clone());
        let _ = self.pooled.put_cached_directory(reply.directory.clone());
        Ok(reply)
    }

    fn describe_table(
        &self,
        table_name: &str,
    ) -> std::result::Result<DescribeTableReply, DynamoError> {
        let ctrl = self.controller.as_ref().ok_or_else(|| {
            DynamoError::validation("DescribeTable requires gamja-controller connection")
        })?;
        let reply = ctrl
            .describe_table(&DescribeTableRequest::by_name(table_name))
            .map_err(DynamoErrorMapper::from_model_error)?;
        self.cache_schema(reply.schema.clone());
        let _ = self.pooled.put_cached_directory(reply.directory.clone());
        Ok(reply)
    }

    fn list_tables(
        &self,
        req: &ListTablesRequest,
    ) -> std::result::Result<ListTablesReply, DynamoError> {
        let ctrl = self.controller.as_ref().ok_or_else(|| {
            DynamoError::validation("ListTables requires gamja-controller connection")
        })?;
        ctrl.list_tables(req)
            .map_err(DynamoErrorMapper::from_model_error)
    }

    fn delete_table(&self, table_name: &str) -> std::result::Result<DeleteTableReply, DynamoError> {
        let ctrl = self.controller.as_ref().ok_or_else(|| {
            DynamoError::validation("DeleteTable requires gamja-controller connection")
        })?;
        let reply = ctrl
            .delete_table(&DeleteTableRequest::by_name(table_name))
            .map_err(DynamoErrorMapper::from_model_error)?;
        self.invalidate_schema_name(table_name);
        Ok(reply)
    }
}

impl PartitionExecutor for LiveTableBackend {
    fn resolve_schema(
        &self,
        table_name: &str,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        TableName::validate_str(table_name).map_err(|e| DynamoError::validation(e.to_string()))?;
        if let Some(cached) = self.schemas_by_name.get(table_name) {
            return Ok(cached);
        }
        if let Some(ctrl) = &self.controller {
            let desc = ctrl
                .describe_table(&DescribeTableRequest::by_name(table_name))
                .map_err(DynamoErrorMapper::from_model_error)?;
            let _ = self.pooled.put_cached_directory(desc.directory);
            return Ok(self.cache_schema(desc.schema));
        }
        let parsed =
            TableName::parse(table_name).map_err(|e| DynamoError::validation(e.to_string()))?;
        let schema = self
            .pooled
            .get_table_schema_by_name(&parsed)
            .map_err(DynamoErrorMapper::from_model_error)?;
        Ok(self.cache_schema(schema))
    }

    fn resolve_schema_by_id(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        if let Some(cached) = self.schemas_by_id.get(&table_id) {
            return Ok(cached);
        }
        if let Some(ctrl) = &self.controller {
            let desc = ctrl
                .describe_table(&DescribeTableRequest::by_id(table_id))
                .map_err(DynamoErrorMapper::from_model_error)?;
            let _ = self.pooled.put_cached_directory(desc.directory);
            return Ok(self.cache_schema(desc.schema));
        }
        let schema = self
            .pooled
            .get_table_schema(table_id)
            .map_err(DynamoErrorMapper::from_model_error)?;
        Ok(self.cache_schema(schema))
    }

    fn directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        if let Some(cached) = self.pooled.cached_directory(table_id) {
            return Ok(cached);
        }
        self.refresh_directory(table_id)
    }

    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.pooled
            .refresh_directory(table_id)
            .map_err(DynamoErrorMapper::from_model_error)
    }

    fn route_key(
        &self,
        table_id: TableId,
        pk_bytes: &[u8],
    ) -> std::result::Result<PartitionRange, DynamoError> {
        self.pooled
            .route_key(table_id, pk_bytes)
            .map_err(DynamoErrorMapper::from_model_error)
    }

    fn port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        let range = self.partition_range(table_id, partition_id)?;
        let client = self
            .pool
            .table_client_for_group(range.group_id)
            .map_err(DynamoErrorMapper::from_model_error)?;
        Ok(Arc::new(client))
    }

    fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        Ok(Arc::new(self.pooled.clone()))
    }

    fn branch_port(&self) -> Option<&dyn crate::branch::TableBranchPort> {
        Some(self)
    }
}

impl VectorGatewayBackend for LiveTableBackend {
    fn vector_port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
        let range = self.partition_range(table_id, partition_id)?;
        let client = self
            .pool
            .table_client_for_group(range.group_id)
            .map_err(DynamoErrorMapper::from_model_error)?;
        Ok(Arc::new(client))
    }

    fn primary_vector_port(&self) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(Arc::new(self.pooled.clone()))
    }

    fn compact_vectors_cluster(
        &self,
        req: &CompactVectorsReq,
    ) -> std::result::Result<CompactVectorsResp, DynamoError> {
        if let Some(pid) = req.partition_id {
            let port = self.vector_port_for_partition(req.table_id, pid)?;
            match port.compact_vectors(req) {
                Ok(resp) => return Ok(resp),
                Err(Error::Unauthorized) if self.controller.is_some() => {}
                Err(err) => return Err(DynamoErrorMapper::from_model_error(err)),
            }
        }
        if let Some(ctrl) = &self.controller {
            return ctrl
                .compact_table_vectors(req)
                .map_err(DynamoErrorMapper::from_model_error);
        }
        self.pooled
            .compact_vectors(req)
            .map_err(DynamoErrorMapper::from_model_error)
    }

    fn branch_vector_port(&self) -> Option<&dyn crate::branch::TableBranchPort> {
        Some(self)
    }
}

#[cfg(test)]
mod sharded_clock_tests {
    use super::*;
    use contracts::table::{AttributeType, KeyAttribute, KeySchema, ProvisionedThroughput};
    use std::sync::Barrier;

    fn sample_schema(id: u64) -> TableSchema {
        TableSchema {
            id: TableId(id),
            name: format!("tbl-{id}"),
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
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn sharded_clock_cache_distributes_across_16_padded_shards_and_bounds_capacity() {
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<ClockCache<TableId, Arc<TableSchema>>>>>(),
            model::CACHE_LINE_ALIGN
        );
        let by_name: ShardedClockCache<Arc<str>, Arc<TableSchema>> = ShardedClockCache::new(64);
        let by_id: ShardedClockCache<TableId, Arc<TableSchema>> = ShardedClockCache::new(64);
        assert_eq!(by_name.shard_mask, CLOCK_CACHE_SHARDS - 1);
        assert_eq!(by_id.shard_mask, CLOCK_CACHE_SHARDS - 1);
        assert_eq!(by_name.total_capacity(), 64);
        assert_eq!(by_id.total_capacity(), 64);

        let barrier = Barrier::new(8);
        std::thread::scope(|scope| {
            for t in 0..8u64 {
                let n_ref = &by_name;
                let i_ref = &by_id;
                let bar = &barrier;
                scope.spawn(move || {
                    bar.wait();
                    for j in 0..128u64 {
                        let id = t * 128 + j;
                        let schema = Arc::new(sample_schema(id));
                        n_ref.insert(Arc::from(schema.name.as_str()), Arc::clone(&schema));
                        i_ref.insert(schema.id, schema);
                        if let Some(got) = n_ref.get(format!("tbl-{id}").as_str()) {
                            assert_eq!(got.id, TableId(id));
                        }
                        if let Some(got) = i_ref.get(&TableId(id)) {
                            assert_eq!(got.name, format!("tbl-{id}"));
                        }
                    }
                });
            }
        });

        assert_eq!(by_name.len(), 64);
        assert_eq!(by_id.len(), 64);
        for idx in 0..CLOCK_CACHE_SHARDS {
            assert_eq!(
                by_name.shards[idx]
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len(),
                4
            );
            assert_eq!(
                by_id.shards[idx]
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len(),
                4
            );
        }

        // Removing all inserted entries drains every shard cleanly.
        for id in 0..1024u64 {
            let name = format!("tbl-{id}");
            if let Some(removed) = by_name.remove(name.as_str()) {
                assert_eq!(removed.id, TableId(id));
            }
            let _ = by_id.remove(&TableId(id));
        }
        assert_eq!(by_name.len(), 0);
        assert_eq!(by_id.len(), 0);
    }
}
