//! Live cluster backend wiring `ControllerClient` + `AgentPool` + `PooledTableClient`
//! with an explicit O(1) bounded on-demand LRU cache for table schemas and directories.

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
use model::Error;
use std::{
    borrow::Borrow,
    collections::HashMap,
    hash::Hash,
    sync::{Arc, Mutex},
};
use transport::{
    AgentPool, ControllerClient, CreateTableReply, CreateTableRequest, DeleteTableReply,
    DeleteTableRequest, DescribeTableReply, DescribeTableRequest, DirectoryFetcher,
    ListTablesReply, ListTablesRequest, PooledTableClient, is_partition_moved_error,
};

/// Default bounded LRU capacity for on-demand table directories and schemas.
pub const DEFAULT_LRU_CAP: usize = 4096;

struct LruNode<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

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

    fn len(&self) -> usize {
        self.index.len()
    }

    fn get<Q>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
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

    fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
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
/// with bounded on-demand LRU directory and schema caching.
pub struct LiveTableBackend {
    pub(crate) pool: AgentPool,
    controller: Option<ControllerClient>,
    pooled: PooledTableClient,
    schemas_by_name: Mutex<BoundedLru<Arc<str>, Arc<TableSchema>>>,
    schemas_by_id: Mutex<BoundedLru<TableId, Arc<TableSchema>>>,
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
            schemas_by_name: Mutex::new(BoundedLru::new(cap)),
            schemas_by_id: Mutex::new(BoundedLru::new(cap)),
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
        self.schemas_by_id.lock().map_or(0, |g| g.len())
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
        if let Ok(mut g) = self.schemas_by_name.lock() {
            g.insert(Arc::from(arc.name.as_str()), Arc::clone(&arc));
        }
        if let Ok(mut g) = self.schemas_by_id.lock() {
            g.insert(arc.id, Arc::clone(&arc));
        }
        let _ = self.pooled.put_cached_schema((*arc).clone());
        arc
    }

    fn invalidate_schema_name(&self, name: &str) {
        let mut removed_id = None;
        if let Ok(mut g) = self.schemas_by_name.lock()
            && let Some(s) = g.remove(name)
        {
            removed_id = Some(s.id);
        }
        if let Some(id) = removed_id {
            if let Ok(mut g) = self.schemas_by_id.lock() {
                g.remove(&id);
            }
            self.pooled.invalidate_table(id);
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
            .into_iter()
            .find(|p| p.id == partition_id)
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
        if let Ok(mut g) = self.schemas_by_name.lock()
            && let Some(cached) = g.get(table_name)
        {
            return Ok(Arc::clone(cached));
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
        if let Ok(mut g) = self.schemas_by_id.lock()
            && let Some(cached) = g.get(&table_id)
        {
            return Ok(Arc::clone(cached));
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
    ) -> std::result::Result<PartitionDirectorySnapshot, DynamoError> {
        if let Some(cached) = self.pooled.cached_directory(table_id) {
            return Ok((*cached).clone());
        }
        self.refresh_directory(table_id)
    }

    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<PartitionDirectorySnapshot, DynamoError> {
        let dir = self
            .pooled
            .refresh_directory(table_id)
            .map_err(DynamoErrorMapper::from_model_error)?;
        Ok((*dir).clone())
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
