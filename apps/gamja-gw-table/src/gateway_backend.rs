//! Live cluster backend wiring `ControllerClient` + `AgentPool` + `PooledTableClient`.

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
    collections::BTreeMap,
    sync::{Arc, RwLock},
};
use transport::{
    AgentPool, ControllerClient, CreateTableReply, CreateTableRequest, DeleteTableReply,
    DeleteTableRequest, DescribeTableReply, DescribeTableRequest, ListTablesReply,
    ListTablesRequest, PooledTableClient,
};

/// Live cluster backend wiring `ControllerClient` + `AgentPool` + `PooledTableClient`.
pub struct LiveTableBackend {
    pool: AgentPool,
    controller: Option<ControllerClient>,
    pooled: PooledTableClient,
    schemas_by_name: RwLock<BTreeMap<String, Arc<TableSchema>>>,
    schemas_by_id: RwLock<BTreeMap<TableId, Arc<TableSchema>>>,
}

impl LiveTableBackend {
    pub fn new(pool: AgentPool, controller: Option<ControllerClient>) -> Self {
        let pooled = match &controller {
            Some(ctrl) => pool.pooled_table_with_controller(ctrl.clone()),
            None => pool.pooled_table(),
        };
        Self {
            pool,
            controller,
            pooled,
            schemas_by_name: RwLock::new(BTreeMap::new()),
            schemas_by_id: RwLock::new(BTreeMap::new()),
        }
    }

    fn cache_schema(&self, schema: TableSchema) -> Arc<TableSchema> {
        let arc = Arc::new(schema);
        if let Ok(mut g) = self.schemas_by_name.write() {
            g.insert(arc.name.clone(), arc.clone());
        }
        if let Ok(mut g) = self.schemas_by_id.write() {
            g.insert(arc.id, arc.clone());
        }
        arc
    }

    fn invalidate_schema_name(&self, name: &str) {
        let mut removed_id = None;
        if let Ok(mut g) = self.schemas_by_name.write()
            && let Some(s) = g.remove(name)
        {
            removed_id = Some(s.id);
        }
        if let Some(id) = removed_id {
            if let Ok(mut g) = self.schemas_by_id.write() {
                g.remove(&id);
            }
            self.pooled.invalidate_directory(id);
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
        if let Ok(g) = self.schemas_by_name.read()
            && let Some(cached) = g.get(table_name)
        {
            return Ok(cached.clone());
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
        if let Ok(g) = self.schemas_by_id.read()
            && let Some(cached) = g.get(&table_id)
        {
            return Ok(cached.clone());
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
}
