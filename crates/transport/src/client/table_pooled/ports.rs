//! Trait port implementations (`TablePort`, `VectorSearchPort`, `StreamConsumerPort`,
//! `PartitionDirectoryPort`, `TableSplitPort`) for [`PooledTableClient`].

use super::PooledTableClient;
use crate::server::TableSplitPort;
use contracts::table::{
    AbortTransactReq, AckCdcReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
    CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
    GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq,
    MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
    PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
    QueryReq, QueryResp, ScanReq, ScanResp, StreamConsumerPort, TableId, TableMetricsSnapshot,
    TableName, TablePort, TableSchema, TransactWriteAction, TransactWriteReq, TransactWriteResp,
    UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp, VectorSearchPort,
};
use model::Result;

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
            TransactWriteAction::ConditionCheck { table_id, .. }
            | TransactWriteAction::Put { table_id, .. }
            | TransactWriteAction::Update { table_id, .. }
            | TransactWriteAction::Delete { table_id, .. } => *table_id,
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
