//! Four independent durable table shards for ESM restart and lease takeover tests.

use std::{
    io::Read,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::Bytes;
use contracts::{
    slab::{CompactReport, ExtentPtr, SlabPort},
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
        EnsurePlatformTablesRequest, GetItemReq, GetItemResp, MAX_PLATFORM_ITEM_BYTES, PartitionId,
        PlatformTableClient, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
        PutItemReq, PutItemResp, QueryReq, QueryResp, TableId, TableMetricsSnapshot, TablePort,
        TransactId, TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        platform_specs::function_platform_table_specs,
    },
};
use model::{Error, Result, cdc::Sketch, time::now_ms};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

const SHARD_COUNT: usize = 4;
const SHARD_SIZE_BYTES: u64 = 32 * 1024 * 1024;

struct InlineOnly;
impl SlabPort for InlineOnly {
    fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
        unreachable!("platform metadata rows stay inline")
    }
    fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        unreachable!("platform metadata rows stay inline")
    }
    fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        unreachable!("platform metadata rows stay inline")
    }
    fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
        unreachable!("platform metadata rows stay inline")
    }
    fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
        unreachable!("platform metadata rows stay inline")
    }
    fn get(&self, _: &ExtentPtr) -> Result<Bytes> {
        unreachable!("platform metadata rows stay inline")
    }
    fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        unreachable!("platform metadata rows stay inline")
    }
    fn release(&self, _: &ExtentPtr) -> Result<()> {
        unreachable!("platform metadata rows stay inline")
    }
    fn compact(&self) -> Result<CompactReport> {
        unreachable!("platform metadata rows stay inline")
    }
}

#[derive(Clone)]
pub(super) struct ShardedEsmTables {
    engines: Arc<[TableEngine; SHARD_COUNT]>,
    lose_next_put_ack: Arc<AtomicBool>,
}

impl ShardedEsmTables {
    pub(super) fn open(dir: &Path, lose_next_put_ack: Arc<AtomicBool>) -> Self {
        let engines = std::array::from_fn(|shard| {
            let path = dir.join(format!("shard-{shard}.img"));
            let group = if path.exists() {
                Group::open(&[path]).unwrap()
            } else {
                Group::create_image(path, SHARD_SIZE_BYTES).unwrap()
            };
            TableEngine::new(
                Arc::new(Store::new(group, Limits::default()).unwrap()),
                Arc::new(InlineOnly),
            )
        });
        let tables = Self {
            engines: Arc::new(engines),
            lose_next_put_ack,
        };
        for (index, spec) in function_platform_table_specs().iter().enumerate() {
            let id = TableId(index as u64 + 1);
            let engine = tables.engine(id);
            let schema = spec.to_table_schema(id, now_ms()).unwrap();
            match engine.get_table_schema(id) {
                Err(Error::NotFound) => engine.create_table(&schema).unwrap(),
                result => assert!(spec.matches_existing(&result.unwrap())),
            }
        }
        tables
    }

    pub(super) fn client(self) -> PlatformTableClient {
        let tables = Arc::new(self);
        PlatformTableClient::new(tables.clone(), tables)
    }

    fn engine(&self, table: TableId) -> &TableEngine {
        &self.engines[(table.get() as usize - 1) % SHARD_COUNT]
    }
}

impl PlatformTableEnsurePort for ShardedEsmTables {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        let specs = function_platform_table_specs();
        let mut tables = Vec::new();
        for spec in &req.tables {
            let index = specs
                .iter()
                .position(|entry| entry.name == spec.name)
                .unwrap();
            tables.extend(
                self.engines[index % SHARD_COUNT]
                    .ensure_platform_tables(&EnsurePlatformTablesRequest {
                        tables: vec![spec.clone()],
                    })?
                    .tables,
            );
        }
        Ok(EnsurePlatformTablesReply { tables })
    }
}

impl TablePort for ShardedEsmTables {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let response = self.engine(req.table_id).put_item(req)?;
        if self.lose_next_put_ack.swap(false, Ordering::SeqCst) {
            assert!(
                req.condition.is_some(),
                "schedule claim must be conditional"
            );
            return Err(Error::OutcomeUnknown(
                "schedule claim acknowledgement lost".into(),
            ));
        }
        Ok(response)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.engine(req.table_id).get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.engine(req.table_id).update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.engine(req.table_id).delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.engine(req.table_id).query(req)
    }
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        unreachable!()
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        unreachable!()
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        assert!(
            !self.lose_next_put_ack.load(Ordering::SeqCst),
            "schedule claim must use a single PutItem",
        );
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let first = req.items[0].table_id();
        if req.items.iter().all(|action| action.table_id() == first) {
            return self.engine(first).transact_write(req);
        }
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let tx_id = TransactId(id);
        let mut prepared = Vec::new();
        for (index, action) in req.items.iter().enumerate() {
            let table_id = action.table_id();
            let engine = self.engine(table_id);
            let partition_id = PartitionId(index as u64 + 1);
            if let Err(error) = engine.prepare_transact_item(&PrepareTransactReq {
                tx_id,
                partition_id,
                action: action.clone(),
            }) {
                for (t_id, p_id) in prepared {
                    self.engine(t_id).abort_transact(&AbortTransactReq {
                        tx_id,
                        table_id: t_id,
                        partition_id: p_id,
                    })?;
                }
                return Err(error);
            }
            prepared.push((table_id, partition_id));
        }
        for (table_id, partition_id) in prepared {
            self.engine(table_id).commit_transact(&CommitTransactReq {
                tx_id,
                table_id,
                partition_id,
            })?;
        }
        Ok(TransactWriteResp {
            committed_at_ms: now_ms(),
        })
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        unreachable!()
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        unreachable!()
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        unreachable!()
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.engine(table_id).table_metrics(table_id)
    }
}
