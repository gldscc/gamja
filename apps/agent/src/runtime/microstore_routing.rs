//! `:7000` multi-disk request routing across healthy [`pool::MicroStoreShard`] instances.
#![forbid(unsafe_code)]

use crate::table_runtime::{LocalGsiRecordSink, TableRuntime, TableRuntimeConfig};
use contracts::{
    ObjectService,
    block::{Access, BlockOwner},
    puts::PutPreparation,
    routing::ShardId,
    shard::ReadReply,
    slab::SlabPort,
    table::*,
};
use model::{DatasetId, Error, ErrorKind, ObjectCondition, ObjectInfo, ObjectPage, Result};
use parking_lot::Mutex;
use pool::{MicroStoreRouter, MicroStoreShard};
use std::{
    collections::HashMap,
    io::{Read, Write},
    sync::Arc,
};

/// Routes `:7000` object requests across healthy [`MicroStoreShard`]s by `DatasetId`.
pub struct MicroStoreObjectRouter {
    router: Arc<MicroStoreRouter>,
}

impl MicroStoreObjectRouter {
    pub fn new(router: Arc<MicroStoreRouter>) -> Self {
        Self { router }
    }

    fn resolve(&self, dataset: DatasetId) -> Result<Arc<dyn ObjectService>> {
        self.router
            .shard_for_dataset_healthy(dataset)
            .map(|shard| shard.pool.user_objects())
    }
}

impl ObjectService for MicroStoreObjectRouter {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some(
            self.resolve(dataset)
                .and_then(|svc| match svc.open_read(dataset, key) {
                    Some(r) => r,
                    None => Err(Error::NotFound),
                }),
        )
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        self.resolve(dataset)?.prepare_put(dataset, key, bytes)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.resolve(dataset)?.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        app_meta: &[u8],
    ) -> Result<ObjectInfo> {
        self.resolve(dataset)?
            .put_object(dataset, key, input, condition, app_meta)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        app_meta: &[u8],
    ) -> Result<ObjectInfo> {
        self.resolve(dataset)?
            .put_object_bytes(dataset, key, input, condition, app_meta)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.resolve(object.dataset_id)?
            .get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.resolve(dataset)?
            .delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.resolve(dataset)?
            .list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.resolve(dataset)?
            .rename_object(dataset, source, destination)
    }
}

/// Routes `:7000` [`BlockOwner`] I/O across healthy [`MicroStoreShard`]s with fallback to the
/// primary `BlockHandle` when volumes were provisioned through primary `BlockAdmin`.
pub struct MicroStoreBlockRouter {
    router: Arc<MicroStoreRouter>,
    primary: Arc<dyn BlockOwner>,
    owners: Mutex<HashMap<(u32, ShardId), Arc<dyn BlockOwner>>>,
}

impl MicroStoreBlockRouter {
    pub fn new(router: Arc<MicroStoreRouter>, primary: Arc<dyn BlockOwner>) -> Self {
        Self {
            router,
            primary,
            owners: Mutex::new(HashMap::new()),
        }
    }

    fn shard_owner(&self, shard: &MicroStoreShard, block_shard: ShardId) -> Arc<dyn BlockOwner> {
        let mut guard = self.owners.lock();
        guard
            .entry((shard.shard_id, block_shard))
            .or_insert_with(|| Arc::new(shard.pool.block_owner(block_shard)))
            .clone()
    }

    fn route<T>(
        &self,
        access: Access,
        mut op: impl FnMut(&dyn BlockOwner) -> Result<T>,
    ) -> Result<T> {
        let shard = self.router.shard_for_key_healthy(&access.volume.0)?;
        let owner = self.shard_owner(&shard, access.shard);
        match op(&*owner) {
            Err(err) if err.kind() == ErrorKind::NotFound => op(&*self.primary),
            other => other,
        }
    }
}

impl BlockOwner for MicroStoreBlockRouter {
    fn max_io_bytes(&self) -> usize {
        self.primary.max_io_bytes()
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()> {
        self.route(access, |o| o.read(access, offset, output))
    }

    fn write(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        self.route(access, |o| o.write(access, offset, input))
    }

    fn discard(&self, access: Access, offset: u64, bytes: usize) -> Result<()> {
        self.route(access, |o| o.discard(access, offset, bytes))
    }

    fn flush(&self, access: Access) -> Result<()> {
        self.route(access, |o| o.flush(access))
    }
}

/// Routes `:7000` `TablePort` / `VectorSearchPort` / `StreamConsumerPort` calls across healthy
/// [`MicroStoreShard`]s sharing the node-wide [`SlabPort`].
pub struct MicroStoreTableRouter {
    router: Arc<MicroStoreRouter>,
    primary: Arc<TableRuntime>,
    config: TableRuntimeConfig,
    slab: Arc<dyn SlabPort>,
    engines: Mutex<HashMap<u32, Arc<TableRuntime>>>,
}

impl MicroStoreTableRouter {
    pub fn new(
        router: Arc<MicroStoreRouter>,
        primary: Arc<TableRuntime>,
        config: TableRuntimeConfig,
        slab: Arc<dyn SlabPort>,
    ) -> Self {
        Self {
            router,
            primary,
            config,
            slab,
            engines: Mutex::new(HashMap::new()),
        }
    }

    fn resolve_shard_engine(&self, shard: &MicroStoreShard) -> Result<Arc<TableRuntime>> {
        let mut guard = self.engines.lock();
        if let Some(existing) = guard.get(&shard.shard_id) {
            return Ok(Arc::clone(existing));
        }
        let runtime = TableRuntime::open_with_slab_and_maintenance(
            Arc::clone(&shard.store),
            Arc::clone(&self.primary.runtime),
            self.config.clone(),
            Arc::clone(&self.slab),
            |e| Arc::new(LocalGsiRecordSink::new(e)),
            self.primary.maintenance.clone(),
        )?;
        guard.insert(shard.shard_id, Arc::clone(&runtime));
        Ok(runtime)
    }

    fn engine_for_table(&self, table_id: TableId) -> Result<Arc<TableRuntime>> {
        let shard = self
            .router
            .shard_for_key_healthy(&table_id.0.to_be_bytes())?;
        let eng = self.resolve_shard_engine(&shard)?;
        if eng.engine().get_table_schema(table_id).is_ok() {
            return Ok(eng);
        }
        if self.primary.engine().get_table_schema(table_id).is_ok() {
            return Ok(Arc::clone(&self.primary));
        }
        Ok(eng)
    }
}

macro_rules! delegate_table_tid {
    ($($method:ident($req:ty) -> $resp:ty);* $(;)?) => {
        $(fn $method(&self, req: &$req) -> Result<$resp> {
            self.engine_for_table(req.table_id)?.$method(req)
        })*
    };
}

impl TablePort for MicroStoreTableRouter {
    delegate_table_tid!(
        put_item(PutItemReq) -> PutItemResp;
        get_item(GetItemReq) -> GetItemResp;
        update_item(UpdateItemReq) -> UpdateItemResp;
        delete_item(DeleteItemReq) -> DeleteItemResp;
        query(QueryReq) -> QueryResp;
        scan(ScanReq) -> ScanResp;
    );

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        match req.tables.first() {
            Some(first) => self.engine_for_table(first.table_id)?.batch_get(req),
            None => self.primary.batch_get(req),
        }
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        match req.tables.first() {
            Some(first) => self.engine_for_table(first.table_id)?.batch_write(req),
            None => self.primary.batch_write(req),
        }
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        match req.items.first().map(action_table_id) {
            Some(tid) => self.engine_for_table(tid)?.transact_write(req),
            None => self.primary.transact_write(req),
        }
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.engine_for_table(action_table_id(&req.action))?
            .prepare_transact_item(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.route_partition(req.partition_id, |eng| eng.commit_transact(req))
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.route_partition(req.partition_id, |eng| eng.abort_transact(req))
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.engine_for_table(table_id)?.table_metrics(table_id)
    }
}

impl MicroStoreTableRouter {
    fn route_partition<T>(
        &self,
        partition_id: contracts::table::PartitionId,
        op: impl Fn(&TableRuntime) -> Result<T>,
    ) -> Result<T> {
        let shard = self
            .router
            .shard_for_key_healthy(&partition_id.0.to_be_bytes())?;
        let eng = self.resolve_shard_engine(&shard)?;
        match op(&eng) {
            Err(err) if err.kind() == ErrorKind::NotFound => op(&self.primary),
            other => other,
        }
    }
}

impl VectorSearchPort for MicroStoreTableRouter {
    delegate_table_tid!(
        vector_query(VectorQueryReq) -> VectorQueryResp;
        compact_vectors(CompactVectorsReq) -> CompactVectorsResp;
        hybrid_query(HybridQueryReq) -> HybridQueryResp;
        multi_vector_query(MultiVectorQueryReq) -> MultiVectorQueryResp;
    );
}

impl StreamConsumerPort for MicroStoreTableRouter {
    delegate_table_tid!(
        poll_cdc(PollCdcReq) -> PollCdcResp;
        ack_cdc(AckCdcReq) -> ();
    );
}

fn action_table_id(action: &TransactWriteAction) -> TableId {
    match action {
        TransactWriteAction::ConditionCheck { table_id, .. }
        | TransactWriteAction::Put { table_id, .. }
        | TransactWriteAction::Delete { table_id, .. }
        | TransactWriteAction::Update { table_id, .. } => *table_id,
    }
}
