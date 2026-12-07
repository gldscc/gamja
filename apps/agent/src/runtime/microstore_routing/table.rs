//! Multi-disk table router implementing `TablePort`, `VectorSearchPort`, `StreamConsumerPort`,
//! `PartitionDirectoryPort`, `TableSplitPort`, `PlatformTableEnsurePort`, and cross-shard DDL.
#![forbid(unsafe_code)]

use crate::{
    runtime::ActiveMaintenanceTracker,
    table_runtime::{AutoRagObjectReader, LocalGsiRecordSink, TableRuntime, TableRuntimeConfig},
};
use arc_swap::ArcSwapOption;
use contracts::{slab::SlabPort, table::*};
use gateway_kit::ShutdownSignal;
use model::{Error, Result, binary::Magic, cache::ShardedCache, io::Class};
use parking_lot::Mutex;
use pool::{MicroStoreRouter, MicroStoreShard};
use std::{collections::HashMap, sync::Arc};
use transport::TableSplitPort;

const TABLE_NAME_CACHE_CAP: usize = 4096;
const TX_SHARD_CACHE_CAP: usize = 4096;
const TX_TOKEN_CACHE_CAP: usize = 4096;

/// Routes `:7000` table data, vector, CDC, directory, split, and platform-table DDL calls
/// deterministically across healthy [`MicroStoreShard`]s by [`TableId`] with zero primary fallback.
pub struct MicroStoreTableRouter {
    pub(super) router: Arc<MicroStoreRouter>,
    pub(super) approval_runtime: Arc<pool::approval::Runtime>,
    pub(super) config: TableRuntimeConfig,
    pub(super) slab: Arc<dyn SlabPort>,
    pub(super) maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    pub(super) engines: Mutex<HashMap<u32, Arc<TableRuntime>>>,
    pub(super) ddl_lock: Mutex<()>,
    pub(super) name_index: ShardedCache<String, TableId>,
    pub(super) tx_shards: ShardedCache<(TransactId, PartitionId), u32>,
    pub(super) cross_shard_tokens: ShardedCache<String, ([u8; 32], u64)>,
    pub(super) auto_rag_reader: ArcSwapOption<Arc<dyn AutoRagObjectReader>>,
    pub(super) auto_rag_tokio: ArcSwapOption<tokio::runtime::Handle>,
    pub(super) auto_rag_wake: ShutdownSignal,
}

impl MicroStoreTableRouter {
    pub fn new(
        router: Arc<MicroStoreRouter>,
        approval_runtime: Arc<pool::approval::Runtime>,
        config: TableRuntimeConfig,
        slab: Arc<dyn SlabPort>,
        maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    ) -> Self {
        Self {
            router,
            approval_runtime,
            config,
            slab,
            maintenance,
            engines: Mutex::new(HashMap::new()),
            ddl_lock: Mutex::new(()),
            name_index: ShardedCache::new(TABLE_NAME_CACHE_CAP),
            tx_shards: ShardedCache::new(TX_SHARD_CACHE_CAP),
            cross_shard_tokens: ShardedCache::new(TX_TOKEN_CACHE_CAP),
            auto_rag_reader: ArcSwapOption::empty(),
            auto_rag_tokio: ArcSwapOption::empty(),
            auto_rag_wake: ShutdownSignal::new(),
        }
    }

    pub(super) fn resolve_shard_engine(
        &self,
        shard: &MicroStoreShard,
    ) -> Result<Arc<TableRuntime>> {
        let mut guard = self.engines.lock();
        if let Some(existing) = guard.get(&shard.shard_id) {
            return Ok(Arc::clone(existing));
        }
        let runtime = TableRuntime::open_with_slab_and_maintenance(
            Arc::clone(&shard.store),
            Arc::clone(&self.approval_runtime),
            self.config.clone(),
            Arc::clone(&self.slab),
            |e| Arc::new(LocalGsiRecordSink::new(e)),
            self.maintenance.clone(),
        )?;
        if let Some(reader) = self.auto_rag_reader.load_full() {
            runtime
                .auto_rag()
                .attach_object_reader(Arc::clone(reader.as_ref()));
        }
        if let Some(handle) = self.auto_rag_tokio.load_full() {
            runtime.attach_auto_rag_runtime((*handle).clone());
        }
        guard.insert(shard.shard_id, Arc::clone(&runtime));
        Ok(runtime)
    }

    pub(super) fn shard_for_table(&self, table_id: TableId) -> Result<Arc<MicroStoreShard>> {
        self.router.shard_for_key_healthy(&table_id.0.to_be_bytes())
    }

    pub fn engine_for_table(&self, table_id: TableId) -> Result<Arc<TableRuntime>> {
        let shard = self.shard_for_table(table_id)?;
        self.resolve_shard_engine(&shard)
    }

    pub(super) fn engine_by_shard_id(&self, shard_id: u32) -> Result<Option<Arc<TableRuntime>>> {
        let Some(shard) = self
            .router
            .healthy_shards()
            .into_iter()
            .find(|s| s.shard_id == shard_id)
        else {
            return Ok(None);
        };
        Ok(Some(self.resolve_shard_engine(&shard)?))
    }

    /// Create `schema` deterministically on the healthy shard owning `schema.id`.
    pub fn create_table(&self, schema: &TableSchema) -> Result<()> {
        schema.validate()?;
        let _ddl = self.ddl_lock.lock();
        let name = TableName::parse(&schema.name)?;
        match self.lookup_schema_by_name_inner(&name) {
            Ok(existing) => {
                if existing.id == schema.id {
                    return Err(Error::Conflict(
                        format!("table id {} already exists", schema.id.get()).into(),
                    ));
                }
                return Err(Error::Conflict(
                    format!("table '{}' already exists", schema.name).into(),
                ));
            }
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
        let eng = self.engine_for_table(schema.id)?;
        eng.create_table(schema)?;
        self.name_index.insert(schema.name.clone(), schema.id);
        Ok(())
    }

    /// Delete `table_id` on its owning shard.
    pub fn delete_table(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        let _ddl = self.ddl_lock.lock();
        let eng = self.engine_for_table(table_id)?;
        let existing_name = eng.get_table_schema(table_id).ok().map(|s| s.name);
        eng.delete_table(table_id)?;
        if let Some(name) = existing_name {
            self.name_index.remove(&name);
        }
        Ok(())
    }

    /// Fan out `list_tables` across all healthy [`MicroStoreShard`]s in deterministic `TableId` order.
    pub fn list_tables(&self) -> Result<Vec<TableSchema>> {
        let mut all = Vec::new();
        for shard in self.router.healthy_shards() {
            let eng = self.resolve_shard_engine(&shard)?;
            all.extend(eng.list_tables()?);
        }
        all.sort_unstable_by_key(|s| s.id);
        Ok(all)
    }

    pub fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine_for_table(table_id)?.get_table_schema(table_id)
    }

    pub fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.lookup_schema_by_name_inner(name)
    }

    fn lookup_schema_by_name_inner(&self, name: &TableName) -> Result<TableSchema> {
        if let Some(cached_id) = self.name_index.get(name.as_str()) {
            match self
                .engine_for_table(cached_id)
                .and_then(|eng| eng.get_table_schema(cached_id))
            {
                Ok(schema) if schema.name == name.as_str() => return Ok(schema),
                Ok(_) | Err(Error::NotFound) => {
                    self.name_index.remove(name.as_str());
                }
                Err(err) => return Err(err),
            }
        }
        for shard in self.router.healthy_shards() {
            let eng = self.resolve_shard_engine(&shard)?;
            match eng.get_table_schema_by_name(name) {
                Ok(schema) => {
                    self.name_index.insert(schema.name.clone(), schema.id);
                    return Ok(schema);
                }
                Err(Error::NotFound) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(Error::NotFound)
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
        self.batch_get_sharded(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.batch_write_sharded(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.transact_write_sharded(req)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.prepare_transact_sharded(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.commit_transact_sharded(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.abort_transact_sharded(req)
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.engine_for_table(table_id)?.table_metrics(table_id)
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

impl PartitionDirectoryPort for MicroStoreTableRouter {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine_for_table(table_id)?.get_table_schema(table_id)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.lookup_schema_by_name_inner(name)
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.engine_for_table(table_id)?.get_directory(table_id)
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.engine_for_table(table_id)?
            .route_key(table_id, pk_bytes)
    }

    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.engine_for_table(table_id)
            .ok()
            .and_then(|eng| eng.is_platform_managed_table(table_id))
    }
}

impl TableSplitPort for MicroStoreTableRouter {
    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.engine_for_table(table_id)?
            .find_median_split_key(table_id, start_pk, end_pk)
    }

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.engine_for_table(table_id)?
            .export_range_snapshot(table_id, start_pk, end_pk)
    }

    fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
        after_key: Option<&[u8]>,
        max_page_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        self.engine_for_table(table_id)?.export_range_snapshot_page(
            table_id,
            start_pk,
            end_pk,
            after_key,
            max_page_bytes,
        )
    }

    fn import_range_snapshot(&self, bytes: &[u8]) -> Result<usize> {
        let schema = peek_split_snapshot_schema(bytes)?;
        let res = self
            .engine_for_table(schema.id)?
            .import_range_snapshot(bytes)?;
        self.name_index.insert(schema.name, schema.id);
        Ok(res)
    }

    fn seal_split_range(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<u64> {
        self.engine_for_table(table_id)?
            .seal_split_range(table_id, start_pk, end_pk)
    }

    fn purge_fenced_out_split_range(
        &self,
        table_id: TableId,
        keep_start_pk: &[u8],
        keep_end_pk: Option<&[u8]>,
    ) -> Result<u64> {
        self.engine_for_table(table_id)?
            .purge_fenced_out_split_range(table_id, keep_start_pk, keep_end_pk)
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        schema.validate()?;
        let _ddl = self.ddl_lock.lock();
        self.engine_for_table(schema.id)?
            .sync_table_schema(schema)?;
        self.name_index.insert(schema.name.clone(), schema.id);
        Ok(())
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        let _ddl = self.ddl_lock.lock();
        let eng = self.engine_for_table(table_id)?;
        let existing_name = eng.get_table_schema(table_id).ok().map(|s| s.name);
        eng.drop_table_schema(table_id)?;
        if let Some(name) = existing_name {
            self.name_index.remove(&name);
        }
        Ok(())
    }
}

impl PlatformTableEnsurePort for MicroStoreTableRouter {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        self.approval_runtime.require_healthy()?;

        let _ddl = self.ddl_lock.lock();
        model::io::with_class(Class::Control, || {
            let mut next_id = self
                .list_tables()?
                .iter()
                .map(|s| s.id.get())
                .max()
                .unwrap_or(0)
                .saturating_add(1)
                .max(1);
            let mut ensured = Vec::with_capacity(req.tables.len());

            for spec in &req.tables {
                let table_name = TableName::parse(&spec.name)?;
                match self.lookup_schema_by_name_inner(&table_name) {
                    Ok(existing) => {
                        if !spec.matches_existing(&existing) {
                            return Err(Error::Conflict(
                                format!(
                                    "platform table '{}' exists with conflicting schema",
                                    spec.name
                                )
                                .into(),
                            ));
                        }
                        ensured.push(EnsuredPlatformTable {
                            table_id: existing.id,
                            name: existing.name,
                            service: spec.service,
                            created: false,
                        });
                    }
                    Err(Error::NotFound) => {
                        let table_id = TableId(next_id);
                        next_id = next_id.saturating_add(1);
                        let schema = spec.to_table_schema(table_id, model::time::now_ms())?;
                        let eng = self.engine_for_table(table_id)?;
                        eng.create_table(&schema)?;
                        self.name_index.insert(schema.name.clone(), schema.id);
                        ensured.push(EnsuredPlatformTable {
                            table_id: schema.id,
                            name: schema.name,
                            service: spec.service,
                            created: true,
                        });
                    }
                    Err(err) => return Err(err),
                }
            }

            Ok(EnsurePlatformTablesReply { tables: ensured })
        })
    }
}

impl TableDdlPort for MicroStoreTableRouter {
    fn create_table(&self, schema: &TableSchema) -> Result<()> {
        MicroStoreTableRouter::create_table(self, schema)
    }

    fn list_tables(&self) -> Result<Vec<TableSchema>> {
        MicroStoreTableRouter::list_tables(self)
    }

    fn delete_table(&self, table_id: TableId) -> Result<()> {
        MicroStoreTableRouter::delete_table(self, table_id)
    }
}

/// Extract the [`TableSchema`] from the `GJSPL1` split snapshot header so `import_range_snapshot`
/// routes deterministically to the owning [`MicroStoreShard`].
fn peek_split_snapshot_schema(bytes: &[u8]) -> Result<TableSchema> {
    const MAGIC: &[u8; 6] = &Magic::TableSplitSnapshot.as_6();
    if bytes.len() > MAX_WIRE_FRAME_BYTES {
        return Err(Error::corruption("split snapshot exceeds 8 MiB limit"));
    }
    if bytes.len() < 18 || &bytes[..6] != MAGIC {
        return Err(Error::corruption("invalid split snapshot magic"));
    }
    let mut cur = model::binary::ByteCursor::new(&bytes[6..]);
    let _epoch = cur.read_u64_be()?;
    let schema_len = cur.read_u32_be()? as usize;
    let schema = decode_table_schema(cur.read_slice(schema_len)?)?;
    schema.validate()?;
    Ok(schema)
}
