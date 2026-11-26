//! Embedded `volume::Store` table + hybrid vector storage engine.

pub mod codec;
pub mod pipeline;
pub mod projection;
pub mod scanner;
pub mod split;
pub mod store_io;
pub mod tx_2pc;
pub mod vector_search;

use crate::{
    engine::codec::TableCounters,
    keys,
    workers::{GsiApplier, VectorCompactor},
};
use contracts::table::{
    AbortTransactReq, AckCdcReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
    CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
    GetItemReq, GetItemResp, PartitionId, PollCdcReq, PollCdcResp, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp,
    StreamConsumerPort, TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema,
    TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq,
    VectorQueryResp, VectorSearchPort, decode_table_schema, encode_table_schema,
};
use model::{Error, Result};
use parking_lot::RwLock;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use volume::Store;

/// Classification of write operations passed to [`DurabilityBridge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOpKind {
    CreateTable,
    DeleteTable,
    PutItem,
    UpdateItem,
    DeleteItem,
    BatchWrite,
    TransactWrite,
    PrepareTransact,
    CommitTransact,
    AbortTransact,
    TtlReap,
    VectorCompact,
    CdcAck,
    SplitImport,
    SplitSeal,
}

/// Contextual metadata for a durable table mutation.
#[derive(Clone, Debug)]
pub struct WriteContext {
    pub table_id: TableId,
    pub kind: WriteOpKind,
}

/// Borrowed key/value mutation staged in a `volume::Transaction`.
#[derive(Clone, Debug)]
pub struct StagedMutation<'a> {
    pub key: &'a [u8],
    pub value: Option<&'a [u8]>,
}

/// Extension hook allowing `gamja-agent` (Slice 9C) to wire quorum `ReadFence` and
/// Tier 1 `ApprovalJournal` replication without introducing a `pool` dependency here.
pub trait DurabilityBridge: Send + Sync {
    /// Enforces linearizability (e.g., quorum `ReadFence`) before serving `ConsistentRead: true`.
    fn read_fence(&self, table_id: TableId, pk_bytes: Option<&[u8]>) -> Result<()> {
        let _ = (table_id, pk_bytes);
        Ok(())
    }

    /// Gates a mutation before acquiring a local `volume::Store` write transaction.
    fn before_write(&self, ctx: &WriteContext) -> Result<()> {
        let _ = ctx;
        Ok(())
    }

    /// Observes/replicates staged mutations before transaction commit.
    fn on_tx_staged(&self, ctx: &WriteContext, mutations: &[StagedMutation<'_>]) -> Result<()> {
        let _ = (ctx, mutations);
        Ok(())
    }

    /// Invoked after a `volume::Store` transaction commits at `generation`.
    fn after_commit(&self, ctx: &WriteContext, generation: u64) -> Result<()> {
        let _ = (ctx, generation);
        Ok(())
    }
}

/// Default local-only [`DurabilityBridge`] used when running `TableEngine` standalone.
#[derive(Debug, Default)]
pub struct NoopDurabilityBridge;

impl DurabilityBridge for NoopDurabilityBridge {}

#[derive(Default)]
pub(crate) struct AtomicTableOps {
    pub read_ops: AtomicU64,
    pub write_ops: AtomicU64,
    pub vector_queries: AtomicU64,
}

/// Embedded DynamoDB-compatible ordered NoSQL + IVF-quantized vector engine backed by `volume::Store`.
#[derive(Clone)]
pub struct TableEngine {
    pub(crate) store: Arc<Store>,
    pub(crate) bridge: Arc<dyn DurabilityBridge>,
    pub(crate) default_partition_id: PartitionId,
    pub(crate) write_timeout: Duration,
    pub(crate) now_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    schemas: Arc<RwLock<BTreeMap<TableId, Arc<TableSchema>>>>,
    names: Arc<RwLock<BTreeMap<String, TableId>>>,
    ops: Arc<RwLock<BTreeMap<TableId, Arc<AtomicTableOps>>>>,
}

impl TableEngine {
    /// Opens a `TableEngine` atop `store` using [`NoopDurabilityBridge`].
    pub fn new(store: Arc<Store>) -> Self {
        Self::with_bridge(store, Arc::new(NoopDurabilityBridge))
    }

    /// Opens a `TableEngine` atop `store` with a custom [`DurabilityBridge`].
    pub fn with_bridge(store: Arc<Store>, bridge: Arc<dyn DurabilityBridge>) -> Self {
        Self {
            store,
            bridge,
            default_partition_id: PartitionId(1),
            write_timeout: Duration::from_secs(10),
            now_ms: Arc::new(system_now_ms),
            schemas: Arc::new(RwLock::new(BTreeMap::new())),
            names: Arc::new(RwLock::new(BTreeMap::new())),
            ops: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    /// Overrides the logical `PartitionId` stamped into emitted CDC events.
    pub fn with_partition_id(mut self, partition_id: PartitionId) -> Result<Self> {
        partition_id.validate()?;
        self.default_partition_id = partition_id;
        Ok(self)
    }

    /// Overrides the clock source (in epoch milliseconds) for deterministic tests.
    pub fn with_clock(mut self, now_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.now_ms = now_ms;
        self
    }

    /// Returns a handle to the underlying `volume::Store`.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Returns a handle to the configured [`DurabilityBridge`].
    pub fn bridge(&self) -> &Arc<dyn DurabilityBridge> {
        &self.bridge
    }

    /// Creates a new logical table and persists its validated `TableSchema`.
    pub fn create_table(&self, schema: &TableSchema) -> Result<()> {
        schema.validate()?;
        let ctx = WriteContext {
            table_id: schema.id,
            kind: WriteOpKind::CreateTable,
        };
        self.bridge.before_write(&ctx)?;

        let encoded = encode_table_schema(schema)?;
        let global_id_key = global_table_id_key(schema.id)?;
        let global_name_key = global_table_name_key(&schema.name)?;
        let local_schema_key = keys::meta_key(schema.id, b"schema")?;
        let cdc_seq_key = keys::meta_key(schema.id, b"cdc_seq")?;
        let cdc_ack_key = keys::meta_key(schema.id, b"cdc_ack")?;
        let counters_key = keys::meta_key(schema.id, b"counters")?;
        let split_key = keys::meta_key(schema.id, b"split_state")?;
        let id_bytes = schema.id.get().to_be_bytes();
        let zero_u64 = 0u64.to_be_bytes();
        let counters_bytes = TableCounters::default().encode();
        let split_bytes = codec::SplitFenceState::default().encode()?;

        self.store.transaction_wait(self.write_timeout, |tx| {
            if tx.get(&global_id_key)?.is_some() || tx.get(&global_name_key)?.is_some() {
                return Err(Error::Conflict("table id or name already exists".into()));
            }
            tx.put(&global_id_key, &encoded)?;
            tx.put(&global_name_key, &id_bytes)?;
            tx.put(&local_schema_key, &encoded)?;
            tx.put(&cdc_seq_key, &zero_u64)?;
            tx.put(&cdc_ack_key, &zero_u64)?;
            tx.put(&counters_key, &counters_bytes)?;
            tx.put(&split_key, &split_bytes)?;
            Ok(())
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;

        let arc = Arc::new(schema.clone());
        self.schemas.write().insert(schema.id, arc);
        self.names.write().insert(schema.name.clone(), schema.id);
        Ok(())
    }

    /// Looks up a table schema by `TableId` (cached in memory, loaded from `volume::Snapshot` on miss).
    pub fn get_table_schema(&self, table_id: TableId) -> Result<Arc<TableSchema>> {
        table_id.validate()?;
        if let Some(cached) = self.schemas.read().get(&table_id) {
            return Ok(cached.clone());
        }
        let snap = self.store.snapshot()?;
        let raw = snap
            .get(&keys::meta_key(table_id, b"schema")?)?
            .ok_or(Error::NotFound)?;
        let schema = Arc::new(decode_table_schema(&raw)?);
        self.schemas.write().insert(table_id, schema.clone());
        self.names.write().insert(schema.name.clone(), table_id);
        Ok(schema)
    }

    /// Looks up a table schema by validated `TableName`.
    pub fn get_table_schema_by_name(&self, name: &TableName) -> Result<Arc<TableSchema>> {
        if let Some(&id) = self.names.read().get(name.as_str()) {
            return self.get_table_schema(id);
        }
        let snap = self.store.snapshot()?;
        let raw_id = snap
            .get(&global_table_name_key(name.as_str())?)?
            .ok_or(Error::NotFound)?;
        if raw_id.len() != 8 {
            return Err(codec::corrupt("invalid table_name id pointer"));
        }
        let id = TableId(u64::from_be_bytes(raw_id.as_ref().try_into().unwrap()));
        self.get_table_schema(id)
    }

    /// Lists all persisted table schemas in ascending `TableId` order.
    pub fn list_tables(&self) -> Result<Vec<TableSchema>> {
        let snap = self.store.snapshot()?;
        let prefix = keys::global_meta_key(b"tables/")?;
        let mut out = Vec::new();
        store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |_k, v| {
            out.push(decode_table_schema(v)?);
            Ok(true)
        })?;
        Ok(out)
    }

    pub(crate) fn ops_counter(&self, table_id: TableId) -> Arc<AtomicTableOps> {
        if let Some(existing) = self.ops.read().get(&table_id) {
            return existing.clone();
        }
        let mut map = self.ops.write();
        map.entry(table_id)
            .or_insert_with(|| Arc::new(AtomicTableOps::default()))
            .clone()
    }

    pub(crate) fn record_read(&self, table_id: TableId) {
        self.ops_counter(table_id)
            .read_ops
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_write(&self, table_id: TableId) {
        self.ops_counter(table_id)
            .write_ops
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_vector_query(&self, table_id: TableId) {
        self.ops_counter(table_id)
            .vector_queries
            .fetch_add(1, Ordering::Relaxed);
    }
}

impl TablePort for TableEngine {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.put_item_impl(req)
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.get_item_impl(req)
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.update_item_impl(req)
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.delete_item_impl(req)
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.query_impl(req)
    }

    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        self.scan_impl(req)
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.batch_get_impl(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.batch_write_impl(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.transact_write_impl(req)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.prepare_transact_item_impl(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.commit_transact_impl(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.abort_transact_impl(req)
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        let _schema = self.get_table_schema(table_id)?;
        let snap = self.store.snapshot()?;
        let counters = match snap.get(&keys::meta_key(table_id, b"counters")?)? {
            Some(raw) => TableCounters::decode(&raw)?,
            None => TableCounters::default(),
        };
        let ops = self.ops_counter(table_id);
        Ok(TableMetricsSnapshot {
            table_id,
            item_count: counters.item_count,
            total_bytes: counters.total_bytes,
            read_ops_total: ops.read_ops.load(Ordering::Relaxed),
            write_ops_total: ops.write_ops.load(Ordering::Relaxed),
            vector_queries_total: ops.vector_queries.load(Ordering::Relaxed),
            cdc_events_pending: counters.cdc_events_pending,
            captured_at_ms: (self.now_ms)(),
        })
    }
}

impl VectorSearchPort for TableEngine {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        self.vector_query_impl(req)
    }

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        req.validate()?;
        VectorCompactor::new(self).compact_once(req.table_id, &req.index_name)
    }
}

impl StreamConsumerPort for TableEngine {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        GsiApplier::new(self).poll_cdc(req)
    }

    fn ack_cdc(&self, req: &AckCdcReq) -> Result<()> {
        GsiApplier::new(self).ack_cdc(req)
    }
}

fn global_table_id_key(table_id: TableId) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(15);
    suffix.extend_from_slice(b"tables/");
    suffix.extend_from_slice(&table_id.get().to_be_bytes());
    keys::global_meta_key(&suffix)
}

fn global_table_name_key(name: &str) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(12 + name.len());
    suffix.extend_from_slice(b"table_names/");
    suffix.extend_from_slice(name.as_bytes());
    keys::global_meta_key(&suffix)
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
