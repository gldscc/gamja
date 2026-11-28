//! Agent-hosted Table & Vector runtime atop `volume::Store`, Tier 1 `pool::approval::Runtime`,
//! and Phase 7C `TaskSupervisor` background workers.

mod auto_rag;
mod branch;
mod bridge;
mod cold_tier;
mod embedder;
mod metrics;
mod workers;

pub use auto_rag::{
    AUTO_RAG_STATE_NS, AutoRagObjectReader, AutoRagQueueStats, AutoRagRuntime, AutoRagStateHandler,
    CatalogAutoRagObjectReader, DEFAULT_AUTO_RAG_BATCH_LIMIT, DEFAULT_AUTO_RAG_QUEUE_CAPACITY,
};
pub use branch::{BRANCH_TABLE_STATE_NS, BranchTableStateHandler};
pub use bridge::PoolDurabilityBridge;
pub use cold_tier::{InMemoryManifestStore, PoolColdVectorTier};
pub use embedder::HttpChunkEmbedder;
pub use metrics::{TableRuntimeMetrics, TableRuntimeMetricsSnapshot};
pub use workers::{GsiRecordSink, NoopGsiRecordSink};

use crate::agent::ActiveMaintenanceTracker;
use crate::catalog::Catalog;
use contracts::{
    ObjectService,
    auto_rag::{AutoRagDlqEntry, AutoRagPolicy, AutoRagStats, AutoRagStatusReply},
    events::CloudEvent,
    replication::ReplicaGroupId,
    table::{
        AbortTransactReq, AckCdcReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
        GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq,
        MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp,
        PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp, StreamConsumerPort,
        TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp,
        VectorSearchPort,
    },
};
use model::{Error, Result};
use pool::approval::Runtime;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use table::engine::{TableEngine, codec::SplitFenceState};
use transport::{TableSplitPort, TableTelemetryMetrics};
use volume::Store;

/// Scheduling and batching parameters for agent-hosted table background workers.
#[derive(Clone, Debug)]
pub struct TableRuntimeConfig {
    pub partition_id: PartitionId,
    pub group_id: ReplicaGroupId,
    pub ttl_reap_interval: Duration,
    pub ttl_batch_limit: usize,
    pub vector_compact_interval: Duration,
    pub gsi_apply_interval: Duration,
    pub gsi_batch_limit: usize,
    pub auto_rag_poll_interval: Duration,
    pub auto_rag_queue_capacity: usize,
    pub auto_rag_batch_limit: usize,
}

impl Default for TableRuntimeConfig {
    fn default() -> Self {
        Self {
            partition_id: PartitionId(1),
            group_id: ReplicaGroupId([1; 16]),
            ttl_reap_interval: Duration::from_secs(5),
            ttl_batch_limit: 64,
            vector_compact_interval: Duration::from_secs(10),
            gsi_apply_interval: Duration::from_secs(1),
            gsi_batch_limit: 64,
            auto_rag_poll_interval: Duration::from_millis(50),
            auto_rag_queue_capacity: DEFAULT_AUTO_RAG_QUEUE_CAPACITY,
            auto_rag_batch_limit: DEFAULT_AUTO_RAG_BATCH_LIMIT,
        }
    }
}

/// Hosts `TableEngine` with Tier 1 `Runtime` durability bridging and Prometheus telemetry.
pub struct TableRuntime {
    pub(crate) store: Arc<Store>,
    pub(crate) engine: TableEngine,
    pub(crate) runtime: Arc<Runtime>,
    pub(crate) bridge: Arc<PoolDurabilityBridge>,
    pub(crate) metrics: Arc<TableRuntimeMetrics>,
    pub(crate) config: TableRuntimeConfig,
    pub(crate) gsi_sink: Arc<dyn GsiRecordSink>,
    pub(crate) maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    pub(crate) auto_rag: Arc<AutoRagRuntime>,
}

impl TableRuntime {
    /// Opens a `TableRuntime` backed by `store` and Tier 1 `runtime`.
    pub fn open(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
    ) -> Result<Arc<Self>> {
        Self::open_with_gsi_sink(store, runtime, config, Arc::new(NoopGsiRecordSink))
    }

    /// Opens a `TableRuntime` with a custom [`GsiRecordSink`] for async GSI materialization.
    pub fn open_with_gsi_sink(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
        gsi_sink: Arc<dyn GsiRecordSink>,
    ) -> Result<Arc<Self>> {
        Self::open_with_maintenance(store, runtime, config, gsi_sink, None)
    }

    pub fn open_with_maintenance(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
        gsi_sink: Arc<dyn GsiRecordSink>,
        maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    ) -> Result<Arc<Self>> {
        config.partition_id.validate()?;
        config.group_id.validate()?;
        let bridge = Arc::new(PoolDurabilityBridge::new(runtime.clone()));
        let engine = TableEngine::with_bridge(Arc::clone(&store), bridge.clone())
            .with_partition_id(config.partition_id)?;
        let metrics = Arc::new(TableRuntimeMetrics::default());
        metrics.refresh_inventory(&engine);
        let auto_rag = Arc::new(AutoRagRuntime::new(
            engine.clone(),
            config.auto_rag_queue_capacity,
        ));
        Ok(Arc::new(Self {
            store,
            engine,
            runtime,
            bridge,
            metrics,
            config,
            gsi_sink,
            maintenance,
            auto_rag,
        }))
    }

    pub fn auto_rag(&self) -> &Arc<AutoRagRuntime> {
        &self.auto_rag
    }

    pub fn attach_auto_rag_objects(&self, catalog: Arc<Catalog>, objects: Arc<dyn ObjectService>) {
        self.auto_rag
            .attach_object_reader(Arc::new(CatalogAutoRagObjectReader::new(catalog, objects)));
    }

    pub fn upsert_auto_rag_policy(&self, policy: &AutoRagPolicy) -> Result<()> {
        self.auto_rag.upsert_policy(policy)
    }

    pub fn ensure_auto_rag_table(
        &self,
        table_id: TableId,
        policy: &AutoRagPolicy,
    ) -> Result<TableSchema> {
        let schema = self.auto_rag.ensure_table(table_id, policy)?;
        self.metrics.refresh_inventory(&self.engine);
        Ok(schema)
    }

    pub fn get_auto_rag_policy(&self, policy_id: &str) -> Result<Option<AutoRagPolicy>> {
        self.auto_rag.get_policy(policy_id)
    }

    pub fn list_auto_rag_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        self.auto_rag.list_policies_masked()
    }

    pub fn delete_auto_rag_policy(&self, policy_id: &str) -> Result<()> {
        self.auto_rag.delete_policy(policy_id)
    }

    pub fn auto_rag_stats(&self, policy_id: &str) -> Result<AutoRagStats> {
        self.auto_rag.stats(policy_id)
    }

    pub fn list_auto_rag_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        self.auto_rag.list_dlq(policy_id)
    }

    pub fn auto_rag_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        self.auto_rag.status(policy_id)
    }

    pub fn replay_auto_rag_dlq(
        &self,
        policy_id: Option<&str>,
        limit: usize,
    ) -> Result<table::auto_rag::ReplayDlqReport> {
        let report = self.auto_rag.replay_dlq(policy_id, limit)?;
        self.metrics.refresh_inventory(&self.engine);
        Ok(report)
    }

    pub fn enqueue_auto_rag_cloud_event(
        &self,
        event: CloudEvent,
        payload: Option<Vec<u8>>,
    ) -> Result<bool> {
        self.auto_rag.enqueue_cloud_event(event, payload)
    }

    pub fn drain_auto_rag_once(&self) -> Result<usize> {
        let n = self.auto_rag.drain_pending()?;
        if n > 0 {
            self.metrics.refresh_inventory(&self.engine);
        }
        Ok(n)
    }

    pub fn auto_rag_queue_stats(&self) -> AutoRagQueueStats {
        self.auto_rag.queue_stats()
    }

    pub fn engine(&self) -> &TableEngine {
        &self.engine
    }

    pub fn pool_runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    pub fn bridge(&self) -> &Arc<PoolDurabilityBridge> {
        &self.bridge
    }

    pub fn metrics(&self) -> &Arc<TableRuntimeMetrics> {
        &self.metrics
    }

    pub fn metrics_snapshot(&self) -> TableRuntimeMetricsSnapshot {
        self.metrics.sync_vector_perf(&self.engine);
        self.metrics.snapshot()
    }

    /// Builds a `:9090` [`TableTelemetryMetrics`] snapshot combining `:7000` RPC counters,
    /// background worker counters, and lock-free MVCC snapshot inventory.
    pub fn telemetry_snapshot(&self, rpc_table: TableTelemetryMetrics) -> TableTelemetryMetrics {
        self.metrics.build_telemetry(&self.engine, rpc_table)
    }

    pub fn create_table(&self, schema: &TableSchema) -> Result<()> {
        let started = Instant::now();
        let res = self.engine.create_table(schema);
        self.metrics
            .record_write(started.elapsed().as_nanos() as u64, res.is_ok());
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    pub fn delete_table(&self, table_id: TableId) -> Result<()> {
        let res = self.timed_write(|| self.engine.delete_table(table_id));
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    pub fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine.get_table_schema(table_id).map(|s| (*s).clone())
    }

    pub fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.engine
            .get_table_schema_by_name(name)
            .map(|s| (*s).clone())
    }

    pub fn list_tables(&self) -> Result<Vec<TableSchema>> {
        self.engine.list_tables()
    }

    pub fn split_state(&self, table_id: TableId) -> Result<SplitFenceState> {
        self.engine.split_state(table_id)
    }

    fn timed_read<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let started = Instant::now();
        let res = f();
        self.metrics
            .record_read(started.elapsed().as_nanos() as u64, res.is_ok());
        res
    }

    fn timed_write<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let started = Instant::now();
        let res = f();
        self.metrics
            .record_write(started.elapsed().as_nanos() as u64, res.is_ok());
        res
    }
}

impl TablePort for TableRuntime {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.timed_write(|| self.engine.put_item(req))
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.timed_read(|| self.engine.get_item(req))
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.timed_write(|| self.engine.update_item(req))
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.timed_write(|| self.engine.delete_item(req))
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.timed_read(|| self.engine.query(req))
    }

    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        self.timed_read(|| self.engine.scan(req))
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.timed_read(|| self.engine.batch_get(req))
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.timed_write(|| self.engine.batch_write(req))
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.timed_write(|| self.engine.transact_write(req))
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.timed_write(|| self.engine.prepare_transact_item(req))
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.timed_write(|| self.engine.commit_transact(req))
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.timed_write(|| self.engine.abort_transact(req))
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.timed_read(|| self.engine.table_metrics(table_id))
    }
}

impl VectorSearchPort for TableRuntime {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        let started = Instant::now();
        let res = self.engine.vector_query(req);
        self.metrics.record_vector_query(
            started.elapsed().as_nanos() as u64,
            req.oversample,
            req.nprobe,
            res.is_ok(),
        );
        self.metrics.sync_vector_perf(&self.engine);
        res
    }

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        let started = Instant::now();
        let res = self.engine.compact_vectors(req);
        let (compacted, seg_bytes) = res
            .as_ref()
            .map_or((0, 0), |r| (r.compacted_vectors, r.segment_bytes));
        self.metrics.record_vector_compaction(
            compacted,
            seg_bytes,
            started.elapsed().as_nanos() as u64,
            res.is_ok(),
            false,
        );
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        let started = Instant::now();
        let res = self.engine.hybrid_query(req);
        self.metrics.record_vector_query(
            started.elapsed().as_nanos() as u64,
            None,
            req.nprobe,
            res.is_ok(),
        );
        self.metrics.sync_vector_perf(&self.engine);
        res
    }

    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        let started = Instant::now();
        let res = self.engine.multi_vector_query(req);
        self.metrics.record_vector_query(
            started.elapsed().as_nanos() as u64,
            None,
            None,
            res.is_ok(),
        );
        self.metrics.sync_vector_perf(&self.engine);
        res
    }
}

impl StreamConsumerPort for TableRuntime {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        self.timed_read(|| self.engine.poll_cdc(req))
    }

    fn ack_cdc(&self, req: &AckCdcReq) -> Result<()> {
        self.timed_write(|| self.engine.ack_cdc(req))
    }
}

impl PartitionDirectoryPort for TableRuntime {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.timed_read(|| self.engine.get_table_schema(table_id).map(|s| (*s).clone()))
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.timed_read(|| {
            self.engine
                .get_table_schema_by_name(name)
                .map(|s| (*s).clone())
        })
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.timed_read(|| {
            let _schema = self.engine.get_table_schema(table_id)?;
            let fence = self.engine.split_state(table_id)?;
            let snap = PartitionDirectorySnapshot {
                table_id,
                epoch: fence.epoch.max(1),
                partitions: vec![PartitionRange {
                    id: self.config.partition_id,
                    table_id,
                    start_key: fence.start_pk,
                    end_key: fence.end_pk,
                    group_id: self.config.group_id,
                    epoch: fence.epoch.max(1),
                }],
            };
            snap.validate()?;
            Ok(snap)
        })
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        let dir = self.get_directory(table_id)?;
        dir.locate(pk_bytes).cloned()
    }
}

impl TableSplitPort for TableRuntime {
    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.runtime.require_healthy()?;
        self.timed_read(|| {
            self.engine
                .find_median_split_key(table_id, start_pk, end_pk)
        })
    }

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.runtime.require_healthy()?;
        self.timed_read(|| {
            self.engine
                .export_range_snapshot(table_id, start_pk, end_pk)
        })
    }

    fn import_range_snapshot(&self, bytes: &[u8]) -> Result<usize> {
        let res = self.timed_write(|| self.engine.import_range_snapshot(bytes));
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    fn seal_split_range(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<u64> {
        let res = self.timed_write(|| self.engine.seal_split_range(table_id, start_pk, end_pk));
        if res.is_ok() {
            self.metrics.record_split();
        }
        res
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        schema.validate()?;
        self.runtime.require_healthy()?;
        match self.engine.get_table_schema(schema.id) {
            Ok(existing) => {
                if *existing == *schema {
                    return Ok(());
                }
                return Err(Error::Conflict(
                    "table id already exists with a different schema".into(),
                ));
            }
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
        match self.create_table(schema) {
            Ok(()) => Ok(()),
            Err(Error::Conflict(msg)) => match self.engine.get_table_schema(schema.id) {
                Ok(existing) if *existing == *schema => Ok(()),
                _ => Err(Error::Conflict(msg)),
            },
            Err(err) => Err(err),
        }
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        match self.delete_table(table_id) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

/// Maps split-range `Error::Conflict` into an explicit error check helper for callers.
pub fn is_split_range_conflict(err: &Error) -> bool {
    matches!(err, Error::Conflict(msg) if msg.contains("split range"))
}
