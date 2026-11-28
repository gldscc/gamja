//! Embedded `volume::Store` table + hybrid vector storage engine.

pub mod branch;
pub mod branch_search;
pub(crate) mod branch_view;
pub mod bridge;
pub mod codec;
pub mod codec_tx_cdc;
pub mod hybrid_cache;
pub mod hybrid_codec;
pub mod hybrid_proj;
pub mod hybrid_search;
pub mod pipeline;
pub mod projection;
pub mod scanner;
pub mod sparse_ops;
pub mod sparse_tiering;
pub mod split;
pub mod store_io;
pub mod tx_2pc;
pub mod vector_search;
pub mod vector_tiering;
pub mod write_tx;

use crate::{
    engine::{
        codec::TableCounters,
        hybrid_cache::{MultiVectorIndexCache, PayloadIndexCache, SparseIndexCache},
        vector_tiering::{
            AtomicVectorPerfMetrics, ColdPostingCache, ColdSparseCache, ColdVectorTierPort,
            DEFAULT_COLD_CACHE_BYTES, VectorPerfMetricsSnapshot,
        },
    },
    keys,
    workers::{GsiApplier, SpfreshMaintainer},
};
use contracts::table::{
    AbortTransactReq, AckCdcReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
    CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
    GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq,
    MultiVectorQueryResp, PartitionId, PollCdcReq, PollCdcResp, PrepareTransactReq,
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

pub use bridge::{
    DurabilityBridge, NoopDurabilityBridge, StagedMutation, WriteContext, WriteOpKind,
};

#[derive(Default)]
pub(crate) struct AtomicTableOps {
    pub read_ops: AtomicU64,
    pub write_ops: AtomicU64,
    pub vector_queries: AtomicU64,
}

pub(crate) type SpfreshIndexCache =
    Arc<RwLock<BTreeMap<(TableId, u32), Arc<vector_search::CachedSpfreshIndex>>>>;
pub(crate) type SpfreshGenMap =
    Arc<RwLock<BTreeMap<(TableId, u32), Arc<vector_search::SpfreshIndexGeneration>>>>;
pub(crate) type VecDeltaTrackerMap =
    Arc<RwLock<BTreeMap<(TableId, u32), Arc<vector_search::VecDeltaTracker>>>>;

/// Embedded DynamoDB-compatible ordered NoSQL + SPFresh vector engine backed by `volume::Store`.
#[derive(Clone)]
pub struct TableEngine {
    pub(crate) store: Arc<Store>,
    pub(crate) bridge: Arc<dyn DurabilityBridge>,
    pub(crate) default_partition_id: PartitionId,
    pub(crate) write_timeout: Duration,
    pub(crate) now_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub(crate) write_lock: Arc<parking_lot::Mutex<()>>,
    pub(crate) vector_maint_lock: Arc<parking_lot::Mutex<()>>,
    schemas: Arc<RwLock<BTreeMap<TableId, Arc<TableSchema>>>>,
    names: Arc<RwLock<BTreeMap<String, TableId>>>,
    ops: Arc<RwLock<BTreeMap<TableId, Arc<AtomicTableOps>>>>,
    pub(crate) spfresh_indexes: SpfreshIndexCache,
    pub(crate) spfresh_gens: SpfreshGenMap,
    pub(crate) vec_delta_trackers: VecDeltaTrackerMap,
    pub(crate) payload_indexes: PayloadIndexCache,
    pub(crate) sparse_indexes: SparseIndexCache,
    pub(crate) multivec_indexes: MultiVectorIndexCache,
    pub(crate) cold_tier: Option<Arc<dyn ColdVectorTierPort>>,
    pub(crate) cold_cache: Arc<ColdPostingCache>,
    pub(crate) cold_sparse_cache: Arc<ColdSparseCache>,
    pub(crate) vector_perf: Arc<AtomicVectorPerfMetrics>,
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
            write_lock: Arc::new(parking_lot::Mutex::new(())),
            vector_maint_lock: Arc::new(parking_lot::Mutex::new(())),
            schemas: Arc::new(RwLock::new(BTreeMap::new())),
            names: Arc::new(RwLock::new(BTreeMap::new())),
            ops: Arc::new(RwLock::new(BTreeMap::new())),
            spfresh_indexes: Arc::new(RwLock::new(BTreeMap::new())),
            spfresh_gens: Arc::new(RwLock::new(BTreeMap::new())),
            vec_delta_trackers: Arc::new(RwLock::new(BTreeMap::new())),
            payload_indexes: Arc::new(RwLock::new(BTreeMap::new())),
            sparse_indexes: Arc::new(RwLock::new(BTreeMap::new())),
            multivec_indexes: Arc::new(RwLock::new(BTreeMap::new())),
            cold_tier: None,
            cold_cache: Arc::new(ColdPostingCache::new(DEFAULT_COLD_CACHE_BYTES)),
            cold_sparse_cache: Arc::new(ColdSparseCache::new(DEFAULT_COLD_CACHE_BYTES)),
            vector_perf: Arc::new(AtomicVectorPerfMetrics::default()),
        }
    }

    /// Attaches a Cold Tier 2 `LRC(12,2,2)` range-read port for seamless Tier 2 vector queries.
    pub fn with_cold_tier(mut self, tier: Arc<dyn ColdVectorTierPort>) -> Self {
        self.cold_tier = Some(tier);
        self
    }

    /// Configures the byte budget for the bounded S3-FIFO Cold Tier 2 posting cache.
    pub fn with_cold_cache_bytes(mut self, max_bytes: usize) -> Self {
        self.cold_cache = Arc::new(ColdPostingCache::new(max_bytes));
        self.cold_sparse_cache = Arc::new(ColdSparseCache::new(max_bytes));
        self
    }

    /// Returns the attached Cold Tier 2 vector port, if any.
    pub fn cold_tier(&self) -> Option<&Arc<dyn ColdVectorTierPort>> {
        self.cold_tier.as_ref()
    }

    /// Returns lock-free atomic vector performance counters for this engine.
    pub fn atomic_vector_perf_metrics(&self) -> &Arc<AtomicVectorPerfMetrics> {
        &self.vector_perf
    }

    /// Captures a point-in-time snapshot of all vector performance counters, including
    /// active per-index `MicroBatchFusion` counters.
    pub fn vector_perf_metrics(&self) -> VectorPerfMetricsSnapshot {
        let mut snap = self.vector_perf.snapshot();
        for cached in self.spfresh_indexes.read().values() {
            let ms = cached.microbatch.stats();
            snap.microbatch_fused_batches_total = snap
                .microbatch_fused_batches_total
                .saturating_add(ms.fused_batches);
            snap.microbatch_fused_queries_total = snap
                .microbatch_fused_queries_total
                .saturating_add(ms.fused_queries);
            snap.microbatch_bypassed_total = snap
                .microbatch_bypassed_total
                .saturating_add(ms.bypassed_count);
        }
        snap
    }

    /// Captures aggregated [`vector::spfresh::MicroBatchStats`] across active and retired indexes.
    pub fn microbatch_stats(&self) -> vector::spfresh::MicroBatchStats {
        let snap = self.vector_perf_metrics();
        vector::spfresh::MicroBatchStats {
            total_queries: snap
                .microbatch_bypassed_total
                .saturating_add(snap.microbatch_fused_queries_total),
            bypassed_count: snap.microbatch_bypassed_total,
            fused_batches: snap.microbatch_fused_batches_total,
            fused_queries: snap.microbatch_fused_queries_total,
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

        self.execute_write_tx(schema.id, &ctx, |tx| {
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
        for vidx in &schema.vector_indexes {
            let vidx_id = keys::deterministic_index_id(&vidx.name);
            self.spfresh_gen_state(schema.id, vidx_id).bump();
            self.vec_delta_tracker(schema.id, vidx_id).reset_unknown();
        }
        Ok(())
    }

    /// Deletes a logical table, its global directory pointers, and all persisted `\x82tbl/<id>/` keys.
    pub fn delete_table(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::DeleteTable,
        };
        self.bridge.before_write(&ctx)?;

        let schema_name = {
            let _guard = self.write_lock.lock();
            let snap = self.store.snapshot()?;
            let local_schema_key = keys::meta_key(table_id, b"schema")?;
            let raw_schema = snap.get(&local_schema_key)?.ok_or(Error::NotFound)?;
            let schema = decode_table_schema(&raw_schema)?;

            let global_id_key = global_table_id_key(table_id)?;
            let global_name_key = global_table_name_key(&schema.name)?;
            let prefix = keys::table_prefix(table_id)?;
            let vec_ext_prefix = keys::vec_list_extent_table_prefix(table_id)?;
            let raw_ext_prefix = keys::vec_raw_extent_table_prefix(table_id)?;
            let sparse_ext_prefix = keys::sparse_extent_table_prefix(table_id)?;
            let mv_ext_prefix = keys::mv_extent_table_prefix(table_id)?;
            let mut data_keys = Vec::new();
            let mut deleted_extent_bytes = 0u64;
            store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |k, _v| {
                if k != local_schema_key.as_slice() {
                    data_keys.push(k.to_vec());
                }
                Ok(true)
            })?;
            for ext_pfx in [
                &vec_ext_prefix,
                &raw_ext_prefix,
                &sparse_ext_prefix,
                &mv_ext_prefix,
            ] {
                store_io::scan_snapshot_prefix(&snap, ext_pfx, None, true, |k, v| {
                    if let Ok(ext) = volume::extent::ExtentRef::decode(v) {
                        deleted_extent_bytes =
                            deleted_extent_bytes.saturating_add(u64::from(ext.byte_len));
                    }
                    data_keys.push(k.to_vec());
                    Ok(true)
                })?;
            }
            drop(snap);

            let max_ops = (self.store.limits().write_limit().operations / 2).max(16);
            let max_bytes = (self.store.limits().max_transfer_bytes / 2).max(64 * 1024);
            let mut pos = 0usize;
            loop {
                let snap = self.store.snapshot()?;
                let mut wtx = write_tx::TableWriteTx::new(snap);
                while pos < data_keys.len() {
                    let k = &data_keys[pos];
                    if wtx.staged_len() >= max_ops.saturating_sub(3)
                        || (wtx.staged_len() > 0
                            && wtx.estimated_tkv1_bytes() + k.len() + 8 >= max_bytes)
                    {
                        break;
                    }
                    wtx.delete(k)?;
                    pos += 1;
                }
                if pos == data_keys.len() {
                    wtx.delete(&local_schema_key)?;
                    wtx.delete(&global_id_key)?;
                    wtx.delete(&global_name_key)?;
                }
                self.commit_write_tx_locked(table_id, &ctx, wtx)?;
                if pos == data_keys.len() {
                    break;
                }
            }
            self.vector_perf
                .adjust_hot_extent_bytes(0, deleted_extent_bytes);
            schema.name
        };

        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.schemas.write().remove(&table_id);
        self.names.write().remove(&schema_name);
        self.ops.write().remove(&table_id);
        self.spfresh_indexes
            .write()
            .retain(|&(tid, _), _| tid != table_id);
        {
            let mut gens = self.spfresh_gens.write();
            for (&(tid, _), state) in gens.iter() {
                if tid == table_id {
                    state.bump();
                }
            }
            gens.retain(|&(tid, _), _| tid != table_id);
        }
        {
            let mut trackers = self.vec_delta_trackers.write();
            for (&(tid, _), tracker) in trackers.iter() {
                if tid == table_id {
                    tracker.reset_unknown();
                }
            }
            trackers.retain(|&(tid, _), _| tid != table_id);
        }
        self.payload_indexes.write().remove(&table_id);
        self.sparse_indexes
            .write()
            .retain(|&(tid, _), _| tid != table_id);
        self.multivec_indexes
            .write()
            .retain(|&(tid, _), _| tid != table_id);
        self.cold_cache.invalidate_table(table_id);
        self.cold_sparse_cache.invalidate_table(table_id);
        Ok(())
    }

    /// Looks up a table schema by `TableId` (cached in memory, verified against `volume::Snapshot`).
    pub fn get_table_schema(&self, table_id: TableId) -> Result<Arc<TableSchema>> {
        table_id.validate()?;
        let snap = self.store.snapshot()?;
        self.get_table_schema_from_snap(&snap, table_id)
    }

    pub(crate) fn get_table_schema_from_snap(
        &self,
        snap: &volume::Snapshot,
        table_id: TableId,
    ) -> Result<Arc<TableSchema>> {
        table_id.validate()?;
        let schema_key = keys::meta_key(table_id, b"schema")?;
        let cached = self.schemas.read().get(&table_id).cloned();
        if let Some(cached) = cached {
            if snap.get(&schema_key)?.is_some() {
                return Ok(cached);
            }
            self.schemas.write().remove(&table_id);
            self.names.write().remove(&cached.name);
            return Err(Error::NotFound);
        }
        let raw = snap.get(&schema_key)?.ok_or(Error::NotFound)?;
        let schema = Arc::new(decode_table_schema(&raw)?);
        self.schemas.write().insert(table_id, schema.clone());
        self.names.write().insert(schema.name.clone(), table_id);
        Ok(schema)
    }

    /// Looks up a table schema by validated `TableName`.
    pub fn get_table_schema_by_name(&self, name: &TableName) -> Result<Arc<TableSchema>> {
        let cached_id = self.names.read().get(name.as_str()).copied();
        if let Some(id) = cached_id {
            match self.get_table_schema(id) {
                Ok(schema) if schema.name == name.as_str() => return Ok(schema),
                Ok(_) | Err(Error::NotFound) => {
                    self.names.write().remove(name.as_str());
                }
                Err(err) => return Err(err),
            }
        }
        let snap = self.store.snapshot()?;
        let raw_id = snap
            .get(&global_table_name_key(name.as_str())?)?
            .ok_or(Error::NotFound)?;
        if raw_id.len() != 8 {
            return Err(codec::corrupt("invalid table_name id pointer"));
        }
        let id = TableId(model::binary::read_u64_be(raw_id.as_ref())?);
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

    pub(crate) fn spfresh_gen_state(
        &self,
        table_id: TableId,
        vidx_id: u32,
    ) -> Arc<vector_search::SpfreshIndexGeneration> {
        if let Some(existing) = self.spfresh_gens.read().get(&(table_id, vidx_id)) {
            return Arc::clone(existing);
        }
        let mut map = self.spfresh_gens.write();
        Arc::clone(
            map.entry((table_id, vidx_id))
                .or_insert_with(|| Arc::new(vector_search::SpfreshIndexGeneration::default())),
        )
    }

    pub(crate) fn vec_delta_tracker(
        &self,
        table_id: TableId,
        vidx_id: u32,
    ) -> Arc<vector_search::VecDeltaTracker> {
        if let Some(existing) = self.vec_delta_trackers.read().get(&(table_id, vidx_id)) {
            return Arc::clone(existing);
        }
        let mut map = self.vec_delta_trackers.write();
        Arc::clone(
            map.entry((table_id, vidx_id))
                .or_insert_with(|| Arc::new(vector_search::VecDeltaTracker::new())),
        )
    }

    pub(crate) fn invalidate_spfresh_index(&self, table_id: TableId, vidx_id: u32) {
        let store_gen = self.store.generation().unwrap_or(0);
        self.spfresh_gen_state(table_id, vidx_id).bump_at(store_gen);
        self.spfresh_indexes.write().remove(&(table_id, vidx_id));
        self.cold_cache.invalidate_index(table_id, vidx_id);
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
        SpfreshMaintainer::new(self).maintain_once(req.table_id, &req.index_name)
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.hybrid_query_impl(req)
    }

    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        self.multi_vector_query_impl(req)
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
