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
use arc_swap::{ArcSwap, Guard};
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
use model::{CachePadded, Error, Result, ShardedCounter};
use parking_lot::{Mutex, MutexGuard};
use std::{
    borrow::Borrow,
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

/// Wait-free `ArcSwap<BTreeMap>` registry with serialized Copy-on-Write updates.
pub(crate) struct CowMap<K, V> {
    map: ArcSwap<BTreeMap<K, V>>,
    write_lock: Mutex<()>,
}

impl<K: Ord + Clone, V: Clone> CowMap<K, V> {
    pub(crate) fn new() -> Self {
        Self {
            map: ArcSwap::from_pointee(BTreeMap::new()),
            write_lock: Mutex::new(()),
        }
    }

    #[inline]
    pub(crate) fn load(&self) -> Guard<Arc<BTreeMap<K, V>>> {
        self.map.load()
    }

    pub(crate) fn insert(&self, key: K, value: V) {
        let _guard = self.write_lock.lock();
        let mut next = (**self.map.load()).clone();
        next.insert(key, value);
        self.map.store(Arc::new(next));
    }

    pub(crate) fn get_or_insert_with(&self, key: K, create: impl FnOnce() -> V) -> V {
        if let Some(existing) = self.map.load().get(&key) {
            return existing.clone();
        }
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if let Some(existing) = current.get(&key) {
            return existing.clone();
        }
        let value = create();
        let mut next = (**current).clone();
        next.insert(key, value.clone());
        self.map.store(Arc::new(next));
        value
    }

    pub(crate) fn insert_unless(
        &self,
        key: K,
        value: V,
        keep_existing: impl FnOnce(&V) -> bool,
    ) -> V {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if let Some(existing) = current.get(&key)
            && keep_existing(existing)
        {
            return existing.clone();
        }
        let mut next = (**current).clone();
        next.insert(key, value.clone());
        self.map.store(Arc::new(next));
        value
    }

    pub(crate) fn update_if(
        &self,
        should_update: impl FnOnce(&BTreeMap<K, V>) -> bool,
        mutate: impl FnOnce(&mut BTreeMap<K, V>),
    ) -> bool {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if !should_update(&current) {
            return false;
        }
        let mut next = (**current).clone();
        mutate(&mut next);
        self.map.store(Arc::new(next));
        true
    }

    pub(crate) fn remove(&self, key: &K) -> bool {
        self.remove_if(key, |_| true)
    }

    pub(crate) fn remove_if<Q: Ord + ?Sized>(&self, key: &Q, pred: impl FnOnce(&V) -> bool) -> bool
    where
        K: Borrow<Q>,
    {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if !current.get(key).is_some_and(pred) {
            return false;
        }
        let mut next = (**current).clone();
        next.remove(key);
        self.map.store(Arc::new(next));
        true
    }

    pub(crate) fn retain(&self, keep: impl Fn(&K, &V) -> bool) {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if current.iter().all(|(k, v)| keep(k, v)) {
            return;
        }
        let mut next = (**current).clone();
        next.retain(|k, v| keep(k, v));
        self.map.store(Arc::new(next));
    }
}

#[derive(Default)]
pub(crate) struct AtomicTableOps {
    pub read_ops: ShardedCounter,
    pub write_ops: ShardedCounter,
    pub vector_queries: ShardedCounter,
}

pub(crate) type SpfreshIndexCache =
    Arc<CowMap<(TableId, u32), Arc<vector_search::CachedSpfreshIndex>>>;
pub(crate) type SpfreshGenMap =
    Arc<CowMap<(TableId, u32), Arc<vector_search::SpfreshIndexGeneration>>>;
pub(crate) type VecDeltaTrackerMap =
    Arc<CowMap<(TableId, u32), Arc<vector_search::VecDeltaTracker>>>;

pub(crate) const WRITE_LOCK_SHARDS: usize = 64;
pub(crate) type WriteLockShards = [CachePadded<Mutex<()>>; WRITE_LOCK_SHARDS];

#[inline]
pub(crate) fn write_lock_shard_index(table_id: TableId) -> usize {
    (table_id.0 as usize) & (WRITE_LOCK_SHARDS - 1)
}

#[derive(Clone)]
struct CachedTableSchema {
    schema: Arc<TableSchema>,
    verified_snap_gen: u64,
    ddl_epoch: u64,
}

/// Embedded DynamoDB-compatible ordered NoSQL + SPFresh vector engine backed by `volume::Store`.
#[derive(Clone)]
pub struct TableEngine {
    pub(crate) store: Arc<Store>,
    pub(crate) bridge: Arc<dyn DurabilityBridge>,
    pub(crate) default_partition_id: PartitionId,
    pub(crate) write_timeout: Duration,
    pub(crate) now_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub(crate) write_locks: Arc<WriteLockShards>,
    pub(crate) ddl_lock: Arc<Mutex<()>>,
    pub(crate) vector_maint_lock: Arc<Mutex<()>>,
    schemas: Arc<CowMap<TableId, CachedTableSchema>>,
    schema_ddl_epoch: Arc<AtomicU64>,
    schema_ddl_gen: Arc<AtomicU64>,
    schema_known_gen: Arc<AtomicU64>,
    #[cfg(test)]
    schema_snap_lookups: Arc<AtomicU64>,
    names: Arc<CowMap<String, TableId>>,
    ops: Arc<CowMap<TableId, Arc<AtomicTableOps>>>,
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
            write_locks: Arc::new(std::array::from_fn(|_| CachePadded::new(Mutex::new(())))),
            ddl_lock: Arc::new(Mutex::new(())),
            vector_maint_lock: Arc::new(Mutex::new(())),
            schemas: Arc::new(CowMap::new()),
            schema_ddl_epoch: Arc::new(AtomicU64::new(0)),
            schema_ddl_gen: Arc::new(AtomicU64::new(0)),
            schema_known_gen: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            schema_snap_lookups: Arc::new(AtomicU64::new(0)),
            names: Arc::new(CowMap::new()),
            ops: Arc::new(CowMap::new()),
            spfresh_indexes: Arc::new(CowMap::new()),
            spfresh_gens: Arc::new(CowMap::new()),
            vec_delta_trackers: Arc::new(CowMap::new()),
            payload_indexes: Arc::new(CowMap::new()),
            sparse_indexes: Arc::new(CowMap::new()),
            multivec_indexes: Arc::new(CowMap::new()),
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
        for cached in self.spfresh_indexes.load().values() {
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

    pub(crate) fn lock_write_shard(&self, table_id: TableId) -> MutexGuard<'_, ()> {
        self.write_locks[write_lock_shard_index(table_id)].lock()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn lock_write_shards(&self, table_ids: &[TableId]) -> Vec<MutexGuard<'_, ()>> {
        let mut indices: Vec<usize> = table_ids
            .iter()
            .map(|&tid| write_lock_shard_index(tid))
            .collect();
        indices.sort_unstable();
        indices.dedup();
        indices
            .into_iter()
            .map(|idx| self.write_locks[idx].lock())
            .collect()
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

        let commit_gen = {
            // Serialize global schema directory / name-pointer DDL across all tables while
            // acquiring the target table's write shard inside `execute_write_tx` (`ddl_lock` -> shard).
            let _ddl_guard = self.ddl_lock.lock();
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
            let commit_gen = self.store.generation()?;

            let arc = Arc::new(schema.clone());
            self.schema_ddl_gen.fetch_max(commit_gen, Ordering::AcqRel);
            self.schema_known_gen
                .fetch_max(commit_gen, Ordering::AcqRel);
            let ddl_epoch = self
                .schema_ddl_epoch
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            self.schemas.insert(
                schema.id,
                CachedTableSchema {
                    schema: arc,
                    verified_snap_gen: commit_gen,
                    ddl_epoch,
                },
            );
            self.names.insert(schema.name.clone(), schema.id);
            commit_gen
        };
        self.bridge.after_commit(&ctx, commit_gen)?;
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

        {
            let _ddl_guard = self.ddl_lock.lock();
            let _write_guard = self.lock_write_shard(table_id);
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
                let is_final_batch = pos == data_keys.len();
                if is_final_batch {
                    wtx.delete(&local_schema_key)?;
                    wtx.delete(&global_id_key)?;
                    wtx.delete(&global_name_key)?;
                    // Bump DDL epoch and clear cached schema before committing deletion so
                    // concurrent readers cannot re-populate a stale cache entry across commit.
                    self.schema_ddl_epoch.fetch_add(1, Ordering::AcqRel);
                    self.schemas.remove(&table_id);
                }
                self.commit_write_tx_locked(table_id, &ctx, wtx)?;
                if is_final_batch {
                    let commit_gen = self.store.generation()?;
                    self.schema_ddl_gen.fetch_max(commit_gen, Ordering::AcqRel);
                    self.schema_known_gen
                        .fetch_max(commit_gen, Ordering::AcqRel);
                    self.schema_ddl_epoch.fetch_add(1, Ordering::AcqRel);
                    self.schemas.remove(&table_id);
                    self.names.remove(&schema.name);
                    break;
                }
            }
            self.vector_perf
                .adjust_hot_extent_bytes(0, deleted_extent_bytes);
        }

        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.ops.remove(&table_id);
        self.spfresh_indexes.retain(|&(tid, _), _| tid != table_id);
        self.spfresh_gens.update_if(
            |gens| gens.keys().any(|&(tid, _)| tid == table_id),
            |gens| {
                for (&(tid, _), state) in gens.iter() {
                    if tid == table_id {
                        state.bump();
                    }
                }
                gens.retain(|&(tid, _), _| tid != table_id);
            },
        );
        self.vec_delta_trackers.update_if(
            |trackers| trackers.keys().any(|&(tid, _)| tid == table_id),
            |trackers| {
                for (&(tid, _), tracker) in trackers.iter() {
                    if tid == table_id {
                        tracker.reset_unknown();
                    }
                }
                trackers.retain(|&(tid, _), _| tid != table_id);
            },
        );
        self.payload_indexes.remove(&table_id);
        self.sparse_indexes.retain(|&(tid, _), _| tid != table_id);
        self.multivec_indexes.retain(|&(tid, _), _| tid != table_id);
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

    pub(crate) fn note_local_write_commit(&self, ctx: &WriteContext, pre_gen: Option<u64>) {
        if matches!(
            ctx.kind,
            WriteOpKind::CreateTable | WriteOpKind::DeleteTable
        ) {
            return;
        }
        let Ok(post_gen) = self.store.generation() else {
            return;
        };
        let known = self.schema_known_gen.load(Ordering::Acquire);
        let safe_to_advance = if known == 0 {
            pre_gen.is_some_and(|g| post_gen == g.saturating_add(1))
        } else {
            pre_gen.is_some_and(|g| g <= known) && post_gen >= known
        };
        if safe_to_advance {
            self.schema_known_gen.fetch_max(post_gen, Ordering::AcqRel);
        }
    }

    pub(crate) fn get_table_schema_from_snap(
        &self,
        snap: &volume::Snapshot,
        table_id: TableId,
    ) -> Result<Arc<TableSchema>> {
        table_id.validate()?;
        let snap_gen = snap.generation();
        let ddl_epoch = self.schema_ddl_epoch.load(Ordering::Acquire);
        let known_gen = self.schema_known_gen.load(Ordering::Acquire);
        let cached = {
            let schemas = self.schemas.load();
            if let Some(entry) = schemas.get(&table_id) {
                if entry.ddl_epoch == ddl_epoch
                    && snap_gen >= entry.verified_snap_gen
                    && (snap_gen == entry.verified_snap_gen || snap_gen <= known_gen)
                {
                    return Ok(Arc::clone(&entry.schema));
                }
                Some(entry.clone())
            } else {
                None
            }
        };

        let schema_key = keys::meta_key(table_id, b"schema")?;
        #[cfg(test)]
        self.schema_snap_lookups.fetch_add(1, Ordering::AcqRel);
        let Some(raw) = snap.get(&schema_key)? else {
            // Only evict when the snapshot is at least as new as the cached entry;
            // historical `as_of` snapshots before `create_table` must not evict live schemas.
            if let Some(entry) = cached
                && snap_gen >= entry.verified_snap_gen
            {
                self.schemas
                    .remove_if(&table_id, |cur| cur.verified_snap_gen <= snap_gen);
                self.names
                    .remove_if(&entry.schema.name, |&cur_id| cur_id == table_id);
            }
            return Err(Error::NotFound);
        };

        let schema = Arc::new(decode_table_schema(&raw)?);
        let is_live_epoch = self.schema_ddl_epoch.load(Ordering::Acquire) == ddl_epoch
            && snap_gen >= self.schema_ddl_gen.load(Ordering::Acquire);
        if is_live_epoch {
            let inserted = self.schemas.update_if(
                |schemas| {
                    if self.schema_ddl_epoch.load(Ordering::Acquire) != ddl_epoch {
                        return false;
                    }
                    match schemas.get(&table_id) {
                        Some(existing) if existing.ddl_epoch == ddl_epoch => {
                            snap_gen >= existing.verified_snap_gen
                        }
                        _ => true,
                    }
                },
                |schemas| {
                    schemas.insert(
                        table_id,
                        CachedTableSchema {
                            schema: Arc::clone(&schema),
                            verified_snap_gen: snap_gen,
                            ddl_epoch,
                        },
                    );
                },
            );
            if inserted && self.schema_ddl_epoch.load(Ordering::Acquire) == ddl_epoch {
                self.names.insert(schema.name.clone(), table_id);
            }
        }
        Ok(schema)
    }

    /// Looks up a table schema by validated `TableName`.
    pub fn get_table_schema_by_name(&self, name: &TableName) -> Result<Arc<TableSchema>> {
        let cached_id = self.names.load().get(name.as_str()).copied();
        if let Some(id) = cached_id {
            match self.get_table_schema(id) {
                Ok(schema) if schema.name == name.as_str() => return Ok(schema),
                Ok(_) | Err(Error::NotFound) => {
                    self.names.remove_if(name.as_str(), |&cur_id| cur_id == id);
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
        self.ops
            .get_or_insert_with(table_id, || Arc::new(AtomicTableOps::default()))
    }

    pub(crate) fn record_read(&self, table_id: TableId) {
        self.ops_counter(table_id).read_ops.inc();
    }

    pub(crate) fn record_write(&self, table_id: TableId) {
        self.ops_counter(table_id).write_ops.inc();
    }

    pub(crate) fn record_vector_query(&self, table_id: TableId) {
        self.ops_counter(table_id).vector_queries.inc();
    }

    pub(crate) fn spfresh_gen_state(
        &self,
        table_id: TableId,
        vidx_id: u32,
    ) -> Arc<vector_search::SpfreshIndexGeneration> {
        self.spfresh_gens
            .get_or_insert_with((table_id, vidx_id), || {
                Arc::new(vector_search::SpfreshIndexGeneration::default())
            })
    }

    pub(crate) fn vec_delta_tracker(
        &self,
        table_id: TableId,
        vidx_id: u32,
    ) -> Arc<vector_search::VecDeltaTracker> {
        self.vec_delta_trackers
            .get_or_insert_with((table_id, vidx_id), || {
                Arc::new(vector_search::VecDeltaTracker::new())
            })
    }

    pub(crate) fn invalidate_spfresh_index(&self, table_id: TableId, vidx_id: u32) {
        let store_gen = self.store.generation().unwrap_or(0);
        self.spfresh_gen_state(table_id, vidx_id).bump_at(store_gen);
        self.spfresh_indexes.remove(&(table_id, vidx_id));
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
            read_ops_total: ops.read_ops.get(),
            write_ops_total: ops.write_ops.get(),
            vector_queries_total: ops.vector_queries.get(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{get, put, simple_schema, temp_engine, tkey};
    use contracts::table::{AttributeValue, ReturnValues, UpdateExpr, UpdateItemReq};
    use std::sync::{
        Barrier, Condvar, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicUsize},
    };

    #[test]
    fn schema_cache_skips_btree_on_live_epoch_and_falls_back_on_historical() -> Result<()> {
        let (_dir, store, engine) = temp_engine("schema-cache.img")?;
        let tid = TableId(77);
        let snap_before = store.snapshot()?;
        engine.create_table(&simple_schema(tid, "orders-v1", "pk_v1", false))?;
        let snap_v1 = store.snapshot()?;
        let s1 = engine.get_table_schema_from_snap(&snap_v1, tid)?;
        assert_eq!(
            (
                s1.name.as_str(),
                engine.schema_snap_lookups.load(Ordering::Acquire)
            ),
            ("orders-v1", 0)
        );

        put(
            &engine,
            tid,
            BTreeMap::from([("pk_v1".into(), AttributeValue::S("k1".into()))]),
        )?;
        let snap_put = store.snapshot()?;
        assert!(
            Arc::ptr_eq(&s1, &engine.get_table_schema_from_snap(&snap_put, tid)?)
                && engine.schema_snap_lookups.load(Ordering::Acquire) == 0
        );
        assert!(matches!(
            engine.get_table_schema_from_snap(&snap_before, tid),
            Err(Error::NotFound)
        ));
        assert!(
            Arc::ptr_eq(&s1, &engine.get_table_schema_from_snap(&snap_put, tid)?)
                && engine.schema_snap_lookups.load(Ordering::Acquire) == 1
        );

        engine.delete_table(tid)?;
        assert!(matches!(
            engine.get_table_schema_from_snap(&store.snapshot()?, tid),
            Err(Error::NotFound)
        ));
        engine.create_table(&simple_schema(tid, "orders-v2", "pk_v2", false))?;
        let snap_v2 = store.snapshot()?;
        let live_v2 = engine.get_table_schema_from_snap(&snap_v2, tid)?;
        assert_eq!(
            (
                live_v2.name.as_str(),
                live_v2.key_schema.partition_key.name.as_str()
            ),
            ("orders-v2", "pk_v2")
        );
        assert_eq!(
            engine.get_table_schema_from_snap(&snap_v1, tid)?.name,
            "orders-v1"
        );
        assert!(Arc::ptr_eq(
            &live_v2,
            &engine.get_table_schema_from_snap(&snap_v2, tid)?
        ));

        let reopened = TableEngine::new(Arc::clone(&store));
        let (re1, re2) = (
            reopened.get_table_schema_from_snap(&snap_v2, tid)?,
            reopened.get_table_schema_from_snap(&snap_v2, tid)?,
        );
        assert!(
            Arc::ptr_eq(&re1, &re2) && reopened.schema_snap_lookups.load(Ordering::Acquire) == 1
        );
        engine.delete_table(tid)?;
        assert!(matches!(
            reopened.get_table_schema(tid),
            Err(Error::NotFound)
        ));
        Ok(())
    }

    struct RendezvousBridge(usize, AtomicBool, StdMutex<(usize, usize)>, Condvar);
    impl DurabilityBridge for RendezvousBridge {
        fn commit_kv_ops(&self, _: TableId, _: &[u8]) -> Result<bool> {
            if self.1.load(Ordering::Acquire) {
                let mut g = self.2.lock().unwrap();
                g.0 += 1;
                g.1 = g.1.max(g.0);
                if g.0 >= self.0 {
                    self.3.notify_all();
                } else {
                    let (ng, res) = self
                        .3
                        .wait_timeout_while(g, Duration::from_secs(2), |(_, p)| *p < self.0)
                        .unwrap();
                    g = ng;
                    if res.timed_out() && g.1 < self.0 {
                        g.0 -= 1;
                        return Err(Error::Conflict("timeout".into()));
                    }
                }
                g.0 -= 1;
            }
            Ok(false)
        }
    }

    #[test]
    fn write_lock_shards_ddl_serialization_and_sharded_ops_counters() -> Result<()> {
        assert_eq!(
            std::mem::align_of::<CachePadded<Mutex<()>>>(),
            model::CACHE_LINE_ALIGN
        );
        assert_eq!(
            (
                write_lock_shard_index(TableId(1)),
                write_lock_shard_index(TableId(64)),
                write_lock_shard_index(TableId(65))
            ),
            (1, 0, 1)
        );

        let (_dir, store, _) = temp_engine("shards.img")?;
        let bridge = Arc::new(RendezvousBridge(
            4,
            AtomicBool::new(false),
            StdMutex::new((0, 0)),
            Condvar::new(),
        ));
        let engine = TableEngine::with_bridge(Arc::clone(&store), bridge.clone());
        for i in 0..4u64 {
            engine.create_table(&simple_schema(
                TableId(100 + i),
                &format!("tbl-{i}"),
                "pk",
                false,
            ))?;
        }
        bridge.1.store(true, Ordering::Release);
        std::thread::scope(|s| -> Result<()> {
            let hs: Vec<_> = (0..4u64)
                .map(|i| {
                    let eng = engine.clone();
                    s.spawn(move || {
                        put(
                            &eng,
                            TableId(100 + i),
                            BTreeMap::from([("pk".into(), AttributeValue::S(format!("r-{i}")))]),
                        )
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        assert_eq!(bridge.2.lock().unwrap().1, 4);
        bridge.1.store(false, Ordering::Release);

        // Same-table RMW serialization + DDL race + sorted lock_write_shards + concurrent ops/COW registries.
        let tid = TableId(7);
        engine.create_table(&simple_schema(tid, "counters", "pk", false))?;
        put(
            &engine,
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S("k".into())),
                ("cnt".into(), AttributeValue::N("0".into())),
            ]),
        )?;
        std::thread::scope(|s| -> Result<()> {
            let hs: Vec<_> = (0..4)
                .map(|_| {
                    let eng = engine.clone();
                    s.spawn(move || -> Result<()> {
                        for _ in 0..10 {
                            eng.update_item(&UpdateItemReq {
                                table_id: tid,
                                key: tkey("k", None),
                                update: UpdateExpr {
                                    expression: "SET #c = #c + :o".into(),
                                    expr_attr_names: BTreeMap::from([("#c".into(), "cnt".into())]),
                                    expr_attr_values: BTreeMap::from([(
                                        ":o".into(),
                                        AttributeValue::N("1".into()),
                                    )]),
                                },
                                condition: None,
                                return_values: ReturnValues::None,
                            })?;
                        }
                        Ok(())
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        assert_eq!(
            get(&engine, tid, tkey("k", None), true)?
                .unwrap()
                .get("cnt"),
            Some(&AttributeValue::N("40".into()))
        );

        let (ok, cf, bar) = (AtomicUsize::new(0), AtomicUsize::new(0), Barrier::new(2));
        std::thread::scope(|s| {
            for off in 0..2u64 {
                let (eng, ok_r, cf_r, b) = (engine.clone(), &ok, &cf, &bar);
                s.spawn(move || {
                    b.wait();
                    match eng.create_table(&simple_schema(
                        TableId(200 + off),
                        "shared-name",
                        "pk",
                        false,
                    )) {
                        Ok(()) => {
                            ok_r.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(Error::Conflict(_)) => {
                            cf_r.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => panic!("{e:?}"),
                    }
                });
            }
        });
        assert_eq!(
            (
                ok.load(Ordering::Relaxed),
                cf.load(Ordering::Relaxed),
                engine
                    .lock_write_shards(&[TableId(65), TableId(10), TableId(1), TableId(10)])
                    .len()
            ),
            (1, 1, 2)
        );

        let ops_bar = Barrier::new(4);
        std::thread::scope(|s| -> Result<()> {
            let hs: Vec<_> = (0..4usize)
                .map(|t| {
                    let (eng, b) = (engine.clone(), &ops_bar);
                    s.spawn(move || -> Result<()> {
                        b.wait();
                        for step in 0..100u64 {
                            eng.record_read(tid);
                            if (t as u64 + step).is_multiple_of(2) {
                                eng.record_write(tid);
                            }
                            if step.is_multiple_of(5) {
                                eng.record_vector_query(tid);
                            }
                        }
                        let dt = TableId(300 + t as u64);
                        eng.create_table(&simple_schema(dt, &format!("dyn-{t}"), "pk", false))?;
                        assert_eq!(eng.get_table_schema(dt)?.id, dt);
                        eng.delete_table(dt)
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        let snap = engine.table_metrics(tid)?;
        assert_eq!(
            (
                snap.read_ops_total,
                snap.write_ops_total,
                snap.vector_queries_total
            ),
            (401, 241, 80)
        );
        Ok(())
    }
}
