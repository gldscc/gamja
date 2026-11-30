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
mod schema_cache_tests {
    use super::*;
    use contracts::table::{
        AttributeType, AttributeValue, KeyAttribute, KeySchema, ProvisionedThroughput, PutItemReq,
        ReturnValues,
    };
    use volume::{Limits, device::Group};

    fn test_schema(id: TableId, name: &str, pk_name: &str) -> TableSchema {
        TableSchema {
            id,
            name: name.into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: pk_name.into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1000,
        }
    }

    #[test]
    fn schema_cache_skips_btree_on_live_epoch_and_falls_back_on_historical_snapshots() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("schema-cache.img");
        let store = Arc::new(Store::new(
            Group::create_image(&img, 32 << 20)?,
            Limits::default(),
        )?);
        let engine = TableEngine::new(Arc::clone(&store));
        let tid = TableId(77);

        // Snapshot taken before table creation (historical as_of generation).
        let snap_before_create = store.snapshot()?;
        let schema_v1 = test_schema(tid, "orders-v1", "pk_v1");
        engine.create_table(&schema_v1)?;
        assert_eq!(engine.schema_snap_lookups.load(Ordering::Acquire), 0);

        // Live reads at creation gen and advancing data-write gens do ZERO snap.get lookups.
        let snap_v1 = store.snapshot()?;
        let s1 = engine.get_table_schema_from_snap(&snap_v1, tid)?;
        assert_eq!(s1.name, "orders-v1");
        assert_eq!(engine.schema_snap_lookups.load(Ordering::Acquire), 0);

        let mut item = BTreeMap::new();
        item.insert("pk_v1".into(), AttributeValue::S("k1".into()));
        engine.put_item(&PutItemReq {
            table_id: tid,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        let snap_after_put = store.snapshot()?;
        assert!(snap_after_put.generation() > snap_v1.generation());
        let s2 = engine.get_table_schema_from_snap(&snap_after_put, tid)?;
        assert!(Arc::ptr_eq(&s1, &s2));
        assert_eq!(engine.schema_snap_lookups.load(Ordering::Acquire), 0);

        // Historical snapshot prior to create_table falls back to snap.get -> NotFound,
        // without evicting the live cache entry.
        assert!(matches!(
            engine.get_table_schema_from_snap(&snap_before_create, tid),
            Err(Error::NotFound)
        ));
        assert_eq!(engine.schema_snap_lookups.load(Ordering::Acquire), 1);
        let s3 = engine.get_table_schema_from_snap(&snap_after_put, tid)?;
        assert!(Arc::ptr_eq(&s1, &s3));
        assert_eq!(engine.schema_snap_lookups.load(Ordering::Acquire), 1);

        // Delete and recreate same TableId with v2 schema -> live cache updates immediately,
        // while historical snap_v1 falls back to snap.get and still sees v1.
        engine.delete_table(tid)?;
        let snap_deleted = store.snapshot()?;
        assert!(matches!(
            engine.get_table_schema_from_snap(&snap_deleted, tid),
            Err(Error::NotFound)
        ));
        assert_eq!(engine.schema_snap_lookups.load(Ordering::Acquire), 2);

        let schema_v2 = test_schema(tid, "orders-v2", "pk_v2");
        engine.create_table(&schema_v2)?;
        let snap_v2 = store.snapshot()?;
        let live_v2 = engine.get_table_schema_from_snap(&snap_v2, tid)?;
        assert_eq!(live_v2.name, "orders-v2");
        assert_eq!(live_v2.key_schema.partition_key.name, "pk_v2");
        assert_eq!(engine.schema_snap_lookups.load(Ordering::Acquire), 2);

        let hist_v1 = engine.get_table_schema_from_snap(&snap_v1, tid)?;
        assert_eq!(hist_v1.name, "orders-v1");
        assert_eq!(hist_v1.key_schema.partition_key.name, "pk_v1");
        assert_eq!(engine.schema_snap_lookups.load(Ordering::Acquire), 3);

        // Live cache was not poisoned by historical fallback.
        let live_v2_again = engine.get_table_schema_from_snap(&snap_v2, tid)?;
        assert!(Arc::ptr_eq(&live_v2, &live_v2_again));
        assert_eq!(engine.schema_snap_lookups.load(Ordering::Acquire), 3);

        // Freshly opened TableEngine (empty cache) populates once on first lookup, then hits.
        let reopened = TableEngine::new(Arc::clone(&store));
        let re_live = reopened.get_table_schema_from_snap(&snap_v2, tid)?;
        assert_eq!(re_live.name, "orders-v2");
        assert_eq!(reopened.schema_snap_lookups.load(Ordering::Acquire), 1);
        let re_live_2 = reopened.get_table_schema_from_snap(&snap_v2, tid)?;
        assert!(Arc::ptr_eq(&re_live, &re_live_2));
        assert_eq!(reopened.schema_snap_lookups.load(Ordering::Acquire), 1);

        // External store mutation (e.g. ReplicaApplier deleting a table on a follower)
        // advances store.generation() past follower's schema_known_gen -> falls back and sees NotFound.
        engine.delete_table(tid)?;
        assert!(matches!(
            reopened.get_table_schema(tid),
            Err(Error::NotFound)
        ));
        Ok(())
    }
}

#[cfg(test)]
mod write_lock_shard_tests {
    use super::*;
    use contracts::table::{
        AttributeType, AttributeValue, GetItemReq, KeyAttribute, KeySchema, ProvisionedThroughput,
        PutItemReq, ReturnValues, UpdateItemReq,
    };
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Condvar, Mutex as StdMutex};
    use volume::{Limits, device::Group};

    fn test_schema(id: TableId, name: &str) -> TableSchema {
        TableSchema {
            id,
            name: name.into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1000,
        }
    }

    struct RendezvousBridge {
        store: Arc<Store>,
        target_in_flight: usize,
        armed: std::sync::atomic::AtomicBool,
        state: StdMutex<(usize, usize)>,
        cv: Condvar,
    }

    impl RendezvousBridge {
        fn new(store: Arc<Store>, target_in_flight: usize) -> Self {
            Self {
                store,
                target_in_flight,
                armed: std::sync::atomic::AtomicBool::new(false),
                state: StdMutex::new((0, 0)),
                cv: Condvar::new(),
            }
        }

        fn arm(&self) {
            self.armed.store(true, Ordering::Release);
        }

        fn peak_in_flight(&self) -> usize {
            self.state.lock().unwrap().1
        }
    }

    impl DurabilityBridge for RendezvousBridge {
        fn commit_kv_ops(&self, table_id: TableId, encoded_ops: &[u8]) -> Result<bool> {
            let _ = (table_id, encoded_ops);
            if self.armed.load(Ordering::Acquire) {
                let mut guard = self.state.lock().unwrap();
                guard.0 += 1;
                guard.1 = guard.1.max(guard.0);
                if guard.0 >= self.target_in_flight {
                    self.cv.notify_all();
                } else {
                    let deadline = Duration::from_secs(2);
                    let (g, wait_res) = self
                        .cv
                        .wait_timeout_while(guard, deadline, |(_, peak)| {
                            *peak < self.target_in_flight
                        })
                        .unwrap();
                    guard = g;
                    if wait_res.timed_out() && guard.1 < self.target_in_flight {
                        guard.0 -= 1;
                        return Err(Error::Conflict(
                            "timed out waiting for concurrent multi-table commits".into(),
                        ));
                    }
                }
                guard.0 -= 1;
                drop(guard);
            }
            let _ = self.store;
            Ok(false)
        }
    }

    #[test]
    fn write_lock_shards_are_cache_line_padded_and_64_way_indexed() {
        assert_eq!(
            std::mem::align_of::<CachePadded<Mutex<()>>>(),
            model::CACHE_LINE_ALIGN
        );
        assert!(std::mem::size_of::<CachePadded<Mutex<()>>>() >= 64);
        assert_eq!(write_lock_shard_index(TableId(1)), 1);
        assert_eq!(write_lock_shard_index(TableId(64)), 0);
        assert_eq!(write_lock_shard_index(TableId(65)), 1);
    }

    #[test]
    fn multi_table_concurrent_writes_proceed_in_parallel_without_serializing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("multi-table-concurrent.img");
        let store = Arc::new(Store::new(
            Group::create_image(&img, 32 << 20)?,
            Limits::default(),
        )?);
        let table_count = 4usize;
        let bridge = Arc::new(RendezvousBridge::new(Arc::clone(&store), table_count));
        let engine = TableEngine::with_bridge(Arc::clone(&store), bridge.clone());

        for idx in 0..table_count {
            let tid = TableId(100 + idx as u64);
            engine.create_table(&test_schema(tid, &format!("tbl-{idx}")))?;
        }
        bridge.arm();

        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(table_count);
            for idx in 0..table_count {
                let eng = engine.clone();
                handles.push(scope.spawn(move || -> Result<()> {
                    let tid = TableId(100 + idx as u64);
                    let mut item = BTreeMap::new();
                    item.insert("pk".into(), AttributeValue::S(format!("row-{idx}")));
                    item.insert("val".into(), AttributeValue::N("42".into()));
                    eng.put_item(&PutItemReq {
                        table_id: tid,
                        item,
                        condition: None,
                        return_values: ReturnValues::None,
                    })?;
                    Ok(())
                }));
            }
            for handle in handles {
                handle.join().unwrap()?;
            }
            Ok::<(), Error>(())
        })?;

        assert_eq!(bridge.peak_in_flight(), table_count);
        for idx in 0..table_count {
            let tid = TableId(100 + idx as u64);
            let got = engine.get_item(&GetItemReq {
                table_id: tid,
                key: contracts::table::TableKey {
                    pk: contracts::table::KeyScalar::String(format!("row-{idx}")),
                    sk: None,
                },
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
            })?;
            assert!(got.item.is_some());
        }
        Ok(())
    }

    #[test]
    fn per_table_serialization_ddl_serialization_and_sorted_shard_locking() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("per-table-and-ddl.img");
        let store = Arc::new(Store::new(
            Group::create_image(&img, 32 << 20)?,
            Limits::default(),
        )?);
        let engine = TableEngine::new(Arc::clone(&store));

        // 1) Same-table concurrent read-modify-write updates stay strictly serialized.
        let tid = TableId(7);
        engine.create_table(&test_schema(tid, "counters"))?;
        let mut init = BTreeMap::new();
        init.insert("pk".into(), AttributeValue::S("k".into()));
        init.insert("cnt".into(), AttributeValue::N("0".into()));
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: init,
            condition: None,
            return_values: ReturnValues::None,
        })?;

        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..4 {
                let eng = engine.clone();
                handles.push(scope.spawn(move || -> Result<()> {
                    let mut names = BTreeMap::new();
                    names.insert("#c".into(), "cnt".into());
                    let mut values = BTreeMap::new();
                    values.insert(":one".into(), AttributeValue::N("1".into()));
                    for _ in 0..10 {
                        eng.update_item(&UpdateItemReq {
                            table_id: tid,
                            key: contracts::table::TableKey {
                                pk: contracts::table::KeyScalar::String("k".into()),
                                sk: None,
                            },
                            update: contracts::table::UpdateExpr {
                                expression: "SET #c = #c + :one".into(),
                                expr_attr_names: names.clone(),
                                expr_attr_values: values.clone(),
                            },
                            condition: None,
                            return_values: ReturnValues::None,
                        })?;
                    }
                    Ok(())
                }));
            }
            for h in handles {
                h.join().unwrap()?;
            }
            Ok::<(), Error>(())
        })?;

        let got = engine.get_item(&GetItemReq {
            table_id: tid,
            key: contracts::table::TableKey {
                pk: contracts::table::KeyScalar::String("k".into()),
                sk: None,
            },
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
        })?;
        assert_eq!(
            got.item.unwrap().get("cnt"),
            Some(&AttributeValue::N("40".into()))
        );

        // 2) Concurrent create_table with different TableIds & same TableName is serialized via ddl_lock.
        let ok_count = AtomicUsize::new(0);
        let conflict_count = AtomicUsize::new(0);
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for offset in 0..2u64 {
                let eng = engine.clone();
                let ok_ref = &ok_count;
                let conflict_ref = &conflict_count;
                let bar = &barrier;
                scope.spawn(move || {
                    bar.wait();
                    match eng.create_table(&test_schema(TableId(200 + offset), "shared-name")) {
                        Ok(()) => {
                            ok_ref.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(Error::Conflict(_)) => {
                            conflict_ref.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(other) => panic!("unexpected create_table error: {other:?}"),
                    }
                });
            }
        });
        assert_eq!(ok_count.load(Ordering::Relaxed), 1);
        assert_eq!(conflict_count.load(Ordering::Relaxed), 1);
        let resolved = engine.get_table_schema_by_name(
            &TableName::parse("shared-name").expect("valid table name"),
        )?;
        assert!(resolved.id == TableId(200) || resolved.id == TableId(201));

        // 3) Deterministic sorted & deduplicated multi-shard locking never self-deadlocks
        // even when tables share a shard (TableId(1) & TableId(65)) or are passed out of order.
        let guards = engine.lock_write_shards(&[TableId(65), TableId(10), TableId(1), TableId(10)]);
        assert_eq!(guards.len(), 2);
        drop(guards);

        Ok(())
    }
}

#[cfg(test)]
mod ops_counter_tests {
    use super::*;
    use contracts::table::{AttributeType, KeyAttribute, KeySchema, ProvisionedThroughput};
    use std::sync::Barrier;
    use volume::{Limits, device::Group};

    #[test]
    fn atomic_table_ops_sharded_counters_concurrent_snapshot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("ops-counters.img");
        let store = Arc::new(Store::new(
            Group::create_image(&img, 32 << 20)?,
            Limits::default(),
        )?);
        let engine = TableEngine::new(Arc::clone(&store));
        let tid = TableId(901);
        engine.create_table(&TableSchema {
            id: tid,
            name: "ops-tbl".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1000,
        })?;

        let threads = 8usize;
        let per_thread = 500u64;
        let barrier = Barrier::new(threads);
        std::thread::scope(|scope| {
            for idx in 0..threads {
                let eng = engine.clone();
                let bar = &barrier;
                scope.spawn(move || {
                    bar.wait();
                    for step in 0..per_thread {
                        eng.record_read(tid);
                        if (idx as u64 + step).is_multiple_of(2) {
                            eng.record_write(tid);
                        }
                        if step.is_multiple_of(5) {
                            eng.record_vector_query(tid);
                        }
                    }
                });
            }
        });

        let snap = engine.table_metrics(tid)?;
        assert_eq!(snap.read_ops_total, threads as u64 * per_thread);
        assert_eq!(snap.write_ops_total, threads as u64 * (per_thread / 2));
        assert_eq!(snap.vector_queries_total, threads as u64 * (per_thread / 5));
        Ok(())
    }
}

#[cfg(test)]
mod cow_registry_tests {
    use super::*;
    use contracts::table::{AttributeType, KeyAttribute, KeySchema, ProvisionedThroughput};
    use std::sync::Barrier;
    use volume::{Limits, device::Group};

    fn dummy_schema(id: TableId, name: &str) -> TableSchema {
        TableSchema {
            id,
            name: name.into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1000,
        }
    }

    #[test]
    fn cow_registries_preserve_lazy_identity_and_waitfree_read_consistency() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("cow-registries.img");
        let store = Arc::new(Store::new(
            Group::create_image(&img, 32 << 20)?,
            Limits::default(),
        )?);
        let engine = TableEngine::new(Arc::clone(&store));

        // Seed 4 tables so DDL reads and writes overlap with lazy registry mutations.
        for i in 1..=4u64 {
            engine.create_table(&dummy_schema(TableId(i), &format!("seed-{i}")))?;
        }

        let threads = 8usize;
        let barrier = Barrier::new(threads);
        std::thread::scope(|scope| {
            for tidx in 0..threads {
                let eng = engine.clone();
                let bar = &barrier;
                scope.spawn(move || -> Result<()> {
                    bar.wait();
                    // Concurrent lazy initialization across shared and distinct table/index keys.
                    for i in 1..=8u64 {
                        let ops = eng.ops_counter(TableId(i));
                        ops.read_ops.inc();
                        let gen_state = eng.spfresh_gen_state(TableId(i), 1);
                        assert!(gen_state.epoch.load(Ordering::Acquire) >= 1);
                        let tracker = eng.vec_delta_tracker(TableId(i), 1);
                        let _ = tracker.snapshot_state();
                    }
                    // Concurrent wait-free schema/name lookups alongside DDL create/delete.
                    let dyn_tid = TableId(100 + tidx as u64);
                    let dyn_name = TableName::parse(&format!("dyn-{tidx}"))?;
                    eng.create_table(&dummy_schema(dyn_tid, dyn_name.as_str()))?;
                    for seed in 1..=4u64 {
                        let s = eng.get_table_schema(TableId(seed))?;
                        assert_eq!(s.id, TableId(seed));
                    }
                    let got = eng.get_table_schema_by_name(&dyn_name)?;
                    assert_eq!(got.id, dyn_tid);
                    eng.delete_table(dyn_tid)?;
                    assert!(matches!(
                        eng.get_table_schema(dyn_tid),
                        Err(Error::NotFound)
                    ));
                    Ok(())
                });
            }
        });

        // All 8 concurrent lazy registrations survive without CoW lost updates,
        // and all threads observed the exact same `Arc<AtomicTableOps>` instance.
        let ops_map = engine.ops.load();
        let gens_map = engine.spfresh_gens.load();
        let trackers_map = engine.vec_delta_trackers.load();
        for i in 1..=8u64 {
            let ops = ops_map.get(&TableId(i)).expect("ops entry preserved");
            assert_eq!(ops.read_ops.get(), threads as u64);
            assert!(gens_map.contains_key(&(TableId(i), 1)));
            assert!(trackers_map.contains_key(&(TableId(i), 1)));
        }
        // Deleted dynamic tables were cleaned out of registries.
        for tidx in 0..threads {
            let dyn_tid = TableId(100 + tidx as u64);
            assert!(!engine.schemas.load().contains_key(&dyn_tid));
            assert!(!engine.names.load().contains_key(&format!("dyn-{tidx}")));
            assert!(!ops_map.contains_key(&dyn_tid));
        }
        Ok(())
    }
}
