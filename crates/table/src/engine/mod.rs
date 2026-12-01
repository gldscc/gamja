//! Embedded `volume::Store` table + hybrid vector storage engine.

pub mod branch;
pub mod branch_search;
pub(crate) mod branch_view;
pub mod bridge;
pub mod codec;
mod codec_meta;
pub mod codec_tx_cdc;
mod ddl;
pub mod hybrid_cache;
pub mod hybrid_codec;
pub mod hybrid_proj;
pub mod hybrid_search;
mod metrics;
pub mod pipeline;
pub mod projection;
mod registry;
pub mod scanner;
mod schema_cache;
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
        hybrid_cache::{MultiVectorIndexCache, PayloadIndexCache, SparseIndexCache},
        schema_cache::SchemaCache,
        vector_tiering::{
            AtomicVectorPerfMetrics, ColdPostingCache, ColdSparseCache, ColdVectorTierPort,
            DEFAULT_COLD_CACHE_BYTES,
        },
    },
    workers::{GsiApplier, SpfreshMaintainer},
};
use contracts::table::{
    AbortTransactReq, AckCdcReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
    CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
    GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq,
    MultiVectorQueryResp, PartitionId, PollCdcReq, PollCdcResp, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp,
    StreamConsumerPort, TableId, TableMetricsSnapshot, TablePort, TransactWriteReq,
    TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp,
    VectorSearchPort,
};
use model::{CachePadded, Result};
use parking_lot::{Mutex, MutexGuard};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use volume::Store;

pub use bridge::{
    DurabilityBridge, NoopDurabilityBridge, StagedMutation, WriteContext, WriteOpKind,
};
pub(crate) use metrics::AtomicTableOps;
pub(crate) use registry::{
    CowMap, SpfreshGenMap, SpfreshIndexCache, VecDeltaTrackerMap, WriteLockShards,
    write_lock_shard_index,
};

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
    schema_cache: SchemaCache,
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
            schema_cache: SchemaCache::new(),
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
        self.table_metrics_impl(table_id)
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
    use model::Error;
    use std::{
        collections::BTreeMap,
        sync::{
            Barrier, Condvar, Mutex as StdMutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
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
            (s1.name.as_str(), engine.schema_cache.snap_lookups()),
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
                && engine.schema_cache.snap_lookups() == 0
        );
        assert!(matches!(
            engine.get_table_schema_from_snap(&snap_before, tid),
            Err(Error::NotFound)
        ));
        assert!(
            Arc::ptr_eq(&s1, &engine.get_table_schema_from_snap(&snap_put, tid)?)
                && engine.schema_cache.snap_lookups() == 1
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
        assert!(Arc::ptr_eq(&re1, &re2) && reopened.schema_cache.snap_lookups() == 1);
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
