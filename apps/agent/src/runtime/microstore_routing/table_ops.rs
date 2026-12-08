//! Node-wide `MicroStoreTableRouter` orchestration: Auto-RAG reader/runtime propagation,
//! supervised multi-shard background workers, and aggregated table telemetry.
#![forbid(unsafe_code)]

use super::table::MicroStoreTableRouter;
use crate::{
    catalog::Catalog,
    table_runtime::{CatalogAutoRagObjectReader, TableRuntime},
};
use contracts::{ObjectService, table::TableTelemetrySummary};
use gateway_kit::{ShutdownSignal, SupervisedWorker, TaskSupervisor};
use model::Result;
use std::{sync::Arc, time::Duration};
use transport::TableTelemetryMetrics;

const TABLE_WORKER_STATE_BYTES: usize = 4096;

impl MicroStoreTableRouter {
    /// Return the `TableRuntime` for Shard `0` (or the first healthy shard).
    pub fn primary_engine(&self) -> Result<Arc<TableRuntime>> {
        let shards = self.router.healthy_shards();
        let shard = shards.first().ok_or_else(|| {
            model::Error::ResourceExhausted("no healthy micro-store shard available".into())
        })?;
        self.resolve_shard_engine(shard)
    }

    /// Return `TableRuntime` handles for every currently healthy [`pool::MicroStoreShard`].
    pub fn all_shard_engines(&self) -> Result<Vec<Arc<TableRuntime>>> {
        let shards = self.router.healthy_shards();
        let mut out = Vec::with_capacity(shards.len());
        for shard in shards {
            out.push(self.resolve_shard_engine(&shard)?);
        }
        Ok(out)
    }

    /// Deterministically resolve the healthy shard engine for an arbitrary routing key.
    pub fn engine_for_key(&self, key: &[u8]) -> Result<Arc<TableRuntime>> {
        let shard = self.router.shard_for_key_healthy(key)?;
        self.resolve_shard_engine(&shard)
    }

    /// Attach `catalog` + sharded `user_objects` to every current and future shard `TableRuntime`.
    pub fn attach_auto_rag_objects(&self, catalog: Arc<Catalog>, objects: Arc<dyn ObjectService>) {
        let reader: Arc<dyn crate::table_runtime::AutoRagObjectReader> =
            Arc::new(CatalogAutoRagObjectReader::new(catalog, objects));
        self.auto_rag_reader.store(Some(Arc::new(reader.clone())));
        let engines: Vec<Arc<TableRuntime>> = self.engines.lock().values().cloned().collect();
        for rt in engines {
            rt.auto_rag().attach_object_reader(Arc::clone(&reader));
        }
    }

    /// Attach the Tokio runtime handle to every current and future shard `TableRuntime`.
    pub fn attach_auto_rag_runtime(&self, handle: tokio::runtime::Handle) {
        self.auto_rag_tokio.store(Some(Arc::new(handle.clone())));
        let engines: Vec<Arc<TableRuntime>> = self.engines.lock().values().cloned().collect();
        for rt in engines {
            rt.attach_auto_rag_runtime(handle.clone());
        }
    }

    /// Wake the background Auto-RAG worker loop immediately after enqueueing an event.
    pub fn wake_auto_rag(&self) {
        self.auto_rag_wake.wake();
    }

    /// Break runtime handle / `Catalog` reference cycles and drop cached shard engines on shutdown.
    pub fn shutdown(&self) {
        self.auto_rag_reader.store(None);
        self.auto_rag_tokio.store(None);
        self.auto_rag_wake.wake();
        let engines: Vec<Arc<TableRuntime>> =
            self.engines.lock().drain().map(|(_, rt)| rt).collect();
        for rt in engines {
            rt.auto_rag().detach_runtime_handles();
        }
    }

    /// Spawn bounded node-wide background workers (`TtlReaper`, `SpfreshMaintainer`,
    /// `GsiApplier`, `AutoRagWorker`) iterating all healthy [`pool::MicroStoreShard`]s.
    pub fn spawn_workers(self: &Arc<Self>, supervisor: &TaskSupervisor) -> Result<()> {
        let lease_store = self
            .router
            .shards()
            .first()
            .map(|s| Arc::clone(&s.store))
            .ok_or_else(|| {
                model::Error::ResourceExhausted("no micro-store shard available".into())
            })?;

        let ttl_interval = self.config.ttl_reap_interval;
        if !ttl_interval.is_zero() {
            let lease = lease_store.reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let router = Arc::clone(self);
            let worker = SupervisedWorker::spawn("gamja-tbl-ttl", move |signal| {
                run_sharded_loop(signal, ttl_interval, lease, || {
                    router.step_all_shards(|rt| rt.ttl_reap_step())
                })
            })?;
            supervisor.register(worker);
        }

        let vec_interval = self.config.vector_compact_interval;
        if !vec_interval.is_zero() {
            let lease = lease_store.reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let router = Arc::clone(self);
            let worker = SupervisedWorker::spawn("gamja-tbl-vec", move |signal| {
                run_sharded_loop(signal, vec_interval, lease, || {
                    router.step_all_shards(|rt| rt.vector_compact_step().map(|n| n as usize))
                })
            })?;
            supervisor.register(worker);
        }

        let gsi_interval = self.config.gsi_apply_interval;
        if !gsi_interval.is_zero() {
            let lease = lease_store.reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let router = Arc::clone(self);
            let worker = SupervisedWorker::spawn("gamja-tbl-gsi", move |signal| {
                run_sharded_loop(signal, gsi_interval, lease, || {
                    router.step_all_shards(|rt| rt.gsi_apply_step())
                })
            })?;
            supervisor.register(worker);
        }

        let rag_interval = auto_rag_interval(self.config.auto_rag_poll_interval);
        if !rag_interval.is_zero() {
            let lease = lease_store.reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let router = Arc::clone(self);
            let wake_signal = self.auto_rag_wake.clone();
            supervisor.spawn_with_signal("gamja-tbl-rag", wake_signal, move |signal| {
                run_sharded_loop(signal, rag_interval, lease, || {
                    router.step_all_shards(|rt| rt.auto_rag_step())
                })
            })?;
        }
        Ok(())
    }

    fn step_all_shards(&self, mut f: impl FnMut(&TableRuntime) -> Result<usize>) -> Result<usize> {
        let mut total = 0usize;
        for rt in self.all_shard_engines()? {
            match f(&rt) {
                Ok(n) => total = total.saturating_add(n),
                Err(model::Error::Conflict(_) | model::Error::ResourceExhausted(_)) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(total)
    }

    /// Aggregate `:9090` / `/v1/agent/telemetry` [`TableTelemetryMetrics`] across all healthy shards.
    pub fn telemetry_snapshot(&self, rpc_table: TableTelemetryMetrics) -> TableTelemetryMetrics {
        let mut iter = self.all_shard_engines().unwrap_or_default().into_iter();
        let Some(first) = iter.next() else {
            let mut rpc_table = rpc_table;
            (rpc_table.vector_segments, rpc_table.vector_segment_bytes) =
                self.cached_vector_inventory();
            return rpc_table;
        };
        let mut combined = first.telemetry_snapshot(rpc_table);
        for rt in iter {
            let part = rt.telemetry_snapshot(TableTelemetrySummary::default());
            merge_table_telemetry(&mut combined, part);
        }
        combined
    }

    fn cached_vector_inventory(&self) -> (u64, u64) {
        let engines = self.engines.lock();
        self.router
            .shards()
            .iter()
            .filter_map(|shard| engines.get(&shard.shard_id))
            .map(|rt| rt.metrics().vector_inventory_totals())
            .fold(
                (0u64, 0u64),
                |(segments, bytes), (shard_segments, shard_bytes)| {
                    (
                        segments.saturating_add(shard_segments),
                        bytes.saturating_add(shard_bytes),
                    )
                },
            )
    }
}

fn auto_rag_interval(configured: Duration) -> Duration {
    if configured.is_zero() {
        Duration::ZERO
    } else {
        configured.clamp(Duration::from_millis(10), Duration::from_secs(60))
    }
}

fn run_sharded_loop<F>(
    signal: ShutdownSignal,
    interval: Duration,
    _lease: volume::budget::MemoryLease,
    mut step: F,
) -> Result<()>
where
    F: FnMut() -> Result<usize>,
{
    while signal.wait_interval(interval) {
        if signal.is_stopped() {
            break;
        }
        if let Err(err) = step() {
            model::log::warn(
                "gamja-agent",
                "sharded table background worker step failed",
                &[model::log::Field::display("error", &err)],
            );
        }
    }
    Ok(())
}

fn merge_table_telemetry(dst: &mut TableTelemetrySummary, src: TableTelemetrySummary) {
    dst.read_ops_total = dst.read_ops_total.saturating_add(src.read_ops_total);
    dst.write_ops_total = dst.write_ops_total.saturating_add(src.write_ops_total);
    dst.vector_queries_total = dst
        .vector_queries_total
        .saturating_add(src.vector_queries_total);
    dst.items_total = dst.items_total.saturating_add(src.items_total);
    dst.total_bytes = dst.total_bytes.saturating_add(src.total_bytes);
    dst.cdc_events_pending = dst
        .cdc_events_pending
        .saturating_add(src.cdc_events_pending);
    dst.vector_segments = dst.vector_segments.saturating_add(src.vector_segments);
    dst.vector_segment_bytes = dst
        .vector_segment_bytes
        .saturating_add(src.vector_segment_bytes);
    dst.vector_compacted_delta_total = dst
        .vector_compacted_delta_total
        .saturating_add(src.vector_compacted_delta_total);
    dst.partition_splits_total = dst
        .partition_splits_total
        .saturating_add(src.partition_splits_total);
    dst.vector_hot_extent_bytes = dst
        .vector_hot_extent_bytes
        .saturating_add(src.vector_hot_extent_bytes);
    dst.vector_cold_lrc_range_bytes_total = dst
        .vector_cold_lrc_range_bytes_total
        .saturating_add(src.vector_cold_lrc_range_bytes_total);
    dst.vector_cold_lrc_segment_bytes = dst
        .vector_cold_lrc_segment_bytes
        .saturating_add(src.vector_cold_lrc_segment_bytes);
    dst.vector_cold_cache_hits_total = dst
        .vector_cold_cache_hits_total
        .saturating_add(src.vector_cold_cache_hits_total);
    dst.vector_cold_cache_misses_total = dst
        .vector_cold_cache_misses_total
        .saturating_add(src.vector_cold_cache_misses_total);
    dst.vector_spfresh_splits_total = dst
        .vector_spfresh_splits_total
        .saturating_add(src.vector_spfresh_splits_total);
    dst.vector_spfresh_merges_total = dst
        .vector_spfresh_merges_total
        .saturating_add(src.vector_spfresh_merges_total);
    dst.vector_rabitq4_fastscan_queries_total = dst
        .vector_rabitq4_fastscan_queries_total
        .saturating_add(src.vector_rabitq4_fastscan_queries_total);
    dst.tables.extend(src.tables);
    dst.tables.sort_unstable_by_key(|t| t.table_id);
}
