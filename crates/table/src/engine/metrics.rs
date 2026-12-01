//! Sharded per-table operation counters and vector performance metric snapshots.

use crate::{
    engine::{
        TableEngine,
        codec::TableCounters,
        vector_tiering::{AtomicVectorPerfMetrics, VectorPerfMetricsSnapshot},
    },
    keys,
};
use contracts::table::{TableId, TableMetricsSnapshot};
use model::{Result, ShardedCounter};
use std::sync::Arc;

#[derive(Default)]
pub(crate) struct AtomicTableOps {
    pub read_ops: ShardedCounter,
    pub write_ops: ShardedCounter,
    pub vector_queries: ShardedCounter,
}

impl TableEngine {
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

    pub(super) fn table_metrics_impl(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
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
