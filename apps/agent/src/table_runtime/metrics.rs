//! Lock-free atomic metrics for `TableRuntime` consumed by `:7000` `/v1/agent/telemetry`
//! and `:9090` `MetricsSource`.

use contracts::table::{TableMetricsSnapshot, TablePort, TableTelemetrySummary};
use std::{
    ops::Deref,
    sync::atomic::{AtomicU64, Ordering},
};
use table::{
    engine::{TableEngine, codec::VecIndexManifest},
    keys,
};

const MAX_METRICS_TABLES: usize = 64;

/// Point-in-time snapshot of agent-local Table + Vector metrics.
///
/// Embeds canonical [`TableTelemetrySummary`] via [`Deref`] for shared counters/gauges
/// alongside runtime-local diagnostic counters.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TableRuntimeMetricsSnapshot {
    pub summary: TableTelemetrySummary,
    pub errors_total: u64,
    pub latency_ns_total: u64,
    pub ttl_reaped_total: u64,
    pub gsi_applied_total: u64,
    pub vector_oversample_sum: u64,
    pub vector_nprobe_sum: u64,
    pub vector_compactions_total: u64,
    pub bg_vector_compacted_total: u64,
    pub vector_cascade_stage1_screened_total: u64,
    pub vector_cascade_stage1_kept_total: u64,
    pub vector_cascade_stage2_scored_total: u64,
    pub vector_cascade_rerank_evaluated_total: u64,
    pub vector_cascade_rerank_early_stopped_total: u64,
    pub vector_microbatch_fused_batches_total: u64,
    pub vector_microbatch_fused_queries_total: u64,
    pub vector_microbatch_bypassed_total: u64,
}

impl Deref for TableRuntimeMetricsSnapshot {
    type Target = TableTelemetrySummary;

    fn deref(&self) -> &Self::Target {
        &self.summary
    }
}

/// Lock-free counters updated on Table/Vector operations and background sweeps.
#[derive(Default)]
pub struct TableRuntimeMetrics {
    pub read_ops_total: AtomicU64,
    pub write_ops_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub latency_ns_total: AtomicU64,
    pub items_total: AtomicU64,
    pub total_bytes: AtomicU64,
    pub partition_splits_total: AtomicU64,
    pub cdc_events_pending: AtomicU64,
    pub ttl_reaped_total: AtomicU64,
    pub gsi_applied_total: AtomicU64,
    pub vector_queries_total: AtomicU64,
    pub vector_oversample_sum: AtomicU64,
    pub vector_nprobe_sum: AtomicU64,
    pub vector_segments_total: AtomicU64,
    pub vector_segment_bytes: AtomicU64,
    pub vector_compactions_total: AtomicU64,
    pub vector_compacted_vectors_total: AtomicU64,
    pub bg_vector_compacted_total: AtomicU64,
    pub vector_hot_extent_bytes: AtomicU64,
    pub vector_cold_lrc_range_bytes_total: AtomicU64,
    pub vector_cold_lrc_segment_bytes: AtomicU64,
    pub vector_cold_cache_hits_total: AtomicU64,
    pub vector_cold_cache_misses_total: AtomicU64,
    pub vector_spfresh_splits_total: AtomicU64,
    pub vector_spfresh_merges_total: AtomicU64,
    pub vector_rabitq4_fastscan_queries_total: AtomicU64,
    pub vector_cascade_stage1_screened_total: AtomicU64,
    pub vector_cascade_stage1_kept_total: AtomicU64,
    pub vector_cascade_stage2_scored_total: AtomicU64,
    pub vector_cascade_rerank_evaluated_total: AtomicU64,
    pub vector_cascade_rerank_early_stopped_total: AtomicU64,
    pub vector_microbatch_fused_batches_total: AtomicU64,
    pub vector_microbatch_fused_queries_total: AtomicU64,
    pub vector_microbatch_bypassed_total: AtomicU64,
}

impl TableRuntimeMetrics {
    pub fn record_read(&self, elapsed_ns: u64, ok: bool) {
        self.read_ops_total.fetch_add(1, Ordering::Relaxed);
        self.latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if !ok {
            self.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_write(&self, elapsed_ns: u64, ok: bool) {
        self.write_ops_total.fetch_add(1, Ordering::Relaxed);
        self.latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if !ok {
            self.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_vector_query(
        &self,
        elapsed_ns: u64,
        oversample: Option<usize>,
        nprobe: Option<usize>,
        ok: bool,
    ) {
        self.vector_queries_total.fetch_add(1, Ordering::Relaxed);
        self.vector_oversample_sum
            .fetch_add(oversample.unwrap_or(0) as u64, Ordering::Relaxed);
        self.vector_nprobe_sum
            .fetch_add(nprobe.unwrap_or(0) as u64, Ordering::Relaxed);
        self.latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if !ok {
            self.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_vector_compaction(
        &self,
        compacted_vectors: u64,
        segment_bytes: u64,
        elapsed_ns: u64,
        ok: bool,
        background: bool,
    ) {
        self.vector_compactions_total
            .fetch_add(1, Ordering::Relaxed);
        self.latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if ok {
            self.vector_compacted_vectors_total
                .fetch_add(compacted_vectors, Ordering::Relaxed);
            if background {
                self.bg_vector_compacted_total
                    .fetch_add(compacted_vectors, Ordering::Relaxed);
            }
            self.vector_segment_bytes
                .store(segment_bytes, Ordering::Relaxed);
        } else {
            self.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_split(&self) {
        self.partition_splits_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ttl_reaped(&self, count: usize) {
        if count > 0 {
            self.ttl_reaped_total
                .fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    pub fn record_gsi_applied(&self, count: usize) {
        if count > 0 {
            self.gsi_applied_total
                .fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    /// Recomputes persisted item, byte, CDC backlog, and sealed vector segment totals
    /// from an immutable `volume::Snapshot` without acquiring the writer mutex.
    pub fn collect_inventory(&self, engine: &TableEngine) -> Vec<TableMetricsSnapshot> {
        let Ok(schemas) = engine.list_tables() else {
            return Vec::new();
        };
        let Ok(snap) = engine.store().snapshot() else {
            return Vec::new();
        };
        let mut items = 0u64;
        let mut bytes = 0u64;
        let mut cdc_pending = 0u64;
        let mut segments = 0u64;
        let mut segment_bytes = 0u64;
        let mut per_table = Vec::with_capacity(schemas.len().min(MAX_METRICS_TABLES));

        for schema in &schemas {
            if let Ok(tm) = engine.table_metrics(schema.id) {
                items = items.saturating_add(tm.item_count);
                bytes = bytes.saturating_add(tm.total_bytes);
                cdc_pending = cdc_pending.saturating_add(tm.cdc_events_pending);
                if per_table.len() < MAX_METRICS_TABLES {
                    per_table.push(tm);
                }
            }
            for vidx in &schema.vector_indexes {
                let vidx_id = keys::deterministic_index_id(&vidx.name);
                if let Ok(key) = VecIndexManifest::meta_key(schema.id, vidx_id)
                    && let Ok(Some(raw)) = snap.get(&key)
                    && let Ok(manifest) = VecIndexManifest::decode(&raw)
                    && manifest.list_count > 0
                {
                    segments = segments.saturating_add(1);
                    segment_bytes = segment_bytes.saturating_add(manifest.total_bytes);
                }
            }
        }
        self.items_total.store(items, Ordering::Relaxed);
        self.total_bytes.store(bytes, Ordering::Relaxed);
        self.cdc_events_pending
            .store(cdc_pending, Ordering::Relaxed);
        self.vector_segments_total
            .store(segments, Ordering::Relaxed);
        if segment_bytes > 0 {
            self.vector_segment_bytes
                .store(segment_bytes, Ordering::Relaxed);
        }
        self.sync_vector_perf(engine);
        per_table
    }

    pub fn sync_vector_perf(&self, engine: &TableEngine) {
        let perf = engine.vector_perf_metrics();
        self.vector_hot_extent_bytes
            .store(perf.hot_extent_bytes, Ordering::Relaxed);
        self.vector_cold_lrc_range_bytes_total
            .store(perf.cold_lrc_range_bytes_total, Ordering::Relaxed);
        self.vector_cold_lrc_segment_bytes
            .store(perf.cold_lrc_segment_bytes, Ordering::Relaxed);
        self.vector_cold_cache_hits_total
            .store(perf.cold_cache_hits_total, Ordering::Relaxed);
        self.vector_cold_cache_misses_total
            .store(perf.cold_cache_misses_total, Ordering::Relaxed);
        self.vector_spfresh_splits_total
            .store(perf.spfresh_splits_total, Ordering::Relaxed);
        self.vector_spfresh_merges_total
            .store(perf.spfresh_merges_total, Ordering::Relaxed);
        self.vector_rabitq4_fastscan_queries_total
            .store(perf.rabitq4_fastscan_queries_total, Ordering::Relaxed);
        self.vector_cascade_stage1_screened_total
            .store(perf.cascade_stage1_screened_total, Ordering::Relaxed);
        self.vector_cascade_stage1_kept_total
            .store(perf.cascade_stage1_kept_total, Ordering::Relaxed);
        self.vector_cascade_stage2_scored_total
            .store(perf.cascade_stage2_scored_total, Ordering::Relaxed);
        self.vector_cascade_rerank_evaluated_total
            .store(perf.cascade_rerank_evaluated_total, Ordering::Relaxed);
        self.vector_cascade_rerank_early_stopped_total
            .store(perf.cascade_rerank_early_stopped_total, Ordering::Relaxed);
        self.vector_microbatch_fused_batches_total
            .store(perf.microbatch_fused_batches_total, Ordering::Relaxed);
        self.vector_microbatch_fused_queries_total
            .store(perf.microbatch_fused_queries_total, Ordering::Relaxed);
        self.vector_microbatch_bypassed_total
            .store(perf.microbatch_bypassed_total, Ordering::Relaxed);
    }

    pub fn refresh_inventory(&self, engine: &TableEngine) {
        let _ = self.collect_inventory(engine);
    }

    /// Merges `:7000` RPC table counters with lock-free snapshot inventory and background worker stats.
    pub fn build_telemetry(
        &self,
        engine: &TableEngine,
        mut rpc_table: TableTelemetrySummary,
    ) -> TableTelemetrySummary {
        let tables = self.collect_inventory(engine);
        let perf = engine.vector_perf_metrics();
        rpc_table.read_ops_total = rpc_table
            .read_ops_total
            .max(self.read_ops_total.load(Ordering::Relaxed));
        rpc_table.write_ops_total = rpc_table
            .write_ops_total
            .max(self.write_ops_total.load(Ordering::Relaxed));
        rpc_table.vector_queries_total = rpc_table
            .vector_queries_total
            .max(self.vector_queries_total.load(Ordering::Relaxed));
        rpc_table.items_total = self.items_total.load(Ordering::Relaxed);
        rpc_table.total_bytes = self.total_bytes.load(Ordering::Relaxed);
        rpc_table.cdc_events_pending = self.cdc_events_pending.load(Ordering::Relaxed);
        rpc_table.vector_segments = self.vector_segments_total.load(Ordering::Relaxed);
        let snap_seg_bytes = self.vector_segment_bytes.load(Ordering::Relaxed);
        if snap_seg_bytes > 0 {
            rpc_table.vector_segment_bytes = snap_seg_bytes;
        }
        rpc_table.vector_compacted_delta_total = rpc_table
            .vector_compacted_delta_total
            .saturating_add(self.bg_vector_compacted_total.load(Ordering::Relaxed));
        rpc_table.partition_splits_total = rpc_table
            .partition_splits_total
            .max(self.partition_splits_total.load(Ordering::Relaxed));
        rpc_table.vector_hot_extent_bytes = perf.hot_extent_bytes;
        rpc_table.vector_cold_lrc_range_bytes_total = perf.cold_lrc_range_bytes_total;
        rpc_table.vector_cold_lrc_segment_bytes = perf.cold_lrc_segment_bytes;
        rpc_table.vector_cold_cache_hits_total = perf.cold_cache_hits_total;
        rpc_table.vector_cold_cache_misses_total = perf.cold_cache_misses_total;
        rpc_table.vector_spfresh_splits_total = perf.spfresh_splits_total;
        rpc_table.vector_spfresh_merges_total = perf.spfresh_merges_total;
        rpc_table.vector_rabitq4_fastscan_queries_total = perf.rabitq4_fastscan_queries_total;
        rpc_table.tables = tables;
        rpc_table
    }

    pub fn snapshot(&self) -> TableRuntimeMetricsSnapshot {
        let summary = TableTelemetrySummary {
            read_ops_total: self.read_ops_total.load(Ordering::Relaxed),
            write_ops_total: self.write_ops_total.load(Ordering::Relaxed),
            items_total: self.items_total.load(Ordering::Relaxed),
            total_bytes: self.total_bytes.load(Ordering::Relaxed),
            partition_splits_total: self.partition_splits_total.load(Ordering::Relaxed),
            cdc_events_pending: self.cdc_events_pending.load(Ordering::Relaxed),
            vector_queries_total: self.vector_queries_total.load(Ordering::Relaxed),
            vector_segments: self.vector_segments_total.load(Ordering::Relaxed),
            vector_segment_bytes: self.vector_segment_bytes.load(Ordering::Relaxed),
            vector_compacted_delta_total: self
                .vector_compacted_vectors_total
                .load(Ordering::Relaxed),
            vector_hot_extent_bytes: self.vector_hot_extent_bytes.load(Ordering::Relaxed),
            vector_cold_lrc_range_bytes_total: self
                .vector_cold_lrc_range_bytes_total
                .load(Ordering::Relaxed),
            vector_cold_lrc_segment_bytes: self
                .vector_cold_lrc_segment_bytes
                .load(Ordering::Relaxed),
            vector_cold_cache_hits_total: self.vector_cold_cache_hits_total.load(Ordering::Relaxed),
            vector_cold_cache_misses_total: self
                .vector_cold_cache_misses_total
                .load(Ordering::Relaxed),
            vector_spfresh_splits_total: self.vector_spfresh_splits_total.load(Ordering::Relaxed),
            vector_spfresh_merges_total: self.vector_spfresh_merges_total.load(Ordering::Relaxed),
            vector_rabitq4_fastscan_queries_total: self
                .vector_rabitq4_fastscan_queries_total
                .load(Ordering::Relaxed),
            ..Default::default()
        };
        TableRuntimeMetricsSnapshot {
            summary,
            errors_total: self.errors_total.load(Ordering::Relaxed),
            latency_ns_total: self.latency_ns_total.load(Ordering::Relaxed),
            ttl_reaped_total: self.ttl_reaped_total.load(Ordering::Relaxed),
            gsi_applied_total: self.gsi_applied_total.load(Ordering::Relaxed),
            vector_oversample_sum: self.vector_oversample_sum.load(Ordering::Relaxed),
            vector_nprobe_sum: self.vector_nprobe_sum.load(Ordering::Relaxed),
            vector_compactions_total: self.vector_compactions_total.load(Ordering::Relaxed),
            bg_vector_compacted_total: self.bg_vector_compacted_total.load(Ordering::Relaxed),
            vector_cascade_stage1_screened_total: self
                .vector_cascade_stage1_screened_total
                .load(Ordering::Relaxed),
            vector_cascade_stage1_kept_total: self
                .vector_cascade_stage1_kept_total
                .load(Ordering::Relaxed),
            vector_cascade_stage2_scored_total: self
                .vector_cascade_stage2_scored_total
                .load(Ordering::Relaxed),
            vector_cascade_rerank_evaluated_total: self
                .vector_cascade_rerank_evaluated_total
                .load(Ordering::Relaxed),
            vector_cascade_rerank_early_stopped_total: self
                .vector_cascade_rerank_early_stopped_total
                .load(Ordering::Relaxed),
            vector_microbatch_fused_batches_total: self
                .vector_microbatch_fused_batches_total
                .load(Ordering::Relaxed),
            vector_microbatch_fused_queries_total: self
                .vector_microbatch_fused_queries_total
                .load(Ordering::Relaxed),
            vector_microbatch_bypassed_total: self
                .vector_microbatch_bypassed_total
                .load(Ordering::Relaxed),
        }
    }
}
