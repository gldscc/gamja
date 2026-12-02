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

macro_rules! define_atomic_counters {
    ($(
        $(#[$meta:meta])*
        pub struct $name:ident {
            $($field:ident),* $(,)?
        }
    )*) => {
        $(
            $(#[$meta])*
            #[derive(Default)]
            pub struct $name {
                $(pub $field: AtomicU64,)*
            }
        )*
    };
}

define_atomic_counters! {
    /// Table read/write/error/latency, inventory, split, CDC, TTL, and GSI counters.
    pub struct TableOpsCounters {
        read_ops_total,
        write_ops_total,
        errors_total,
        latency_ns_total,
        items_total,
        total_bytes,
        partition_splits_total,
        cdc_events_pending,
        ttl_reaped_total,
        gsi_applied_total,
    }

    /// Vector segment, compaction, Cold Tier 2 LRC cache, and SPFresh structural counters.
    pub struct VectorStorageCounters {
        segments_total,
        segment_bytes,
        compactions_total,
        compacted_vectors_total,
        bg_compacted_total,
        hot_extent_bytes,
        cold_lrc_range_bytes_total,
        cold_lrc_segment_bytes,
        cold_cache_hits_total,
        cold_cache_misses_total,
        spfresh_splits_total,
        spfresh_merges_total,
    }

    /// Vector query, RaBitQ4 fastscan, cascade screening/rerank, and micro-batch counters.
    pub struct VectorQueryCounters {
        queries_total,
        oversample_sum,
        nprobe_sum,
        rabitq4_fastscan_queries_total,
        cascade_stage1_screened_total,
        cascade_stage1_kept_total,
        cascade_stage2_scored_total,
        cascade_rerank_evaluated_total,
        cascade_rerank_early_stopped_total,
        microbatch_fused_batches_total,
        microbatch_fused_queries_total,
        microbatch_bypassed_total,
    }
}

/// Lock-free counters updated on Table/Vector operations and background sweeps.
#[derive(Default)]
pub struct TableRuntimeMetrics {
    pub ops: TableOpsCounters,
    pub vector_storage: VectorStorageCounters,
    pub vector_query: VectorQueryCounters,
}

impl TableRuntimeMetrics {
    pub fn record_read(&self, elapsed_ns: u64, ok: bool) {
        self.ops.read_ops_total.fetch_add(1, Ordering::Relaxed);
        self.ops
            .latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if !ok {
            self.ops.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_write(&self, elapsed_ns: u64, ok: bool) {
        self.ops.write_ops_total.fetch_add(1, Ordering::Relaxed);
        self.ops
            .latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if !ok {
            self.ops.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_vector_query(
        &self,
        elapsed_ns: u64,
        oversample: Option<usize>,
        nprobe: Option<usize>,
        ok: bool,
    ) {
        self.vector_query
            .queries_total
            .fetch_add(1, Ordering::Relaxed);
        self.vector_query
            .oversample_sum
            .fetch_add(oversample.unwrap_or(0) as u64, Ordering::Relaxed);
        self.vector_query
            .nprobe_sum
            .fetch_add(nprobe.unwrap_or(0) as u64, Ordering::Relaxed);
        self.ops
            .latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if !ok {
            self.ops.errors_total.fetch_add(1, Ordering::Relaxed);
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
        self.vector_storage
            .compactions_total
            .fetch_add(1, Ordering::Relaxed);
        self.ops
            .latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if ok {
            self.vector_storage
                .compacted_vectors_total
                .fetch_add(compacted_vectors, Ordering::Relaxed);
            if background {
                self.vector_storage
                    .bg_compacted_total
                    .fetch_add(compacted_vectors, Ordering::Relaxed);
            }
            self.vector_storage
                .segment_bytes
                .store(segment_bytes, Ordering::Relaxed);
        } else {
            self.ops.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_split(&self) {
        self.ops
            .partition_splits_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ttl_reaped(&self, count: usize) {
        if count > 0 {
            self.ops
                .ttl_reaped_total
                .fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    pub fn record_gsi_applied(&self, count: usize) {
        if count > 0 {
            self.ops
                .gsi_applied_total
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
        self.ops.items_total.store(items, Ordering::Relaxed);
        self.ops.total_bytes.store(bytes, Ordering::Relaxed);
        self.ops
            .cdc_events_pending
            .store(cdc_pending, Ordering::Relaxed);
        self.vector_storage
            .segments_total
            .store(segments, Ordering::Relaxed);
        if segment_bytes > 0 {
            self.vector_storage
                .segment_bytes
                .store(segment_bytes, Ordering::Relaxed);
        }
        self.sync_vector_perf(engine);
        per_table
    }

    pub fn sync_vector_perf(&self, engine: &TableEngine) {
        let perf = engine.vector_perf_metrics();
        let vs = &self.vector_storage;
        vs.hot_extent_bytes
            .store(perf.hot_extent_bytes, Ordering::Relaxed);
        vs.cold_lrc_range_bytes_total
            .store(perf.cold_lrc_range_bytes_total, Ordering::Relaxed);
        vs.cold_lrc_segment_bytes
            .store(perf.cold_lrc_segment_bytes, Ordering::Relaxed);
        vs.cold_cache_hits_total
            .store(perf.cold_cache_hits_total, Ordering::Relaxed);
        vs.cold_cache_misses_total
            .store(perf.cold_cache_misses_total, Ordering::Relaxed);
        vs.spfresh_splits_total
            .store(perf.spfresh_splits_total, Ordering::Relaxed);
        vs.spfresh_merges_total
            .store(perf.spfresh_merges_total, Ordering::Relaxed);

        let vq = &self.vector_query;
        vq.rabitq4_fastscan_queries_total
            .store(perf.rabitq4_fastscan_queries_total, Ordering::Relaxed);
        vq.cascade_stage1_screened_total
            .store(perf.cascade_stage1_screened_total, Ordering::Relaxed);
        vq.cascade_stage1_kept_total
            .store(perf.cascade_stage1_kept_total, Ordering::Relaxed);
        vq.cascade_stage2_scored_total
            .store(perf.cascade_stage2_scored_total, Ordering::Relaxed);
        vq.cascade_rerank_evaluated_total
            .store(perf.cascade_rerank_evaluated_total, Ordering::Relaxed);
        vq.cascade_rerank_early_stopped_total
            .store(perf.cascade_rerank_early_stopped_total, Ordering::Relaxed);
        vq.microbatch_fused_batches_total
            .store(perf.microbatch_fused_batches_total, Ordering::Relaxed);
        vq.microbatch_fused_queries_total
            .store(perf.microbatch_fused_queries_total, Ordering::Relaxed);
        vq.microbatch_bypassed_total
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
        let (ops, vs, vq) = (&self.ops, &self.vector_storage, &self.vector_query);
        rpc_table.read_ops_total = rpc_table
            .read_ops_total
            .max(ops.read_ops_total.load(Ordering::Relaxed));
        rpc_table.write_ops_total = rpc_table
            .write_ops_total
            .max(ops.write_ops_total.load(Ordering::Relaxed));
        rpc_table.vector_queries_total = rpc_table
            .vector_queries_total
            .max(vq.queries_total.load(Ordering::Relaxed));
        rpc_table.items_total = ops.items_total.load(Ordering::Relaxed);
        rpc_table.total_bytes = ops.total_bytes.load(Ordering::Relaxed);
        rpc_table.cdc_events_pending = ops.cdc_events_pending.load(Ordering::Relaxed);
        rpc_table.vector_segments = vs.segments_total.load(Ordering::Relaxed);
        let snap_seg_bytes = vs.segment_bytes.load(Ordering::Relaxed);
        if snap_seg_bytes > 0 {
            rpc_table.vector_segment_bytes = snap_seg_bytes;
        }
        rpc_table.vector_compacted_delta_total = rpc_table
            .vector_compacted_delta_total
            .saturating_add(vs.bg_compacted_total.load(Ordering::Relaxed));
        rpc_table.partition_splits_total = rpc_table
            .partition_splits_total
            .max(ops.partition_splits_total.load(Ordering::Relaxed));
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
        let (ops, vs, vq) = (&self.ops, &self.vector_storage, &self.vector_query);
        let summary = TableTelemetrySummary {
            read_ops_total: ops.read_ops_total.load(Ordering::Relaxed),
            write_ops_total: ops.write_ops_total.load(Ordering::Relaxed),
            items_total: ops.items_total.load(Ordering::Relaxed),
            total_bytes: ops.total_bytes.load(Ordering::Relaxed),
            partition_splits_total: ops.partition_splits_total.load(Ordering::Relaxed),
            cdc_events_pending: ops.cdc_events_pending.load(Ordering::Relaxed),
            vector_queries_total: vq.queries_total.load(Ordering::Relaxed),
            vector_segments: vs.segments_total.load(Ordering::Relaxed),
            vector_segment_bytes: vs.segment_bytes.load(Ordering::Relaxed),
            vector_compacted_delta_total: vs.compacted_vectors_total.load(Ordering::Relaxed),
            vector_hot_extent_bytes: vs.hot_extent_bytes.load(Ordering::Relaxed),
            vector_cold_lrc_range_bytes_total: vs
                .cold_lrc_range_bytes_total
                .load(Ordering::Relaxed),
            vector_cold_lrc_segment_bytes: vs.cold_lrc_segment_bytes.load(Ordering::Relaxed),
            vector_cold_cache_hits_total: vs.cold_cache_hits_total.load(Ordering::Relaxed),
            vector_cold_cache_misses_total: vs.cold_cache_misses_total.load(Ordering::Relaxed),
            vector_spfresh_splits_total: vs.spfresh_splits_total.load(Ordering::Relaxed),
            vector_spfresh_merges_total: vs.spfresh_merges_total.load(Ordering::Relaxed),
            vector_rabitq4_fastscan_queries_total: vq
                .rabitq4_fastscan_queries_total
                .load(Ordering::Relaxed),
            ..Default::default()
        };
        TableRuntimeMetricsSnapshot {
            summary,
            errors_total: ops.errors_total.load(Ordering::Relaxed),
            latency_ns_total: ops.latency_ns_total.load(Ordering::Relaxed),
            ttl_reaped_total: ops.ttl_reaped_total.load(Ordering::Relaxed),
            gsi_applied_total: ops.gsi_applied_total.load(Ordering::Relaxed),
            vector_oversample_sum: vq.oversample_sum.load(Ordering::Relaxed),
            vector_nprobe_sum: vq.nprobe_sum.load(Ordering::Relaxed),
            vector_compactions_total: vs.compactions_total.load(Ordering::Relaxed),
            bg_vector_compacted_total: vs.bg_compacted_total.load(Ordering::Relaxed),
            vector_cascade_stage1_screened_total: vq
                .cascade_stage1_screened_total
                .load(Ordering::Relaxed),
            vector_cascade_stage1_kept_total: vq.cascade_stage1_kept_total.load(Ordering::Relaxed),
            vector_cascade_stage2_scored_total: vq
                .cascade_stage2_scored_total
                .load(Ordering::Relaxed),
            vector_cascade_rerank_evaluated_total: vq
                .cascade_rerank_evaluated_total
                .load(Ordering::Relaxed),
            vector_cascade_rerank_early_stopped_total: vq
                .cascade_rerank_early_stopped_total
                .load(Ordering::Relaxed),
            vector_microbatch_fused_batches_total: vq
                .microbatch_fused_batches_total
                .load(Ordering::Relaxed),
            vector_microbatch_fused_queries_total: vq
                .microbatch_fused_queries_total
                .load(Ordering::Relaxed),
            vector_microbatch_bypassed_total: vq.microbatch_bypassed_total.load(Ordering::Relaxed),
        }
    }
}
