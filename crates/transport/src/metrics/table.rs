//! Lock-free Table & Vector engine metrics snapshot and atomic RPC counters.

use contracts::table::TableMetricsSnapshot;
use std::sync::atomic::{AtomicU64, Ordering};

/// Point-in-time Table & Vector engine telemetry snapshot rendered on `:9090`.
#[derive(Clone, Debug, PartialEq)]
pub struct TableTelemetryMetrics {
    pub read_ops_total: u64,
    pub write_ops_total: u64,
    pub read_errors_total: u64,
    pub write_errors_total: u64,
    pub op_latency_buckets: [u64; 64],
    pub items_total: u64,
    pub total_bytes: u64,
    pub cdc_events_pending: u64,
    pub partition_splits_total: u64,
    pub vector_queries_total: u64,
    pub vector_query_errors_total: u64,
    pub vector_recall_ratio: f64,
    pub vector_oversample: u64,
    pub vector_nprobe: u64,
    pub vector_segments: u64,
    pub vector_segment_bytes: u64,
    pub vector_compacted_delta_total: u64,
    pub vector_hot_extent_bytes: u64,
    pub vector_cold_lrc_range_bytes_total: u64,
    pub vector_cold_lrc_segment_bytes: u64,
    pub vector_cold_cache_hits_total: u64,
    pub vector_cold_cache_misses_total: u64,
    pub vector_spfresh_splits_total: u64,
    pub vector_spfresh_merges_total: u64,
    pub vector_rabitq4_fastscan_queries_total: u64,
    pub tables: Vec<TableMetricsSnapshot>,
}

impl Default for TableTelemetryMetrics {
    fn default() -> Self {
        Self {
            read_ops_total: 0,
            write_ops_total: 0,
            read_errors_total: 0,
            write_errors_total: 0,
            op_latency_buckets: [0; 64],
            items_total: 0,
            total_bytes: 0,
            cdc_events_pending: 0,
            partition_splits_total: 0,
            vector_queries_total: 0,
            vector_query_errors_total: 0,
            vector_recall_ratio: 0.0,
            vector_oversample: 0,
            vector_nprobe: 0,
            vector_segments: 0,
            vector_segment_bytes: 0,
            vector_compacted_delta_total: 0,
            vector_hot_extent_bytes: 0,
            vector_cold_lrc_range_bytes_total: 0,
            vector_cold_lrc_segment_bytes: 0,
            vector_cold_cache_hits_total: 0,
            vector_cold_cache_misses_total: 0,
            vector_spfresh_splits_total: 0,
            vector_spfresh_merges_total: 0,
            vector_rabitq4_fastscan_queries_total: 0,
            tables: Vec::new(),
        }
    }
}

/// Atomic Table & Vector counters updated lock-free by `:7000` `/v1/table/*` handlers.
pub struct TableRpcMetrics {
    read_ops_total: AtomicU64,
    write_ops_total: AtomicU64,
    read_errors_total: AtomicU64,
    write_errors_total: AtomicU64,
    op_latency_buckets: [AtomicU64; 64],
    partition_splits_total: AtomicU64,
    vector_queries_total: AtomicU64,
    vector_query_errors_total: AtomicU64,
    last_vector_oversample: AtomicU64,
    last_vector_nprobe: AtomicU64,
    vector_compacted_delta_total: AtomicU64,
    vector_segment_bytes_last: AtomicU64,
}

impl Default for TableRpcMetrics {
    fn default() -> Self {
        Self {
            read_ops_total: AtomicU64::new(0),
            write_ops_total: AtomicU64::new(0),
            read_errors_total: AtomicU64::new(0),
            write_errors_total: AtomicU64::new(0),
            op_latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            partition_splits_total: AtomicU64::new(0),
            vector_queries_total: AtomicU64::new(0),
            vector_query_errors_total: AtomicU64::new(0),
            last_vector_oversample: AtomicU64::new(0),
            last_vector_nprobe: AtomicU64::new(0),
            vector_compacted_delta_total: AtomicU64::new(0),
            vector_segment_bytes_last: AtomicU64::new(0),
        }
    }
}

impl TableRpcMetrics {
    pub fn record_read(&self, ok: bool, elapsed_ns: u64) {
        self.read_ops_total.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.read_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        self.record_latency(elapsed_ns);
    }

    pub fn record_write(&self, ok: bool, elapsed_ns: u64) {
        self.write_ops_total.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.write_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        self.record_latency(elapsed_ns);
    }

    pub fn record_vector_query(
        &self,
        ok: bool,
        elapsed_ns: u64,
        nprobe: Option<usize>,
        oversample: Option<usize>,
    ) {
        self.vector_queries_total.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.vector_query_errors_total
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Some(n) = nprobe {
            self.last_vector_nprobe.store(n as u64, Ordering::Relaxed);
        }
        if let Some(o) = oversample {
            self.last_vector_oversample
                .store(o as u64, Ordering::Relaxed);
        }
        self.record_latency(elapsed_ns);
    }

    pub fn record_compaction(&self, ok: bool, elapsed_ns: u64, compacted: u64, seg_bytes: u64) {
        self.write_ops_total.fetch_add(1, Ordering::Relaxed);
        if ok {
            self.vector_compacted_delta_total
                .fetch_add(compacted, Ordering::Relaxed);
            self.vector_segment_bytes_last
                .store(seg_bytes, Ordering::Relaxed);
        } else {
            self.write_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        self.record_latency(elapsed_ns);
    }

    pub fn record_split(&self, ok: bool, is_seal: bool, elapsed_ns: u64) {
        if ok && is_seal {
            self.partition_splits_total.fetch_add(1, Ordering::Relaxed);
        } else if !ok {
            self.write_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        self.record_latency(elapsed_ns);
    }

    fn record_latency(&self, elapsed_ns: u64) {
        let bucket = if elapsed_ns <= 1 {
            0
        } else {
            (64 - (elapsed_ns - 1).leading_zeros() as usize).min(63)
        };
        self.op_latency_buckets[bucket].fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TableTelemetryMetrics {
        let mut op_latency_buckets = [0u64; 64];
        for (dst, src) in op_latency_buckets
            .iter_mut()
            .zip(self.op_latency_buckets.iter())
        {
            *dst = src.load(Ordering::Relaxed);
        }
        TableTelemetryMetrics {
            read_ops_total: self.read_ops_total.load(Ordering::Relaxed),
            write_ops_total: self.write_ops_total.load(Ordering::Relaxed),
            read_errors_total: self.read_errors_total.load(Ordering::Relaxed),
            write_errors_total: self.write_errors_total.load(Ordering::Relaxed),
            op_latency_buckets,
            items_total: 0,
            total_bytes: 0,
            cdc_events_pending: 0,
            partition_splits_total: self.partition_splits_total.load(Ordering::Relaxed),
            vector_queries_total: self.vector_queries_total.load(Ordering::Relaxed),
            vector_query_errors_total: self.vector_query_errors_total.load(Ordering::Relaxed),
            vector_recall_ratio: 0.0,
            vector_oversample: self.last_vector_oversample.load(Ordering::Relaxed),
            vector_nprobe: self.last_vector_nprobe.load(Ordering::Relaxed),
            vector_segments: 0,
            vector_segment_bytes: self.vector_segment_bytes_last.load(Ordering::Relaxed),
            vector_compacted_delta_total: self.vector_compacted_delta_total.load(Ordering::Relaxed),
            vector_hot_extent_bytes: 0,
            vector_cold_lrc_range_bytes_total: 0,
            vector_cold_lrc_segment_bytes: 0,
            vector_cold_cache_hits_total: 0,
            vector_cold_cache_misses_total: 0,
            vector_spfresh_splits_total: 0,
            vector_spfresh_merges_total: 0,
            vector_rabitq4_fastscan_queries_total: 0,
            tables: Vec::new(),
        }
    }
}
