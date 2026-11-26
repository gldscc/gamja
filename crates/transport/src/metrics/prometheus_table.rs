use super::TableTelemetryMetrics;
use std::fmt::Write as _;

pub(super) fn render_table_metrics(out: &mut String, tm: &TableTelemetryMetrics) {
    let _ = writeln!(
        out,
        "# HELP gamja_table_ops_total Total table operations by kind."
    );
    let _ = writeln!(out, "# TYPE gamja_table_ops_total counter");
    let _ = writeln!(
        out,
        "gamja_table_ops_total{{op=\"read\"}} {}",
        tm.read_ops_total
    );
    let _ = writeln!(
        out,
        "gamja_table_ops_total{{op=\"write\"}} {}",
        tm.write_ops_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_table_op_errors_total Total failed table and vector operations by kind."
    );
    let _ = writeln!(out, "# TYPE gamja_table_op_errors_total counter");
    let _ = writeln!(
        out,
        "gamja_table_op_errors_total{{op=\"read\"}} {}",
        tm.read_errors_total
    );
    let _ = writeln!(
        out,
        "gamja_table_op_errors_total{{op=\"write\"}} {}",
        tm.write_errors_total
    );
    let _ = writeln!(
        out,
        "gamja_table_op_errors_total{{op=\"vector\"}} {}",
        tm.vector_query_errors_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_table_op_latency_seconds Table operation latency histogram in seconds."
    );
    let _ = writeln!(out, "# TYPE gamja_table_op_latency_seconds histogram");
    const BUCKET_SHIFTS: [usize; 12] = [10, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34];
    let mut cumulative = 0u64;
    let mut idx = 0usize;
    for &shift in &BUCKET_SHIFTS {
        while idx <= shift && idx < tm.op_latency_buckets.len() {
            cumulative = cumulative.saturating_add(tm.op_latency_buckets[idx]);
            idx += 1;
        }
        let bound_secs = (1u64 << shift) as f64 / 1_000_000_000.0;
        let _ = writeln!(
            out,
            "gamja_table_op_latency_seconds_bucket{{le=\"{bound_secs:.6}\"}} {cumulative}"
        );
    }
    while idx < tm.op_latency_buckets.len() {
        cumulative = cumulative.saturating_add(tm.op_latency_buckets[idx]);
        idx += 1;
    }
    let _ = writeln!(
        out,
        "gamja_table_op_latency_seconds_bucket{{le=\"+Inf\"}} {cumulative}"
    );
    let _ = writeln!(out, "gamja_table_op_latency_seconds_count {cumulative}");

    let _ = writeln!(
        out,
        "# HELP gamja_table_items Total live items stored across local table partitions."
    );
    let _ = writeln!(out, "# TYPE gamja_table_items gauge");
    let _ = writeln!(out, "gamja_table_items {}", tm.items_total);

    let _ = writeln!(
        out,
        "# HELP gamja_table_bytes Total logical item bytes across local table partitions."
    );
    let _ = writeln!(out, "# TYPE gamja_table_bytes gauge");
    let _ = writeln!(out, "gamja_table_bytes {}", tm.total_bytes);

    let _ = writeln!(
        out,
        "# HELP gamja_table_cdc_events_pending Pending unacknowledged CDC events across local table partitions."
    );
    let _ = writeln!(out, "# TYPE gamja_table_cdc_events_pending gauge");
    let _ = writeln!(
        out,
        "gamja_table_cdc_events_pending {}",
        tm.cdc_events_pending
    );

    let _ = writeln!(
        out,
        "# HELP gamja_table_partition_splits_total Total completed partition split seals."
    );
    let _ = writeln!(out, "# TYPE gamja_table_partition_splits_total counter");
    let _ = writeln!(
        out,
        "gamja_table_partition_splits_total {}",
        tm.partition_splits_total
    );

    if !tm.tables.is_empty() {
        let _ = writeln!(
            out,
            "# HELP gamja_table_partition_items Per-table live item count."
        );
        let _ = writeln!(out, "# TYPE gamja_table_partition_items gauge");
        for row in &tm.tables {
            let _ = writeln!(
                out,
                "gamja_table_partition_items{{table_id=\"{}\"}} {}",
                row.table_id, row.item_count
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP gamja_vector_queries_total Total hybrid vector ANN queries executed."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_queries_total counter");
    let _ = writeln!(
        out,
        "gamja_vector_queries_total {}",
        tm.vector_queries_total
    );

    let recall = if tm.vector_recall_ratio.is_finite() {
        tm.vector_recall_ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let _ = writeln!(
        out,
        "# HELP gamja_vector_recall_ratio Estimated or observed vector ANN recall@k ratio."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_recall_ratio gauge");
    let _ = writeln!(out, "gamja_vector_recall_ratio {recall:.6}");

    let _ = writeln!(
        out,
        "# HELP gamja_vector_oversample_factor Active vector search rerank oversample factor."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_oversample_factor gauge");
    let _ = writeln!(
        out,
        "gamja_vector_oversample_factor {}",
        tm.vector_oversample
    );

    let _ = writeln!(
        out,
        "# HELP gamja_vector_nprobe Active SPFresh centroid probe count."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_nprobe gauge");
    let _ = writeln!(out, "gamja_vector_nprobe {}", tm.vector_nprobe);

    let _ = writeln!(
        out,
        "# HELP gamja_vector_segments Active SPFresh vector indexes present."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_segments gauge");
    let _ = writeln!(out, "gamja_vector_segments {}", tm.vector_segments);

    let _ = writeln!(
        out,
        "# HELP gamja_vector_segment_bytes Total bytes occupied by SPFresh vector segments."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_segment_bytes gauge");
    let _ = writeln!(
        out,
        "gamja_vector_segment_bytes {}",
        tm.vector_segment_bytes
    );

    let _ = writeln!(
        out,
        "# HELP gamja_vector_compacted_delta_vectors_total Total hot vec_delta embeddings compacted into SPFresh posting lists."
    );
    let _ = writeln!(
        out,
        "# TYPE gamja_vector_compacted_delta_vectors_total counter"
    );
    let _ = writeln!(
        out,
        "gamja_vector_compacted_delta_vectors_total {}",
        tm.vector_compacted_delta_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_vector_hot_extent_bytes Total bytes in hot 1-hop SPFresh posting list and raw vector extents."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_hot_extent_bytes gauge");
    let _ = writeln!(
        out,
        "gamja_vector_hot_extent_bytes {}",
        tm.vector_hot_extent_bytes
    );

    let _ = writeln!(
        out,
        "# HELP gamja_vector_cold_lrc_range_bytes_total Total bytes fetched via Cold Tier 2 LRC sub-range reads."
    );
    let _ = writeln!(
        out,
        "# TYPE gamja_vector_cold_lrc_range_bytes_total counter"
    );
    let _ = writeln!(
        out,
        "gamja_vector_cold_lrc_range_bytes_total {}",
        tm.vector_cold_lrc_range_bytes_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_vector_cold_lrc_segment_bytes Total bytes sealed into Cold Tier 2 LRC vector segments."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_cold_lrc_segment_bytes gauge");
    let _ = writeln!(
        out,
        "gamja_vector_cold_lrc_segment_bytes {}",
        tm.vector_cold_lrc_segment_bytes
    );

    let _ = writeln!(
        out,
        "# HELP gamja_vector_cold_cache_hits_total Total Cold Tier 2 S3-FIFO posting list cache hits."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_cold_cache_hits_total counter");
    let _ = writeln!(
        out,
        "gamja_vector_cold_cache_hits_total {}",
        tm.vector_cold_cache_hits_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_vector_cold_cache_misses_total Total Cold Tier 2 S3-FIFO posting list cache misses."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_cold_cache_misses_total counter");
    let _ = writeln!(
        out,
        "gamja_vector_cold_cache_misses_total {}",
        tm.vector_cold_cache_misses_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_vector_spfresh_splits_total Total SPFresh LIRE posting list split operations."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_spfresh_splits_total counter");
    let _ = writeln!(
        out,
        "gamja_vector_spfresh_splits_total {}",
        tm.vector_spfresh_splits_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_vector_spfresh_merges_total Total SPFresh LIRE posting list merge operations."
    );
    let _ = writeln!(out, "# TYPE gamja_vector_spfresh_merges_total counter");
    let _ = writeln!(
        out,
        "gamja_vector_spfresh_merges_total {}",
        tm.vector_spfresh_merges_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_vector_rabitq4_fastscan_queries_total Total RaBitQ4 FastScanBlock32 ANN queries executed."
    );
    let _ = writeln!(
        out,
        "# TYPE gamja_vector_rabitq4_fastscan_queries_total counter"
    );
    let _ = writeln!(
        out,
        "gamja_vector_rabitq4_fastscan_queries_total {}",
        tm.vector_rabitq4_fastscan_queries_total
    );
}
