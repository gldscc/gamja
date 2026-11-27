use super::*;

#[test]
fn parses_prometheus_table_and_vector_metrics_cleanly() {
    let prom = "\
# HELP gamja_table_ops_total Total table operations by kind.
gamja_table_ops_total{op=\"read\"} 42
gamja_table_ops_total{op=\"write\"} 17
gamja_table_op_errors_total{op=\"read\"} 1
gamja_table_op_errors_total{op=\"write\"} 2
gamja_table_op_errors_total{op=\"vector\"} 0
gamja_table_items 120
gamja_table_bytes 65536
gamja_table_cdc_events_pending 3
gamja_table_partition_splits_total 1
gamja_table_partition_items{table_id=\"9\"} 120
gamja_vector_queries_total 15
gamja_vector_recall_ratio 0.945000
gamja_vector_oversample_factor 4
gamja_vector_nprobe 8
gamja_vector_segments 2
gamja_vector_segment_bytes 16384
gamja_vector_compacted_delta_vectors_total 100
gamja_vector_hot_extent_bytes 12288
gamja_vector_cold_lrc_range_bytes_total 2048
gamja_vector_cold_lrc_segment_bytes 65536
gamja_vector_cold_cache_hits_total 9
gamja_vector_cold_cache_misses_total 2
gamja_vector_spfresh_splits_total 4
gamja_vector_spfresh_merges_total 1
gamja_vector_rabitq4_fastscan_queries_total 13
";
    let mut ids = BTreeSet::new();
    let parsed = parse_prometheus_table_metrics(prom, &mut ids).unwrap();
    assert_eq!(ids.into_iter().collect::<Vec<_>>(), vec![9]);
    assert_eq!(parsed.read_ops_total, Some(42));
    assert_eq!(parsed.write_ops_total, Some(17));
    assert_eq!(parsed.cdc_events_pending, Some(3));
    assert_eq!(parsed.vector_segments, Some(2));
    assert_eq!(parsed.vector_segment_bytes, Some(16384));
    assert_eq!(parsed.vector_compacted_delta_total, Some(100));
    assert_eq!(parsed.vector_hot_extent_bytes, Some(12288));
    assert_eq!(parsed.vector_cold_lrc_range_bytes_total, Some(2048));
    assert_eq!(parsed.vector_cold_lrc_segment_bytes, Some(65536));
    assert_eq!(parsed.vector_cold_cache_hits_total, Some(9));
    assert_eq!(parsed.vector_cold_cache_misses_total, Some(2));
    assert_eq!(parsed.vector_spfresh_splits_total, Some(4));
    assert_eq!(parsed.vector_spfresh_merges_total, Some(1));
    assert_eq!(parsed.vector_rabitq4_fastscan_queries_total, Some(13));
    assert_eq!(parsed.vector_nprobe, Some(8));
    assert_eq!(parsed.vector_oversample, Some(4));
    assert!((parsed.vector_recall_ratio.unwrap() - 0.945).abs() < 1e-6);

    let partial =
        parse_prometheus_table_metrics("gamja_vector_queries_total 1\n", &mut BTreeSet::new())
            .unwrap();
    assert_eq!(partial.vector_queries_total, Some(1));
    assert_eq!(partial.vector_hot_extent_bytes, None);
    assert_eq!(partial.vector_cold_lrc_range_bytes_total, None);
    assert_eq!(partial.vector_spfresh_splits_total, None);
    assert_eq!(partial.vector_rabitq4_fastscan_queries_total, None);
}
