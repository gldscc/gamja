use super::*;
use contracts::table::*;

#[test]
fn parses_prometheus_metrics_builds_view_and_parses_hybrid_inputs() {
    let prom = "gamja_table_ops_total{op=\"read\"} 42\ngamja_table_ops_total{op=\"write\"} 17\ngamja_table_cdc_events_pending 3\ngamja_table_partition_items{table_id=\"9\"} 120\ngamja_vector_queries_total 15\ngamja_vector_recall_ratio 0.945000\ngamja_vector_oversample_factor 4\ngamja_vector_nprobe 8\ngamja_vector_segments 2\ngamja_vector_segment_bytes 16384\ngamja_vector_compacted_delta_vectors_total 100\ngamja_vector_hot_extent_bytes 12288\ngamja_vector_cold_lrc_range_bytes_total 2048\ngamja_vector_cold_lrc_segment_bytes 65536\ngamja_vector_cold_cache_hits_total 9\ngamja_vector_cold_cache_misses_total 2\ngamja_vector_spfresh_splits_total 4\ngamja_vector_spfresh_merges_total 1\ngamja_vector_rabitq4_fastscan_queries_total 13\n";
    let mut ids = BTreeSet::new();
    let p = parse_prometheus_table_metrics(prom, &mut ids).unwrap();
    let got = [
        p.read_ops_total,
        p.write_ops_total,
        p.cdc_events_pending,
        p.vector_segments,
        p.vector_segment_bytes,
        p.vector_compacted_delta_total,
        p.vector_hot_extent_bytes,
        p.vector_cold_lrc_range_bytes_total,
        p.vector_cold_lrc_segment_bytes,
        p.vector_cold_cache_hits_total,
        p.vector_cold_cache_misses_total,
        p.vector_spfresh_splits_total,
        p.vector_spfresh_merges_total,
        p.vector_rabitq4_fastscan_queries_total,
        p.vector_nprobe,
        p.vector_oversample,
    ];
    let exp = [
        42, 17, 3, 2, 16384, 100, 12288, 2048, 65536, 9, 2, 4, 1, 13, 8, 4,
    ]
    .map(Some);
    assert!(
        ids.into_iter().eq([9])
            && got == exp
            && (p.vector_recall_ratio.unwrap() - 0.945).abs() < 1e-6
    );

    let pt = parse_prometheus_table_metrics("gamja_vector_queries_total 1\n", &mut BTreeSet::new())
        .unwrap();
    assert!(
        pt.vector_queries_total == Some(1)
            && pt.vector_hot_extent_bytes.is_none()
            && pt.vector_spfresh_splits_total.is_none()
    );

    let schema: TableSchema = serde_json::from_str(r#"{"id":11,"name":"rag-docs","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[{"name":"bm25_idx","attribute":"text","metric":{"Bm25":{"k1_millis":1200,"b_millis":750}},"tokenizer":"UnicodeWordCjk2Gram"}],"payload_indexes":[{"name":"tag_idx","attribute":"tags","field_type":"TagSet"}],"multi_vector_indexes":[{"name":"mv_idx","attribute":"tokens","dimensions":128,"metric":"Dot","compression":"RaBitQ4"}],"ttl":null,"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":42}"#).unwrap();
    let v = models::build_table_view(schema, None, None);
    assert!(
        v.sparse_indexes[0].metric == "BM25"
            && v.sparse_indexes[0].k1_millis == Some(1200)
            && v.payload_indexes[0].field_type == "TagSet"
            && v.multi_vector_indexes[0].compression == "RaBitQ4"
    );

    let j = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
    assert!(matches!(
        query::parse_fusion_value(&j(
            r#"{"type":"weighted_linear","dense_weight":0.7,"sparse_weight":0.3}"#
        ))
        .unwrap(),
        FusionStrategy::WeightedLinear { .. }
    ));
    assert!(
        matches!(query::parse_payload_predicate(&j(r#"{"And":[{"Eq":{"attribute":"tenant","value":"acme"}},{"TagContainsAny":{"attribute":"tags","tags":["rag","rust"]}}]}"#), 0).unwrap(), PayloadPredicate::And(v) if v.len() == 2)
    );
    assert_eq!(
        query::parse_payload_predicate(&j(r#"{"Eq":{"attribute":"k","value":"v"}}"#), 0).unwrap(),
        PayloadPredicate::Eq {
            attribute: "k".into(),
            value: PayloadValue::Keyword("v".into())
        }
    );
}
