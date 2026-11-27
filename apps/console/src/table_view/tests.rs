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

#[test]
fn builds_extended_table_view_and_parses_hybrid_query_inputs() {
    use contracts::table::{
        AttributeType, DistanceMetric, FusionStrategy, KeyAttribute, KeySchema,
        MultiVectorIndexSpec, PayloadFieldType, PayloadIndexSpec, PayloadPredicate, PayloadValue,
        ProvisionedThroughput, QuantizationKind, SparseIndexSpec, SparseMetric,
        SparseTokenizerMode, TableId, TableSchema,
    };

    let schema = TableSchema {
        id: TableId(11),
        name: "rag-docs".into(),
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
        sparse_indexes: vec![SparseIndexSpec {
            name: "bm25_idx".into(),
            attribute: "text".into(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        }],
        payload_indexes: vec![PayloadIndexSpec {
            name: "tag_idx".into(),
            attribute: "tags".into(),
            field_type: PayloadFieldType::TagSet,
        }],
        multi_vector_indexes: vec![MultiVectorIndexSpec {
            name: "mv_idx".into(),
            attribute: "tokens".into(),
            dimensions: 128,
            metric: DistanceMetric::Dot,
            compression: QuantizationKind::RaBitQ4,
        }],
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 42,
    };

    let view = models::build_table_view(schema, None, None);
    assert_eq!(view.sparse_indexes.len(), 1);
    assert_eq!(view.sparse_indexes[0].metric, "BM25");
    assert_eq!(view.sparse_indexes[0].k1_millis, Some(1200));
    assert_eq!(view.payload_indexes.len(), 1);
    assert_eq!(view.payload_indexes[0].field_type, "TagSet");
    assert_eq!(view.multi_vector_indexes.len(), 1);
    assert_eq!(view.multi_vector_indexes[0].compression, "RaBitQ4");

    let fusion = query::parse_fusion_value(&serde_json::json!({
        "type": "weighted_linear",
        "dense_weight": 0.7,
        "sparse_weight": 0.3
    }))
    .unwrap();
    assert!(matches!(fusion, FusionStrategy::WeightedLinear { .. }));

    let pred = query::parse_payload_predicate(
        &serde_json::json!({
            "And": [
                { "Eq": { "attribute": "tenant", "value": "acme" } },
                { "TagContainsAny": { "attribute": "tags", "tags": ["rag", "rust"] } }
            ]
        }),
        0,
    )
    .unwrap();
    assert!(matches!(pred, PayloadPredicate::And(v) if v.len() == 2));
    assert_eq!(
        query::parse_payload_predicate(
            &serde_json::json!({ "Eq": { "attribute": "k", "value": "v" } }),
            0
        )
        .unwrap(),
        PayloadPredicate::Eq {
            attribute: "k".into(),
            value: PayloadValue::Keyword("v".into()),
        }
    );
}
