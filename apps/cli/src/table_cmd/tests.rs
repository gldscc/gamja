use super::{
    decode_variable_hex, encode_split_key_for_schema, parse_compact_flags, parse_split_flags,
    vector::{
        parse::{build_create_table_request, build_hybrid_query_req, build_multivec_query_req},
        specs::{parse_dense_spec, parse_multivec_spec, parse_payload_spec, parse_sparse_spec},
    },
};
use crate::output::{OutputFormat, render_value};
use contracts::table::{
    AttributeType, DistanceMetric, ExecutionPath, FusionStrategy, HybridQueryResp,
    HybridScoredItem, KeyAttribute, KeyScalar, KeySchema, PartitionId, PayloadFieldType,
    PayloadPredicate, PayloadValue, ProvisionedThroughput, QuantizationKind, QueryPlanInfo,
    SparseMetric, SparseTokenizerMode, TableId, TableKey, TableSchema,
};
use model::Result;
use std::ffi::OsString;

fn os(s: &str) -> Vec<OsString> {
    s.split_whitespace().map(OsString::from).collect()
}

fn schema(kind: AttributeType) -> TableSchema {
    let key_schema = KeySchema {
        partition_key: KeyAttribute {
            name: "pk".into(),
            kind,
        },
        sort_key: None,
    };
    TableSchema {
        id: TableId(1),
        name: "users".into(),
        ownership: contracts::table::TableOwnership::default(),
        key_schema,
        lsis: vec![],
        gsis: vec![],
        vector_indexes: vec![],
        sparse_indexes: vec![],
        payload_indexes: vec![],
        multi_vector_indexes: vec![],
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

#[test]
fn table_cmd_parsing_specs_and_output_matrix() -> Result<()> {
    assert_eq!(
        encode_split_key_for_schema(&schema(AttributeType::String), "pk-500")?,
        KeyScalar::String("pk-500".into()).encode_order_key()?
    );
    assert_eq!(
        encode_split_key_for_schema(&schema(AttributeType::Number), "42")?,
        KeyScalar::Number("42".into()).encode_order_key()?
    );
    assert!(
        decode_variable_hex("0x10ab")? == vec![0x10, 0xab]
            && decode_variable_hex("abc").is_err()
            && decode_variable_hex("").is_err()
    );
    assert_eq!(
        parse_split_flags(&os("--split-key user-50 --expected-epoch 3"))?,
        (Some("user-50".into()), None, Some(3))
    );
    assert!(
        parse_compact_flags(&os("--partition-id 7"))? == Some(PartitionId(7))
            && parse_compact_flags(&os("--unknown")).is_err()
    );

    let (d, s, mv) = (
        parse_dense_spec("emb_idx:emb:128:cosine:rabitq4:32")?,
        parse_sparse_spec("bm25_body:body:bm25:unicode:1500:800")?,
        parse_multivec_spec("mv_col:tokens:128:dot:float32")?,
    );
    assert!((d.dimension, d.quantization) == (128, QuantizationKind::RaBitQ4));
    assert!(
        (s.metric, s.tokenizer)
            == (
                SparseMetric::Bm25 {
                    k1_millis: 1500,
                    b_millis: 800
                },
                SparseTokenizerMode::UnicodeWordCjk2Gram
            )
    );
    assert!(parse_payload_spec("pl_tags:tags:tagset")?.field_type == PayloadFieldType::TagSet);
    assert!((mv.metric, mv.compression) == (DistanceMetric::Dot, QuantizationKind::Float32));

    let (req, dry) = build_create_table_request(
        "rag-docs",
        &os(
            "--pk doc_id:string --sparse bm25_body:body:bm25 --payload pl_tenant:tenant:keyword --multivec mv_col:tokens:128:dot:rabitq4 --dry-run",
        ),
    )?;
    assert!(
        dry && req.spec.sparse_indexes.len() == 1
            && req.spec.payload_indexes.len() == 1
            && req.spec.multi_vector_indexes.len() == 1
    );

    let mut ha = os(
        "--dense-index emb_idx --dense-vector 0.1,0.2,0.3 --sparse-index bm25_body --top-k 5 --explain",
    );
    ha.extend(
        [
            "--text",
            "nvme latency",
            "--filter",
            r#"{"Eq":{"attribute":"tenant","value":{"Keyword":"acme"}}}"#,
        ]
        .map(OsString::from),
    );
    let hyb = build_hybrid_query_req(TableId(9), &ha)?;
    assert!(hyb.fusion == FusionStrategy::Rrf { k: 60 } && hyb.explain);
    assert_eq!(
        hyb.payload_filter,
        Some(PayloadPredicate::Eq {
            attribute: "tenant".into(),
            value: PayloadValue::Keyword("acme".into())
        })
    );
    assert_eq!(
        build_multivec_query_req(
            TableId(9),
            &os("--index mv_col --vectors 0.1,0.2;0.3,0.4 --top-k 3 --explain")
        )?
        .query_vectors
        .len(),
        2
    );

    let val = serde_json::to_value(HybridQueryResp {
        items: vec![HybridScoredItem {
            key: TableKey {
                pk: KeyScalar::String("doc-1".into()),
                sk: None,
            },
            item: None,
            score: 0.032,
            dense_rank: Some(1),
            sparse_rank: Some(2),
        }],
        plan: Some(QueryPlanInfo {
            execution_path: ExecutionPath::PayloadPreFilterExact,
            estimated_candidates: 12,
            selectivity_bps: 75,
        }),
    })
    .unwrap();
    for fmt in [OutputFormat::Table, OutputFormat::Json, OutputFormat::Yaml] {
        assert!(render_value(fmt, &val)?.contains("PayloadPreFilterExact"));
    }
    Ok(())
}
