use super::{
    decode_variable_hex, encode_split_key_for_schema, parse_compact_flags, parse_split_flags,
    vector_parse::{build_create_table_request, build_hybrid_query_req, build_multivec_query_req},
    vector_specs::{parse_dense_spec, parse_multivec_spec, parse_payload_spec, parse_sparse_spec},
};
use crate::output::{OutputFormat, render_value};
use contracts::table::{
    AttributeType, DistanceMetric, ExecutionPath, FusionStrategy, HybridQueryResp,
    HybridScoredItem, KeyAttribute, KeyScalar, KeySchema, PayloadFieldType, PayloadPredicate,
    PayloadValue, ProvisionedThroughput, QuantizationKind, QueryPlanInfo, SparseMetric,
    SparseTokenizerMode, TableId, TableKey, TableSchema,
};
use model::Result;
use std::ffi::OsString;

fn sample_schema(kind: AttributeType) -> TableSchema {
    TableSchema {
        id: TableId(1),
        name: "users".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1,
    }
}

#[test]
fn split_key_encoding_respects_schema_and_hex() -> Result<()> {
    let str_schema = sample_schema(AttributeType::String);
    let encoded_str = encode_split_key_for_schema(&str_schema, "pk-500")?;
    assert_eq!(
        encoded_str,
        KeyScalar::String("pk-500".into()).encode_order_key()?
    );

    let num_schema = sample_schema(AttributeType::Number);
    let encoded_num = encode_split_key_for_schema(&num_schema, "42")?;
    assert_eq!(
        encoded_num,
        KeyScalar::Number("42".into()).encode_order_key()?
    );

    assert_eq!(decode_variable_hex("0x10ab")?, vec![0x10, 0xab]);
    assert!(decode_variable_hex("abc").is_err());
    assert!(decode_variable_hex("").is_err());
    Ok(())
}

#[test]
fn split_and_compact_flags_parse_cleanly() -> Result<()> {
    let (sk, sk_hex, epoch) = parse_split_flags(&[
        OsString::from("--split-key"),
        OsString::from("user-50"),
        OsString::from("--expected-epoch"),
        OsString::from("3"),
    ])?;
    assert_eq!(sk.as_deref(), Some("user-50"));
    assert_eq!(sk_hex, None);
    assert_eq!(epoch, Some(3));

    assert_eq!(
        parse_compact_flags(&[OsString::from("--partition-id"), OsString::from("7")])?,
        Some(contracts::table::PartitionId(7))
    );
    assert!(parse_compact_flags(&[OsString::from("--unknown")]).is_err());
    Ok(())
}

#[test]
fn vector_specs_and_create_request_validate_cleanly() -> Result<()> {
    let dense = parse_dense_spec("emb_idx:emb:128:cosine:rabitq4:32")?;
    assert_eq!(dense.dimension, 128);
    assert_eq!(dense.quantization, QuantizationKind::RaBitQ4);

    let sparse = parse_sparse_spec("bm25_body:body:bm25:unicode:1500:800")?;
    assert_eq!(
        sparse.metric,
        SparseMetric::Bm25 {
            k1_millis: 1500,
            b_millis: 800
        }
    );
    assert_eq!(sparse.tokenizer, SparseTokenizerMode::UnicodeWordCjk2Gram);

    let payload = parse_payload_spec("pl_tags:tags:tagset")?;
    assert_eq!(payload.field_type, PayloadFieldType::TagSet);

    let mv = parse_multivec_spec("mv_col:tokens:128:dot:float32")?;
    assert_eq!(mv.metric, DistanceMetric::Dot);
    assert_eq!(mv.compression, QuantizationKind::Float32);

    let (req, dry_run) = build_create_table_request(
        "rag-docs",
        &[
            OsString::from("--pk"),
            OsString::from("doc_id:string"),
            OsString::from("--sparse"),
            OsString::from("bm25_body:body:bm25"),
            OsString::from("--payload"),
            OsString::from("pl_tenant:tenant:keyword"),
            OsString::from("--multivec"),
            OsString::from("mv_col:tokens:128:dot:rabitq4"),
            OsString::from("--dry-run"),
        ],
    )?;
    assert!(dry_run);
    assert_eq!(req.schema.sparse_indexes.len(), 1);
    assert_eq!(req.schema.payload_indexes.len(), 1);
    assert_eq!(req.schema.multi_vector_indexes.len(), 1);
    Ok(())
}

#[test]
fn hybrid_and_multivec_cli_queries_and_output_formats_work() -> Result<()> {
    let hybrid = build_hybrid_query_req(
        TableId(9),
        &[
            OsString::from("--dense-index"),
            OsString::from("emb_idx"),
            OsString::from("--dense-vector"),
            OsString::from("0.1,0.2,0.3"),
            OsString::from("--sparse-index"),
            OsString::from("bm25_body"),
            OsString::from("--text"),
            OsString::from("nvme latency"),
            OsString::from("--filter"),
            OsString::from(r#"{"Eq":{"attribute":"tenant","value":{"Keyword":"acme"}}}"#),
            OsString::from("--top-k"),
            OsString::from("5"),
            OsString::from("--explain"),
        ],
    )?;
    assert_eq!(hybrid.fusion, FusionStrategy::Rrf { k: 60 });
    assert_eq!(
        hybrid.payload_filter,
        Some(PayloadPredicate::Eq {
            attribute: "tenant".into(),
            value: PayloadValue::Keyword("acme".into()),
        })
    );
    assert!(hybrid.explain);

    let mv = build_multivec_query_req(
        TableId(9),
        &[
            OsString::from("--index"),
            OsString::from("mv_col"),
            OsString::from("--vectors"),
            OsString::from("0.1,0.2;0.3,0.4"),
            OsString::from("--top-k"),
            OsString::from("3"),
            OsString::from("--explain"),
        ],
    )?;
    assert_eq!(mv.query_vectors.len(), 2);

    let resp = HybridQueryResp {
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
    };
    let val = serde_json::to_value(&resp).unwrap();
    for fmt in [OutputFormat::Table, OutputFormat::Json, OutputFormat::Yaml] {
        let rendered = render_value(fmt, &val)?;
        assert!(rendered.contains("PayloadPreFilterExact"));
    }
    Ok(())
}
