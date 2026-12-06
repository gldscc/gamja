//! Unit tests for DynamoDB JSON 1.0 codec, error mapper, SigV4 + IAM Deny-wins, RCU/WCU admission, and HTTP gateway.
#![allow(clippy::disallowed_types)]

use crate::{
    admission::{read_cost_rcu, transact_cost_wcu, write_cost_wcu},
    auth_sigv4::{IamPolicy, SigV4Credentials, SigV4Request, sign_v4},
    config::TableGatewayConfig,
    dynamo::{
        decode_attr_value, decode_create_table, decode_item, decode_key, encode_item, encode_key,
        encode_table_description,
    },
    error::{DYNAMO_JSON_CONTENT_TYPE, DynamoError, DynamoErrorCode, DynamoErrorMapper},
    test_support::{
        MapCluster, TEST_AK, TEST_SK, TestTablePort, format_amz_date, http_post_json,
        impl_table_port, item_key, make_schema, make_verifier, split_dir, start_gateway, test_adm,
    },
};
use contracts::table::{
    AttributeValue, CompactVectorsReq, CompactVectorsResp, DistanceMetric, GetItemReq, GetItemResp,
    Item, PartitionId, ProvisionedThroughput, PutItemReq, PutItemResp, QuantizationKind, TableId,
    VectorIndexSpec, VectorQueryReq, VectorQueryResp, VectorSearchHit, VectorSearchPort,
};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Default)]
struct MockPart(Mutex<BTreeMap<(TableId, Vec<u8>), Item>>);

impl TestTablePort for MockPart {
    fn put_item(&self, r: &PutItemReq) -> Result<PutItemResp> {
        let k = item_key(&r.item)?.encode_composite_key()?;
        Ok(PutItemResp {
            attributes: self
                .0
                .lock()
                .unwrap()
                .insert((r.table_id, k), r.item.clone()),
        })
    }
    fn get_item(&self, r: &GetItemReq) -> Result<GetItemResp> {
        let k = r.key.encode_composite_key()?;
        Ok(GetItemResp {
            item: self.0.lock().unwrap().get(&(r.table_id, k)).cloned(),
        })
    }
}
impl_table_port!(MockPart);

impl VectorSearchPort for MockPart {
    fn vector_query(&self, r: &VectorQueryReq) -> Result<VectorQueryResp> {
        let hits = self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|((t, _), _)| *t == r.table_id)
            .take(r.top_k)
            .map(|(_, it)| {
                Ok(VectorSearchHit {
                    key: item_key(it)?,
                    item: Some(it.clone()),
                    score: 0.05,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(VectorQueryResp {
            hits,
            probed_lists: r.nprobe.unwrap_or(1),
        })
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 42,
            segment_bytes: 2048,
        })
    }
}

#[test]
fn dynamo_json_codec_errors_and_admission_bounds() {
    let raw = json!({
        "pk": {"S": "u1"}, "sk": {"N": "42.5"}, "raw": {"B": "AQID"}, "flag": {"BOOL": true},
        "empty": {"NULL": true}, "tags": {"SS": ["a", "b"]}, "nums": {"NS": ["1", "2"]},
        "bins": {"BS": ["AQ=="]}, "nested": {"M": {"arr": {"L": [{"S": "x"}, {"N": "9"}]}}},
        "emb": {"V": [0.25, -0.5, 0.75]}
    });
    let item = decode_item(&raw).unwrap();
    assert_eq!(
        item.get("emb"),
        Some(&AttributeValue::V(vec![0.25, -0.5, 0.75]))
    );
    assert_eq!(
        decode_item(&Value::Object(encode_item(&item))).unwrap(),
        item
    );
    for bad in [json!({"S": "a", "N": "1"}), json!({"NULL": false})] {
        assert!(decode_attr_value(&bad).is_err());
    }

    let create = json!({
        "TableName": "docs",
        "AttributeDefinitions": [{"AttributeName":"pk","AttributeType":"S"},{"AttributeName":"sk","AttributeType":"N"},{"AttributeName":"score","AttributeType":"N"}],
        "KeySchema": [{"AttributeName":"pk","KeyType":"HASH"},{"AttributeName":"sk","KeyType":"RANGE"}],
        "LocalSecondaryIndexes": [{"IndexName":"by_score","KeySchema":[{"AttributeName":"pk","KeyType":"HASH"},{"AttributeName":"score","KeyType":"RANGE"}],"Projection":{"ProjectionType":"ALL"}}],
        "VectorIndexes": [{"IndexName":"vec_idx","VectorAttribute":"emb","Dimension":3,"DistanceMetric":"COSINE","Quantization":"INT8","Nlist":8}],
        "TimeToLiveSpecification": {"AttributeName":"ttl","Enabled":true},
        "ProvisionedThroughput": {"ReadCapacityUnits":50,"WriteCapacityUnits":25}
    });
    let (schema, parts) = decode_create_table(&create, 1_700_000_000_000).unwrap();
    assert_eq!((parts, schema.vector_indexes.len()), (1, 1));
    let key = decode_key(&json!({"pk":{"S":"u1"},"sk":{"N":"7"}}), &schema.key_schema).unwrap();
    assert_eq!(encode_key(&key, &schema.key_schema)["pk"]["S"], "u1");
    let desc = encode_table_description(&schema, 1, "ACTIVE");
    assert_eq!(
        (&desc["TableName"], &desc["TableStatus"]),
        (&json!("docs"), &json!("ACTIVE"))
    );

    for (err, code) in [
        (
            Error::from(contracts::table::TableConflict::Condition(
                contracts::table::ConditionCheck::Put,
            )),
            "ConditionalCheckFailedException",
        ),
        (Error::NotFound, "ResourceNotFoundException"),
        (Error::InvalidArgument("bad".into()), "ValidationException"),
        (
            Error::ResourceExhausted("rate".into()),
            "ProvisionedThroughputExceededException",
        ),
    ] {
        let m = DynamoErrorMapper::from_model_error(err);
        let resp = DynamoErrorMapper::to_http_response(&m, "r1");
        assert!(resp.status() == 400 && resp.headers()["content-type"] == DYNAMO_JSON_CONTENT_TYPE);
        let b: Value = serde_json::from_slice(&DynamoErrorMapper::to_json_bytes(&m)).unwrap();
        assert!(b["__type"].as_str().unwrap().ends_with(code));
    }
    let tx = DynamoError::transaction_canceled(
        "c",
        vec![crate::error::CancellationReason {
            code: "ConditionalCheckFailed".into(),
            message: None,
        }],
    );
    let tb: Value = serde_json::from_slice(&DynamoErrorMapper::to_json_bytes(&tx)).unwrap();
    assert!(
        tb["__type"]
            .as_str()
            .unwrap()
            .ends_with("TransactionCanceledException")
            && tb["CancellationReasons"][0]["Code"] == "ConditionalCheckFailed"
    );

    let (adm, tid, t0) = (test_adm(), TableId(7), Instant::now());
    let tp = ProvisionedThroughput {
        read_capacity_units: 2,
        write_capacity_units: 2,
    };
    for _ in 0..4 {
        adm.admit_read_at(tid, tp, read_cost_rcu(false, 100), t0)
            .unwrap();
    }
    assert_eq!(
        adm.admit_read_at(tid, tp, read_cost_rcu(false, 100), t0)
            .unwrap_err()
            .code,
        DynamoErrorCode::ProvisionedThroughputExceededException
    );
    adm.admit_read_at(
        tid,
        tp,
        read_cost_rcu(true, 100),
        t0 + Duration::from_secs(1),
    )
    .unwrap();
    adm.admit_write_at(tid, tp, transact_cost_wcu(1, 512), t0)
        .unwrap();
    assert_eq!(
        adm.admit_write_at(tid, tp, write_cost_wcu(512), t0)
            .unwrap_err()
            .code,
        DynamoErrorCode::ProvisionedThroughputExceededException
    );
}

#[tokio::test]
async fn sigv4_deny_wins_and_http_gateway_roundtrip() {
    let pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"},{"Effect":"Deny","Action":"dynamodb:DeleteItem","Resource":"arn:aws:dynamodb:*:*:table/protected*"}]}"#;
    let parsed = IamPolicy::from_json(pol).unwrap();
    assert!(parsed.allows(
        "dynamodb:PutItem",
        "arn:aws:dynamodb:us-east-1:0:table/protected_1"
    ));
    assert!(!parsed.allows(
        "dynamodb:DeleteItem",
        "arn:aws:dynamodb:us-east-1:0:table/protected_1"
    ));

    let ver = make_verifier(true, Some(pol));
    let (body, now) = (
        br#"{"TableName":"protected_1"}"#.as_slice(),
        model::time::now_secs(),
    );
    let dt = format_amz_date(now);
    let az = sign_v4(
        SigV4Credentials {
            access_key: TEST_AK,
            secret_key: TEST_SK,
            region: "us-east-1",
            service: "dynamodb",
        },
        "POST",
        "/",
        "127.0.0.1:8000",
        &dt,
        Some("DynamoDB_20120810.PutItem"),
        body,
    );
    let mut hdrs = http::HeaderMap::new();
    for (k, v) in [
        ("host", "127.0.0.1:8000"),
        (contracts::headers::amz::DATE, dt.as_str()),
        (
            contracts::headers::amz::CONTENT_SHA256,
            &crate::auth_sigv4::sha256_hex(body),
        ),
        ("x-amz-target", "DynamoDB_20120810.PutItem"),
        ("authorization", az.as_str()),
    ] {
        hdrs.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    let mk_r = |b| SigV4Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &hdrs,
        body: b,
    };
    assert_eq!(
        ver.verify_and_authorize_at(
            mk_r(body),
            "dynamodb:PutItem",
            Some("protected_1"),
            true,
            now
        )
        .await
        .unwrap()
        .access_key,
        TEST_AK
    );
    for (act, b, code) in [
        (
            "dynamodb:DeleteItem",
            body,
            DynamoErrorCode::AccessDeniedException,
        ),
        (
            "dynamodb:PutItem",
            br#"{"TableName":"tampered"}"#.as_slice(),
            DynamoErrorCode::InvalidSignatureException,
        ),
    ] {
        assert_eq!(
            ver.verify_and_authorize_at(mk_r(b), act, Some("protected_1"), true, now)
                .await
                .unwrap_err()
                .code,
            code
        );
    }

    let mut schema = make_schema(20, "items", true, 0, 0);
    schema.vector_indexes.push(VectorIndexSpec {
        name: "emb_idx".into(),
        vector_attr: "emb".into(),
        dimension: 2,
        metric: DistanceMetric::Cosine,
        quantization: QuantizationKind::Float32,
        nlist: 4,
    });
    let dir = split_dir(schema.id, 1, &["m"]);
    let ports = BTreeMap::from([
        (PartitionId(1), Arc::new(MockPart::default())),
        (PartitionId(2), Arc::new(MockPart::default())),
    ]);
    let (addr, tx, srv) = start_gateway(
        MapCluster::with_ports(Some(schema), Some(dir), ports),
        true,
        None,
    )
    .await;

    assert_eq!(http_post_json(addr, "/", Some("DynamoDB_20120810.PutItem"), Some("dynamodb"), &json!({"TableName":"items","Item":{"pk":{"S":"alpha"},"sk":{"N":"1"},"emb":{"V":[1.0,0.0]}}})).await.0, 200);
    let (st, g) = http_post_json(
        addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        Some("dynamodb"),
        &json!({"TableName":"items","Key":{"pk":{"S":"alpha"},"sk":{"N":"1"}}}),
    )
    .await;
    assert_eq!((st, g["Item"]["pk"]["S"].as_str()), (200, Some("alpha")));
    let (st, v) = http_post_json(
        addr,
        "/v1/tables/items/vectors/query",
        None,
        Some("gamjavector"),
        &json!({"index_name":"emb_idx","vector":[1.0,0.0],"top_k":5}),
    )
    .await;
    assert_eq!((st, v["hits"].as_array().unwrap().len()), (200, 1));

    let mut cfg = TableGatewayConfig::default();
    assert!(cfg.validate().is_ok());
    cfg.use_identity_authority = false;
    assert!(cfg.validate().is_err());

    let _ = tx.send(true);
    srv.await.unwrap();
}

#[tokio::test]
async fn gateway_rejects_table_name_alias_and_empty_table_sets_before_authz() {
    let pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*"],"Resource":"*"}]}"#;
    let (addr, tx, srv) = start_gateway(MapCluster::<MockPart>::empty(), true, Some(pol)).await;

    // Unsigned requests (svc = None) on table-scoped ops with missing/snake_case/empty tables
    // MUST fail closed with ValidationException BEFORE authorization is evaluated (never
    // falling through to AccessDeniedException or empty-table "*" authorization).
    let invalid_requests: Vec<(&str, Option<&str>, Value)> = vec![
        (
            "/",
            Some("DynamoDB_20120810.GetItem"),
            json!({ "table_name": "orders", "Key": { "pk": { "S": "k1" } } }),
        ),
        (
            "/",
            Some("DynamoDB_20120810.PutItem"),
            json!({ "table_name": "orders", "Item": { "pk": { "S": "k1" } } }),
        ),
        (
            "/",
            Some("DynamoDB_20120810.BatchGetItem"),
            json!({ "RequestItems": {} }),
        ),
        (
            "/",
            Some("DynamoDB_20120810.BatchWriteItem"),
            json!({ "RequestItems": {} }),
        ),
        (
            "/",
            Some("DynamoDB_20120810.TransactGetItems"),
            json!({ "TransactItems": [] }),
        ),
        (
            "/",
            Some("DynamoDB_20120810.TransactWriteItems"),
            json!({ "TransactItems": [] }),
        ),
        (
            "/",
            Some("GamjaVector_20260101.QueryVectors"),
            json!({ "table_name": "orders", "IndexName": "emb", "Vector": [1.0, 0.0] }),
        ),
        (
            "/",
            Some("GamjaVector_20260101.HybridSearch"),
            json!({ "table_name": "orders", "DenseIndex": "emb", "DenseVector": [1.0, 0.0] }),
        ),
        (
            "/v1/vector/hybrid",
            None,
            json!({ "table_name": "orders", "DenseIndex": "emb", "DenseVector": [1.0, 0.0] }),
        ),
        (
            "/v1/vector/multivec",
            None,
            json!({ "table_name": "orders", "IndexName": "mv", "QueryVectors": [[1.0, 0.0]] }),
        ),
    ];

    for (path, target, body) in invalid_requests {
        let (st, err) = http_post_json(addr, path, target, None, &body).await;
        assert_eq!(st, 400, "expected 400 for path={path} target={target:?}");
        assert!(
            err["__type"]
                .as_str()
                .unwrap_or_default()
                .ends_with("ValidationException"),
            "expected pre-authz ValidationException for path={path} target={target:?}, got {err}"
        );
    }

    // By contrast, unscoped ListTables reaches authorization and fails with AccessDeniedException
    // when unsigned, while succeeding when properly signed.
    let (st, err) = http_post_json(
        addr,
        "/",
        Some("DynamoDB_20120810.ListTables"),
        None,
        &json!({}),
    )
    .await;
    assert_eq!(st, 400);
    assert!(
        err["__type"]
            .as_str()
            .unwrap_or_default()
            .ends_with("AccessDeniedException"),
        "expected AccessDeniedException for unsigned ListTables, got {err}"
    );
    let (st, ok) = http_post_json(
        addr,
        "/",
        Some("DynamoDB_20120810.ListTables"),
        Some("dynamodb"),
        &json!({}),
    )
    .await;
    assert_eq!(st, 200);
    assert!(ok["TableNames"].is_array());

    let _ = tx.send(true);
    srv.await.unwrap();
}
