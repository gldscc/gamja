//! Integration & regression tests for #1584 Data API result cap headers:
//! - `x-gamja-result-max-rows: 1000` against a 5M-row streaming `SELECT *` returns 1,000 rows,
//!   sets `x-gamja-result-truncated: true`, and keeps the internal `GJRDB1` RPC frame bounded.
//! - `x-gamja-result-max-bytes: 1048576` returns a whole-row prefix `<= 1 MiB` (both RPC frame
//!   and Data API JSON body) and sets `x-gamja-result-truncated: true`.
//! - Without headers, responses are AWS-shaped with no `x-gamja-result-truncated` header.
//! - Invalid header values (0, negative, non-integer, > ceilings, duplicate) return 400 `BadRequestException`.
//! - Capped `UPDATE` is never truncated and reports its full `numberOfRecordsUpdated`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use auth::sigv4::{SigV4Credentials, sha256_hex};
use bytes::Bytes;
use common::{LiveRdbStack, mint_akia_key};
use contracts::{
    headers,
    rdb::{
        MAX_RDB_RESULT_CAP_BYTES, MAX_RDB_RESULT_CAP_ROWS, MAX_RDB_WIRE_FRAME_BYTES,
        RdbBatchExecuteResp, RdbBeginTxResp, RdbColumnMeta, RdbColumnType, RdbCommandTag,
        RdbCopyOutResp, RdbError, RdbFuture, RdbIsolationLevel, RdbPort, RdbQueryResult,
        RdbRequest, RdbResponse, RdbResultCap, RdbRoleAuthInfo, RdbRow, RdbSessionContext, RdbTxId,
        RdbValue, apply_rdb_result_cap, decode_rdb_request, decode_rdb_response,
        encode_rdb_request, encode_rdb_response, rdb_query_result_envelope_bytes,
        rdb_row_encoded_bytes,
    },
};
use gamja_gw_rdb::{
    auth::RdsDataVerifier,
    data_api::{DataApiOptions, RdsDataApiApp},
};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use model::time::{format_amz_date, now_secs};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};
use zeroize::Zeroizing;

/// Virtual 5M-row RDB backend that round-trips every request/response through the real `GJRDB1`
/// RPC codec (`encode_rdb_request`/`encode_rdb_response`) so tests verify exact wire frame bounds.
struct StreamingFiveMillionBackend {
    last_rpc_frame_bytes: Mutex<usize>,
    last_cap_received: Mutex<Option<RdbResultCap>>,
}

impl StreamingFiveMillionBackend {
    fn new() -> Self {
        Self {
            last_rpc_frame_bytes: Mutex::new(0),
            last_cap_received: Mutex::new(None),
        }
    }

    fn last_rpc_frame_bytes(&self) -> usize {
        *self.last_rpc_frame_bytes.lock()
    }

    fn last_cap_received(&self) -> Option<RdbResultCap> {
        *self.last_cap_received.lock()
    }
}

impl RdbPort for StreamingFiveMillionBackend {
    fn execute_statement_capped<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
        result_cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        let req_wire = encode_rdb_request(&RdbRequest::ExecuteStatement {
            session: session.clone(),
            sql: sql.to_owned(),
            params: params.to_vec(),
            result_cap,
        })
        .expect("encode request");
        let RdbRequest::ExecuteStatement {
            sql, result_cap, ..
        } = decode_rdb_request(&req_wire).expect("decode request")
        else {
            unreachable!();
        };
        *self.last_cap_received.lock() = result_cap;

        Box::pin(async move {
            if let Some(cap) = result_cap {
                cap.validate()?;
            }
            let res = if sql.trim().to_ascii_uppercase().starts_with("UPDATE") {
                RdbQueryResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    command_tag: RdbCommandTag::Update(42),
                    rows_affected: 42,
                    tx_id: None,
                    truncated: false,
                }
            } else if sql.contains("small_table") {
                let cols = vec![
                    RdbColumnMeta::simple("id", RdbColumnType::Int8, false),
                    RdbColumnMeta::simple("name", RdbColumnType::Text, false),
                ];
                let rows: Vec<RdbRow> = (1..=3)
                    .map(|i| RdbRow {
                        values: vec![RdbValue::Int8(i), RdbValue::Text(format!("row-{i}"))],
                    })
                    .collect();
                let mut res = RdbQueryResult {
                    columns: cols,
                    rows,
                    command_tag: RdbCommandTag::Select(3),
                    rows_affected: 3,
                    tx_id: None,
                    truncated: false,
                };
                if let Some(cap) = result_cap {
                    apply_rdb_result_cap(&mut res, cap);
                }
                res
            } else {
                // Simulate streaming over a 5,000,000-row table with 2 KiB payload per row.
                const VIRTUAL_ROWS: usize = 5_000_000;
                let cols = vec![
                    RdbColumnMeta::simple("pk", RdbColumnType::Int8, false),
                    RdbColumnMeta::simple("payload", RdbColumnType::Text, false),
                ];
                let cap = result_cap.expect("5M-row test must carry a result cap");
                let max_rows = cap.max_rows.unwrap_or(VIRTUAL_ROWS);
                let max_frame_bytes = cap
                    .max_bytes
                    .unwrap_or(MAX_RDB_WIRE_FRAME_BYTES)
                    .min(MAX_RDB_WIRE_FRAME_BYTES);
                let base = rdb_query_result_envelope_bytes(&cols, &RdbCommandTag::Select(0), None);
                let body = "a".repeat(2_048);
                let mut rows = Vec::new();
                let mut used_rows_bytes = 0usize;
                let mut truncated = false;
                for i in 1..=VIRTUAL_ROWS {
                    if rows.len() >= max_rows {
                        truncated = true;
                        break;
                    }
                    let vals = vec![RdbValue::Int8(i as i64), RdbValue::Text(body.clone())];
                    let sep = usize::from(!rows.is_empty());
                    let next_bytes = used_rows_bytes + sep + rdb_row_encoded_bytes(&vals);
                    if base + next_bytes + 16 > max_frame_bytes {
                        truncated = true;
                        break;
                    }
                    used_rows_bytes = next_bytes;
                    rows.push(RdbRow { values: vals });
                }
                let n = rows.len() as u64;
                let mut res = RdbQueryResult {
                    columns: cols,
                    rows,
                    command_tag: RdbCommandTag::Select(n),
                    rows_affected: n,
                    tx_id: None,
                    truncated,
                };
                apply_rdb_result_cap(&mut res, cap);
                res
            };

            let resp_wire = encode_rdb_response(&RdbResponse::Query(res))
                .expect("capped response must never exceed MAX_RDB_WIRE_FRAME_BYTES");
            *self.last_rpc_frame_bytes.lock() = resp_wire.len();
            let RdbResponse::Query(decoded) =
                decode_rdb_response(&resp_wire).expect("decode response")
            else {
                unreachable!();
            };
            Ok(decoded)
        })
    }

    fn batch_execute<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn begin_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn copy_in<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        _cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        let name = role_name.to_owned();
        Box::pin(async move {
            Ok(RdbRoleAuthInfo {
                role_name: name,
                can_login: true,
                is_superuser: true,
                has_rds_iam: false,
                scram_verifier: None,
            })
        })
    }
}

fn build_app(
    backend: Arc<StreamingFiveMillionBackend>,
    authority: Arc<auth::Authority>,
) -> Arc<RdsDataApiApp> {
    RdsDataApiApp::new(
        backend,
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(authority))),
        None,
        DataApiOptions {
            default_cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x44u8; 32]),
            max_active_requests: 16,
            max_body_bytes: 1024 * 1024,
            max_inflight_body_bytes: 2 * 1024 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    )
}

async fn post_execute(
    app: &Arc<RdsDataApiApp>,
    ak: &str,
    sk: &str,
    body: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, http::HeaderMap, Bytes) {
    let raw = serde_json::to_vec(&body).unwrap();
    let payload_hash = sha256_hex(&raw);
    let host = "127.0.0.1:8086";
    let amz_date = format_amz_date(now_secs());
    let signed_headers = [
        ("host", host),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date.as_str()),
    ];
    let auth_header = auth::sigv4::sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "rds-data",
        },
        "POST",
        "/Execute",
        "",
        &signed_headers,
        &amz_date,
        &payload_hash,
    );
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, raw.len().to_string())
        .header("x-amz-date", amz_date)
        .header("x-amz-content-sha256", payload_hash)
        .header(header::AUTHORIZATION, auth_header);
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(Bytes::from(raw))).unwrap();
    let resp = Arc::clone(app).handle_http_body(req).await;
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, hdrs, bytes)
}

async fn post_live_execute(
    stack: &LiveRdbStack,
    addr: SocketAddr,
    ak: &str,
    sk: &str,
    body_json: &Value,
    extra_headers: &[(&str, &str)],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let body = serde_json::to_vec(body_json).unwrap();
    let payload_hash = sha256_hex(&body);
    let host = addr.to_string();
    let amz_date = format_amz_date(now_secs());
    let signed = [
        ("host", host.as_str()),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date.as_str()),
    ];
    let auth_header = auth::sigv4::sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "rds-data",
        },
        "POST",
        "/Execute",
        "",
        &signed,
        &amz_date,
        &payload_hash,
    );
    let mut req = format!(
        "POST /Execute HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-Amz-Date: {amz_date}\r\n\
         X-Amz-Content-Sha256: {payload_hash}\r\n\
         Authorization: {auth_header}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");

    let material = pki::tls::ClusterPeerMaterial::from_pem(
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        &stack.ca_pem,
    )
    .unwrap();
    let mut cfg = (*material.client_config().unwrap()).clone();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut stream = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let resp_headers = head
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    (status, resp_headers, raw[split + 4..].to_vec())
}

fn execute_body(sql: &str) -> Value {
    json!({
        "resourceArn": "arn:aws:rds:us-east-1:123456789012:cluster:default",
        "secretArn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-cred",
        "database": "postgres",
        "sql": sql,
        "includeResultMetadata": true
    })
}

const DATA_API_ALLOW_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;

#[tokio::test]
async fn data_api_max_rows_and_max_bytes_cap_five_million_row_select() {
    let stack = LiveRdbStack::start().await;
    let authority = stack.authority();
    let (ak, sk) = mint_akia_key(&authority, "rdb-cap-tester", DATA_API_ALLOW_POLICY).await;
    authority.authorizer().record_security_sync();
    stack.sync_gw_authz();

    let backend = Arc::new(StreamingFiveMillionBackend::new());
    let app = build_app(Arc::clone(&backend), authority);

    // AC 4: x-gamja-result-max-rows: 1000 against 5M-row SELECT *.
    let (status, hdrs, body) = post_execute(
        &app,
        &ak,
        &sk,
        execute_body("SELECT * FROM five_million_table"),
        &[(headers::RDB_RESULT_MAX_ROWS, "1000")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        hdrs.get(headers::RDB_RESULT_TRUNCATED)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["records"].as_array().unwrap().len(), 1_000);
    assert_eq!(
        backend.last_cap_received(),
        Some(RdbResultCap {
            max_rows: Some(1_000),
            max_bytes: None,
        })
    );
    assert!(backend.last_rpc_frame_bytes() <= MAX_RDB_WIRE_FRAME_BYTES);
    // 1000 rows * ~2 KiB + small framing overhead is well under 3 MiB.
    assert!(backend.last_rpc_frame_bytes() < 3 * 1024 * 1024);

    // AC 5: x-gamja-result-max-bytes: 1048576 => whole-row prefix <= 1 MiB (both RPC and HTTP JSON).
    let (status, hdrs, body) = post_execute(
        &app,
        &ak,
        &sk,
        execute_body("SELECT * FROM five_million_table"),
        &[(headers::RDB_RESULT_MAX_BYTES, "1048576")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        hdrs.get(headers::RDB_RESULT_TRUNCATED)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert!(
        backend.last_rpc_frame_bytes() <= 1_048_576,
        "RPC frame exceeded 1 MiB: {}",
        backend.last_rpc_frame_bytes()
    );
    assert!(
        body.len() <= 1_048_576,
        "Data API JSON response exceeded 1 MiB: {}",
        body.len()
    );
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    let records = parsed["records"].as_array().unwrap();
    assert!(!records.is_empty());
    // Every kept row is complete (2 columns: pk and payload).
    assert!(records.iter().all(|r| r.as_array().unwrap().len() == 2));

    // Also verify formatRecordsAs: "JSON" obeys x-gamja-result-max-bytes.
    let mut json_fmt_body = execute_body("SELECT * FROM five_million_table");
    json_fmt_body["formatRecordsAs"] = json!("JSON");
    let (status, hdrs, body) = post_execute(
        &app,
        &ak,
        &sk,
        json_fmt_body,
        &[(headers::RDB_RESULT_MAX_BYTES, "65536")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        hdrs.get(headers::RDB_RESULT_TRUNCATED)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert!(body.len() <= 65_536);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    let formatted_rows: Value =
        serde_json::from_str(parsed["formattedRecords"].as_str().unwrap()).unwrap();
    assert!(!formatted_rows.as_array().unwrap().is_empty());

    // Live E2E over real gw-rdb (:8086) -> transport (:7000 mTLS) -> gamja-agent RdbEngine:
    // create table, seed 25 rows, query with max-rows=10 and keyset seek (id > 10).
    let (st, _, _) = post_live_execute(
        &stack,
        stack.gw.data_api_addr(),
        &ak,
        &sk,
        &execute_body("CREATE TABLE live_cap_e2e (id BIGINT PRIMARY KEY, body TEXT NOT NULL)"),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let values: Vec<String> = (1..=25)
        .map(|i| format!("({i}, 'payload-{i:04}')"))
        .collect();
    let (st, _, _) = post_live_execute(
        &stack,
        stack.gw.data_api_addr(),
        &ak,
        &sk,
        &execute_body(&format!(
            "INSERT INTO live_cap_e2e (id, body) VALUES {}",
            values.join(", ")
        )),
        &[],
    )
    .await;
    assert_eq!(st, 200);

    let (st, live_hdrs, live_body) = post_live_execute(
        &stack,
        stack.gw.data_api_addr(),
        &ak,
        &sk,
        &execute_body("SELECT id, body FROM live_cap_e2e ORDER BY id ASC"),
        &[(headers::RDB_RESULT_MAX_ROWS, "10")],
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        live_hdrs
            .iter()
            .any(|(k, v)| k == headers::RDB_RESULT_TRUNCATED && v == "true"),
        "expected x-gamja-result-truncated: true, got {live_hdrs:?}"
    );
    let live_json: Value = serde_json::from_slice(&live_body).unwrap();
    assert_eq!(live_json["records"].as_array().unwrap().len(), 10);

    // Keyset seek page 2 with uncapped LIMIT 10 -> not truncated.
    let (st, live_hdrs, live_body) = post_live_execute(
        &stack,
        stack.gw.data_api_addr(),
        &ak,
        &sk,
        &execute_body("SELECT id, body FROM live_cap_e2e WHERE id > 10 ORDER BY id ASC LIMIT 10"),
        &[(headers::RDB_RESULT_MAX_ROWS, "10")],
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        !live_hdrs
            .iter()
            .any(|(k, _)| k == headers::RDB_RESULT_TRUNCATED),
        "exact SQL LIMIT == max_rows must not be marked truncated"
    );
    let live_json: Value = serde_json::from_slice(&live_body).unwrap();
    let recs = live_json["records"].as_array().unwrap();
    assert_eq!(recs.len(), 10);
    assert_eq!(recs[0][0]["longValue"], 11);
    assert_eq!(recs[9][0]["longValue"], 20);

    stack.shutdown().await;
}

#[tokio::test]
async fn data_api_no_headers_unchanged_invalid_headers_400_and_update_never_truncated() {
    let stack = LiveRdbStack::start().await;
    let authority = stack.authority();
    let (ak, sk) = mint_akia_key(&authority, "rdb-cap-tester-2", DATA_API_ALLOW_POLICY).await;
    authority.authorizer().record_security_sync();

    let backend = Arc::new(StreamingFiveMillionBackend::new());
    let app = build_app(Arc::clone(&backend), authority);

    // AC 6: No headers => AWS-shaped response, no x-gamja-result-truncated header, cap is None.
    let (status, hdrs, body) = post_execute(
        &app,
        &ak,
        &sk,
        execute_body("SELECT * FROM small_table"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(hdrs.get(headers::RDB_RESULT_TRUNCATED).is_none());
    assert_eq!(backend.last_cap_received(), None);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["records"].as_array().unwrap().len(), 3);
    assert_eq!(parsed["numberOfRecordsUpdated"], 0);
    assert!(parsed["columnMetadata"].as_array().unwrap().len() == 2);

    // AC 8: Capped UPDATE is never truncated and reports full numberOfRecordsUpdated.
    let (status, hdrs, body) = post_execute(
        &app,
        &ak,
        &sk,
        execute_body("UPDATE small_table SET name = 'updated'"),
        &[
            (headers::RDB_RESULT_MAX_ROWS, "1"),
            (headers::RDB_RESULT_MAX_BYTES, "64"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(hdrs.get(headers::RDB_RESULT_TRUNCATED).is_none());
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["numberOfRecordsUpdated"], 42);

    // AC 7: Invalid header values return 400 BadRequestException.
    let over_rows = (MAX_RDB_RESULT_CAP_ROWS + 1).to_string();
    let over_bytes = (MAX_RDB_RESULT_CAP_BYTES + 1).to_string();
    let invalid_cases: Vec<Vec<(&str, &str)>> = vec![
        vec![(headers::RDB_RESULT_MAX_ROWS, "0")],
        vec![(headers::RDB_RESULT_MAX_ROWS, "-5")],
        vec![(headers::RDB_RESULT_MAX_ROWS, "abc")],
        vec![(headers::RDB_RESULT_MAX_ROWS, "")],
        vec![(headers::RDB_RESULT_MAX_ROWS, over_rows.as_str())],
        vec![(headers::RDB_RESULT_MAX_BYTES, "0")],
        vec![(headers::RDB_RESULT_MAX_BYTES, "-1")],
        vec![(headers::RDB_RESULT_MAX_BYTES, "12.5")],
        vec![(headers::RDB_RESULT_MAX_BYTES, over_bytes.as_str())],
        vec![
            (headers::RDB_RESULT_MAX_ROWS, "10"),
            (headers::RDB_RESULT_MAX_ROWS, "20"),
        ],
    ];
    for hdr_case in invalid_cases {
        let (status, _, body) = post_execute(
            &app,
            &ak,
            &sk,
            execute_body("SELECT * FROM small_table"),
            &hdr_case,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 for headers {hdr_case:?}, got {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }

    stack.shutdown().await;
}
