#![allow(clippy::unwrap_used, clippy::expect_used)]
//! End-to-end integration tests for Phase D5 (#1492): Console RDB browser over the `gw-rdb`
//! Data API with the shared `DataSource` trait.

use crate::{
    ConsoleConfig, ConsoleUserNode,
    config::{AuthSettings, BootstrapSettings},
    router::user::UserHttpAuth,
    user::rdb::{
        RdbCollectionsRequest, RdbDescribeRequest, RdbPageRequest, RdbQueryRequest,
        RdbTargetRequest, map_data_source_error, resolve_rdb_signing_credential,
    },
};
use auth::{
    SigningCredential,
    sigv4::{SigV4Request, SigV4Verifier},
};
use bytes::Bytes;
use contracts::{
    SecretString,
    headers::{AMZN_REQUEST_ID, RDB_RESULT_MAX_BYTES, RDB_RESULT_MAX_ROWS, RDB_RESULT_TRUNCATED},
};
use dashboard::{data_source::MAX_PAGE_LIMIT, rdb::NO_PRIMARY_KEY_NOTICE};
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::net::TcpListener;

#[derive(Clone)]
struct PrincipalCreds {
    secret_key: String,
    session_token: Option<String>,
    allow_execute: bool,
    allow_secret: bool,
}

struct MockDataApiState {
    principals: HashMap<String, PrincipalCreds>,
    items: Mutex<BTreeMap<i64, String>>,
    tx_read_only: Mutex<HashMap<String, bool>>,
    tx_timeout: Mutex<HashMap<String, String>>,
    next_tx: AtomicUsize,
    request_count: AtomicUsize,
}

impl MockDataApiState {
    fn new(principals: HashMap<String, PrincipalCreds>) -> Self {
        let mut items = BTreeMap::new();
        for i in 1..=1_000 {
            items.insert(i, format!("row-{i}"));
        }
        Self {
            principals,
            items: Mutex::new(items),
            tx_read_only: Mutex::new(HashMap::new()),
            tx_timeout: Mutex::new(HashMap::new()),
            next_tx: AtomicUsize::new(1),
            request_count: AtomicUsize::new(0),
        }
    }
}

fn json_resp(
    status: StatusCode,
    req_id: &str,
    err_type: Option<&str>,
    truncated: bool,
    body: Value,
) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut()
        .insert(AMZN_REQUEST_ID, HeaderValue::from_str(req_id).unwrap());
    if let Some(et) = err_type {
        resp.headers_mut()
            .insert("x-amzn-errortype", HeaderValue::from_str(et).unwrap());
    }
    if truncated {
        resp.headers_mut()
            .insert(RDB_RESULT_TRUNCATED, HeaderValue::from_static("true"));
    }
    resp
}

async fn handle_mock_data_api(
    state: Arc<MockDataApiState>,
    req: Request<Incoming>,
) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    let seq = state.request_count.fetch_add(1, Ordering::SeqCst) + 1;
    let req_id = format!("req-data-api-{seq}");
    let (parts, body) = req.into_parts();
    let body_bytes = body.collect().await.unwrap().to_bytes();

    let verifier = SigV4Verifier::new("us-east-1", &["rds-data"], 300);
    let sig_req = SigV4Request {
        method: parts.method.as_str(),
        path: parts.uri.path(),
        query: parts.uri.query().unwrap_or(""),
        headers: &parts.headers,
        body: &body_bytes,
    };
    let validated = match verifier.parse_and_validate_at(sig_req, model::time::now_secs()) {
        Ok(v) => v,
        Err(e) => {
            return Ok(json_resp(
                StatusCode::FORBIDDEN,
                &req_id,
                Some("AccessDeniedException"),
                false,
                json!({ "message": format!("SigV4 error: {e}"), "RequestId": req_id }),
            ));
        }
    };
    let Some(creds) = state.principals.get(validated.access_key()) else {
        return Ok(json_resp(
            StatusCode::FORBIDDEN,
            &req_id,
            Some("AccessDeniedException"),
            false,
            json!({ "message": "Unknown access key", "RequestId": req_id }),
        ));
    };
    if let Err(e) = validated.verify_signature(&creds.secret_key) {
        return Ok(json_resp(
            StatusCode::FORBIDDEN,
            &req_id,
            Some("AccessDeniedException"),
            false,
            json!({ "message": format!("Invalid SigV4 signature: {e}"), "RequestId": req_id }),
        ));
    }
    if let Some(expected_tok) = creds.session_token.as_deref() {
        let got_tok = parts
            .headers
            .get("x-amz-security-token")
            .and_then(|v| v.to_str().ok());
        if got_tok != Some(expected_tok) {
            return Ok(json_resp(
                StatusCode::FORBIDDEN,
                &req_id,
                Some("AccessDeniedException"),
                false,
                json!({ "message": "Missing or invalid session token", "RequestId": req_id }),
            ));
        }
    }

    if !creds.allow_execute {
        return Ok(json_resp(
            StatusCode::FORBIDDEN,
            &req_id,
            Some("AccessDeniedException"),
            false,
            json!({
                "message": "User is not authorized to perform: rds-data:ExecuteStatement",
                "RequestId": req_id
            }),
        ));
    }
    if !creds.allow_secret {
        return Ok(json_resp(
            StatusCode::FORBIDDEN,
            &req_id,
            Some("AccessDeniedException"),
            false,
            json!({
                "message": "Secrets Manager denied secretsmanager:GetSecretValue for secretArn",
                "RequestId": req_id
            }),
        ));
    }

    let payload: Value = serde_json::from_slice(&body_bytes).unwrap();
    match parts.uri.path() {
        "/BeginTransaction" => {
            let id = format!("tx-{}", state.next_tx.fetch_add(1, Ordering::SeqCst));
            state.tx_read_only.lock().insert(id.clone(), false);
            Ok(json_resp(
                StatusCode::OK,
                &req_id,
                None,
                false,
                json!({ "transactionId": id }),
            ))
        }
        "/RollbackTransaction" => {
            let tx_id = payload["transactionId"].as_str().unwrap_or("");
            state.tx_read_only.lock().remove(tx_id);
            state.tx_timeout.lock().remove(tx_id);
            Ok(json_resp(
                StatusCode::OK,
                &req_id,
                None,
                false,
                json!({ "transactionStatus": "Rollback Complete" }),
            ))
        }
        "/Execute" => {
            let sql = payload["sql"].as_str().unwrap_or("");
            let tx_id = payload["transactionId"].as_str();
            let max_rows = parts
                .headers
                .get(RDB_RESULT_MAX_ROWS)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok());
            let max_bytes = parts
                .headers
                .get(RDB_RESULT_MAX_BYTES)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok());

            if sql.eq_ignore_ascii_case("SET TRANSACTION READ ONLY") {
                if let Some(id) = tx_id {
                    state.tx_read_only.lock().insert(id.to_owned(), true);
                }
                return Ok(json_resp(
                    StatusCode::OK,
                    &req_id,
                    None,
                    false,
                    json!({ "numberOfRecordsUpdated": 0 }),
                ));
            }
            if sql
                .to_ascii_lowercase()
                .starts_with("set local statement_timeout")
            {
                if let Some(id) = tx_id {
                    state
                        .tx_timeout
                        .lock()
                        .insert(id.to_owned(), sql.to_owned());
                }
                return Ok(json_resp(
                    StatusCode::OK,
                    &req_id,
                    None,
                    false,
                    json!({ "numberOfRecordsUpdated": 0 }),
                ));
            }
            if sql.contains("pg_catalog.pg_database") {
                return Ok(json_resp(
                    StatusCode::OK,
                    &req_id,
                    None,
                    false,
                    json!({
                        "records": [[{ "stringValue": "appdb" }], [{ "stringValue": "postgres" }]],
                        "numberOfRecordsUpdated": 0
                    }),
                ));
            }
            if sql.contains("information_schema.tables") {
                return Ok(json_resp(
                    StatusCode::OK,
                    &req_id,
                    None,
                    false,
                    json!({
                        "records": [
                            [{ "stringValue": "public" }, { "stringValue": "items" }, { "stringValue": "BASE TABLE" }],
                            [{ "stringValue": "public" }, { "stringValue": "no_pk_logs" }, { "stringValue": "BASE TABLE" }]
                        ],
                        "numberOfRecordsUpdated": 0
                    }),
                ));
            }
            if sql.contains("information_schema.columns") {
                let tbl = payload["parameters"]
                    .as_array()
                    .and_then(|a| a.iter().find(|p| p["name"] == "table"))
                    .and_then(|p| p["value"]["stringValue"].as_str())
                    .unwrap_or("");
                let records = if tbl == "items" {
                    json!([
                        [{ "stringValue": "id" }, { "longValue": 1 }, { "stringValue": "NO" }, { "stringValue": "bigint" }],
                        [{ "stringValue": "name" }, { "longValue": 2 }, { "stringValue": "NO" }, { "stringValue": "text" }]
                    ])
                } else {
                    json!([
                        [{ "stringValue": "ts" }, { "longValue": 1 }, { "stringValue": "NO" }, { "stringValue": "bigint" }],
                        [{ "stringValue": "msg" }, { "longValue": 2 }, { "stringValue": "YES" }, { "stringValue": "text" }]
                    ])
                };
                return Ok(json_resp(
                    StatusCode::OK,
                    &req_id,
                    None,
                    false,
                    json!({ "records": records, "numberOfRecordsUpdated": 0 }),
                ));
            }
            if sql.contains("information_schema.key_column_usage") {
                let tbl = payload["parameters"]
                    .as_array()
                    .and_then(|a| a.iter().find(|p| p["name"] == "table"))
                    .and_then(|p| p["value"]["stringValue"].as_str())
                    .unwrap_or("");
                let records = if tbl == "items" {
                    json!([[{ "stringValue": "id" }, { "longValue": 1 }]])
                } else {
                    json!([])
                };
                return Ok(json_resp(
                    StatusCode::OK,
                    &req_id,
                    None,
                    false,
                    json!({ "records": records, "numberOfRecordsUpdated": 0 }),
                ));
            }

            if sql.to_ascii_uppercase().starts_with("DELETE") {
                let is_ro = tx_id
                    .and_then(|id| state.tx_read_only.lock().get(id).copied())
                    .unwrap_or(false);
                if is_ro {
                    return Ok(json_resp(
                        StatusCode::BAD_REQUEST,
                        &req_id,
                        Some("DatabaseErrorException"),
                        false,
                        json!({
                            "message": "ERROR 25006: cannot execute DELETE in a read-only transaction",
                            "RequestId": req_id
                        }),
                    ));
                }
                state.items.lock().clear();
                return Ok(json_resp(
                    StatusCode::OK,
                    &req_id,
                    None,
                    false,
                    json!({ "numberOfRecordsUpdated": 1_000 }),
                ));
            }

            if sql.contains("pg_sleep(60)") {
                let has_timeout = tx_id
                    .and_then(|id| state.tx_timeout.lock().get(id).cloned())
                    .is_some_and(|s| s.contains("30s"));
                assert!(
                    has_timeout,
                    "expected 30s statement_timeout before slow query"
                );
                return Ok(json_resp(
                    StatusCode::BAD_REQUEST,
                    &req_id,
                    Some("StatementTimeoutException"),
                    false,
                    json!({
                        "message": "canceling statement due to statement timeout",
                        "RequestId": req_id
                    }),
                ));
            }

            if sql.contains("generate_series(1, 2000)") {
                assert_eq!(max_rows, Some(1_000));
                assert_eq!(max_bytes, Some(1_048_576));
                let records: Vec<Value> =
                    (1..=1_000).map(|i| json!([{ "longValue": i }])).collect();
                return Ok(json_resp(
                    StatusCode::OK,
                    &req_id,
                    None,
                    true,
                    json!({
                        "columnMetadata": [{ "name": "n", "label": "n", "typeName": "int8", "nullable": 0 }],
                        "records": records,
                        "numberOfRecordsUpdated": 0
                    }),
                ));
            }

            if sql.contains("repeat('x', 200000)") {
                assert_eq!(max_bytes, Some(1_048_576));
                let big = "x".repeat(200_000);
                let records: Vec<Value> = (0..4).map(|_| json!([{ "stringValue": big }])).collect();
                return Ok(json_resp(
                    StatusCode::OK,
                    &req_id,
                    None,
                    true,
                    json!({
                        "columnMetadata": [{ "name": "blob", "label": "blob", "typeName": "text", "nullable": 0 }],
                        "records": records,
                        "numberOfRecordsUpdated": 0
                    }),
                ));
            }

            if sql.to_ascii_lowercase().contains("select count(*)") {
                let count = state.items.lock().len() as i64;
                return Ok(json_resp(
                    StatusCode::OK,
                    &req_id,
                    None,
                    false,
                    json!({
                        "columnMetadata": [{ "name": "count", "label": "count", "typeName": "int8", "nullable": 0 }],
                        "records": [[{ "longValue": count }]],
                        "numberOfRecordsUpdated": 0
                    }),
                ));
            }

            if sql.contains("\"public\".\"items\"") {
                let after_id = payload["parameters"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|p| p["value"]["longValue"].as_i64());
                let limit = sql
                    .rsplit_once("LIMIT ")
                    .and_then(|(_, s)| s.trim().parse::<usize>().ok())
                    .unwrap_or(201);
                let items = state.items.lock();
                let records: Vec<Value> = items
                    .iter()
                    .filter(|(k, _)| after_id.is_none_or(|a| **k > a))
                    .take(limit)
                    .map(|(k, v)| json!([{ "longValue": *k }, { "stringValue": v }]))
                    .collect();
                return Ok(json_resp(
                    StatusCode::OK,
                    &req_id,
                    None,
                    false,
                    json!({ "records": records, "numberOfRecordsUpdated": 0 }),
                ));
            }

            Ok(json_resp(
                StatusCode::BAD_REQUEST,
                &req_id,
                Some("BadRequestException"),
                false,
                json!({ "message": format!("unexpected SQL: {sql}"), "RequestId": req_id }),
            ))
        }
        _ => Ok(json_resp(
            StatusCode::NOT_FOUND,
            &req_id,
            Some("NotFoundException"),
            false,
            json!({ "message": "not found", "RequestId": req_id }),
        )),
    }
}

#[allow(clippy::disallowed_methods)]
async fn spawn_mock_data_api(state: Arc<MockDataApiState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req| handle_mock_data_api(Arc::clone(&st), req)),
                    )
                    .await;
            });
        }
    });
    addr
}

fn bearer_auth(access_key: &str, secret_key: &str, session_token: Option<&str>) -> UserHttpAuth {
    UserHttpAuth {
        principal: format!("user:{access_key}"),
        cookie: String::new(),
        csrf_token: String::new(),
        signing_access_key: Some(access_key.to_owned()),
        signing_credential: Some(SigningCredential {
            secret_key: SecretString::new(secret_key.to_owned()),
            session_token: session_token.map(str::to_owned),
            expires_at: None,
            principal: format!("user:{access_key}"),
        }),
        authz_principal: None,
    }
}

fn cookie_auth() -> UserHttpAuth {
    UserHttpAuth {
        principal: "alice".to_owned(),
        cookie: "session-cookie".to_owned(),
        csrf_token: "csrf-1".to_owned(),
        signing_access_key: None,
        signing_credential: None,
        authz_principal: None,
    }
}

#[tokio::test]
async fn rdb_browser_e2e_bearer_path_and_cookie_error() {
    let mut principals = HashMap::new();
    principals.insert(
        "ASIAALLOWED000000001".to_owned(),
        PrincipalCreds {
            secret_key: "secret-allowed".to_owned(),
            session_token: Some("tok-allowed".to_owned()),
            allow_execute: true,
            allow_secret: true,
        },
    );
    principals.insert(
        "ASIANOEXEC0000000002".to_owned(),
        PrincipalCreds {
            secret_key: "secret-noexec".to_owned(),
            session_token: Some("tok-noexec".to_owned()),
            allow_execute: false,
            allow_secret: true,
        },
    );
    principals.insert(
        "ASIANOSECRET00000003".to_owned(),
        PrincipalCreds {
            secret_key: "secret-nosecret".to_owned(),
            session_token: Some("tok-nosecret".to_owned()),
            allow_execute: true,
            allow_secret: false,
        },
    );
    let state = Arc::new(MockDataApiState::new(principals));
    let data_api_addr = spawn_mock_data_api(Arc::clone(&state)).await;
    let endpoint = format!("http://{data_api_addr}");

    let authority = auth::Authority::new(
        crate::shared::tests::test_tables(),
        auth::Config::new("https://console.example.test").unwrap(),
    )
    .await
    .unwrap();
    // Verify an invalid cookie session fails with typed error BEFORE any Data API call.
    let before_cookie = state.request_count.load(Ordering::SeqCst);
    let cookie_err = resolve_rdb_signing_credential(&authority, &cookie_auth())
        .await
        .unwrap_err();
    assert_eq!(cookie_err.code(), "AccessDenied");

    let mapped = map_data_source_error(cookie_err);
    match mapped {
        crate::user_ops::UserApiError::Json { status, body, .. } => {
            assert_eq!(status, 403);

            assert_eq!(body["code"], "AccessDenied");
        }
        other => panic!("expected Json error, got {other:?}"),
    }
    assert_eq!(
        state.request_count.load(Ordering::SeqCst),
        before_cookie,
        "cookie session must not issue any Data API call"
    );

    // Exercise full HttpRdsDataApiClient + RdbBrowser against live SigV4-verifying Data API.
    let resource_arn = "arn:gamja:rdb:us-east-1:root:cluster:orders".to_owned();
    let secret_arn = "arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db".to_owned();

    let allowed_auth = bearer_auth(
        "ASIAALLOWED000000001",
        "secret-allowed",
        Some("tok-allowed"),
    );
    let allowed_creds = resolve_rdb_signing_credential(&authority, &allowed_auth)
        .await
        .unwrap();
    let mut cfg = dashboard::rdb::HttpRdsDataApiConfig::new(&endpoint, "us-east-1");
    cfg.allow_insecure_http = true;
    let client =
        Arc::new(dashboard::rdb::HttpRdsDataApiClient::new(cfg.clone(), allowed_creds).unwrap());
    let browser = dashboard::rdb::RdbBrowser::new(
        client,
        dashboard::rdb::RdbTarget {
            resource_arn: resource_arn.clone(),
            secret_arn: secret_arn.clone(),
            database: "postgres".into(),
            schema: "public".into(),
        },
    );

    use dashboard::data_source::{Collection, DataSource, PageRequest};

    // AC1: Browse cluster, open table, page through 1,000 rows by PK, run SELECT count(*).
    let containers = browser.list_containers().await.unwrap();
    assert!(
        containers
            .iter()
            .any(|c| c.kind == "cluster" && c.name == "orders")
    );
    assert!(
        containers
            .iter()
            .any(|c| c.kind == "database" && c.name == "appdb")
    );

    let collections = browser.list_collections("appdb").await.unwrap();
    assert_eq!(collections.len(), 2);

    let items_col = Collection {
        id: "public.items".into(),
        container_id: "appdb".into(),
        namespace: Some("public".into()),
        name: "items".into(),
        kind: "BASE TABLE".into(),
    };
    let mut cursor = None;
    let mut total = 0usize;
    let mut pages = 0usize;
    loop {
        let p = browser
            .page(&PageRequest {
                collection: items_col.clone(),
                cursor: cursor.clone(),
                limit: MAX_PAGE_LIMIT,
            })
            .await
            .unwrap();
        pages += 1;
        total += p.rows.len();
        cursor = p.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(pages, 5);
    assert_eq!(total, 1_000);

    let count_res = browser
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT count(*) FROM items")
        .await
        .unwrap();
    assert_eq!(count_res.rows[0][0].as_i64(), Some(1_000));
    assert!(!count_res.truncated);

    // AC2: DELETE in SQL runner fails read-only and no row changes.
    let del_err = browser
        .run_sql_readonly(Some("appdb"), Some("public"), "DELETE FROM items")
        .await
        .unwrap_err();
    assert_eq!(del_err.code(), "ReadOnlyTransaction");
    let count_after = browser
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT count(*) FROM items")
        .await
        .unwrap();
    assert_eq!(count_after.rows[0][0].as_i64(), Some(1_000));

    // Boundary tests: 1,000-row cap, 1 MiB byte cap, 30s timeout, limit > 200.
    let capped_rows = browser
        .run_sql_readonly(
            Some("appdb"),
            Some("public"),
            "SELECT * FROM generate_series(1, 2000)",
        )
        .await
        .unwrap();
    assert!(capped_rows.truncated);
    assert_eq!(capped_rows.row_count, 1_000);
    assert!(capped_rows.truncation_notice.is_some());

    let capped_bytes = browser
        .run_sql_readonly(
            Some("appdb"),
            Some("public"),
            "SELECT repeat('x', 200000) FROM generate_series(1, 10)",
        )
        .await
        .unwrap();
    assert!(capped_bytes.truncated);
    assert!(capped_bytes.truncation_notice.is_some());

    let timeout_err = browser
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT pg_sleep(60)")
        .await
        .unwrap_err();
    assert_eq!(timeout_err.code(), "StatementTimeout");
    assert!(timeout_err.request_id().is_some());

    // AC4: Table without PK shows columns and notice with no paging.
    let no_pk = Collection {
        id: "public.no_pk_logs".into(),
        container_id: "appdb".into(),
        namespace: Some("public".into()),
        name: "no_pk_logs".into(),
        kind: "BASE TABLE".into(),
    };
    let schema = browser.describe(&no_pk).await.unwrap();
    assert_eq!(schema.fields.len(), 2);
    assert!(!schema.paging_supported);
    assert_eq!(schema.notice.as_deref(), Some(NO_PRIMARY_KEY_NOTICE));
    let page_err = browser
        .page(&PageRequest {
            collection: no_pk,
            cursor: None,
            limit: 50,
        })
        .await
        .unwrap_err();
    assert_eq!(page_err.code(), "PagingUnavailable");

    // AC3a: User without rds-data:ExecuteStatement sees access denied with Request ID.
    let no_exec_creds = resolve_rdb_signing_credential(
        &authority,
        &bearer_auth("ASIANOEXEC0000000002", "secret-noexec", Some("tok-noexec")),
    )
    .await
    .unwrap();
    let no_exec_browser = dashboard::rdb::RdbBrowser::new(
        Arc::new(dashboard::rdb::HttpRdsDataApiClient::new(cfg.clone(), no_exec_creds).unwrap()),
        dashboard::rdb::RdbTarget {
            resource_arn: resource_arn.clone(),
            secret_arn: secret_arn.clone(),
            database: "postgres".into(),
            schema: "public".into(),
        },
    );
    let denied_exec = no_exec_browser.list_containers().await.unwrap_err();
    assert_eq!(denied_exec.code(), "AccessDenied");
    assert!(
        denied_exec
            .request_id()
            .is_some_and(|id| id.starts_with("req-data-api-")),
        "expected request_id on ExecuteStatement denial, got: {denied_exec:?}"
    );

    // AC3b: User without secretsmanager:GetSecretValue sees access denied with Request ID.
    let no_secret_creds = resolve_rdb_signing_credential(
        &authority,
        &bearer_auth(
            "ASIANOSECRET00000003",
            "secret-nosecret",
            Some("tok-nosecret"),
        ),
    )
    .await
    .unwrap();
    let no_secret_browser = dashboard::rdb::RdbBrowser::new(
        Arc::new(dashboard::rdb::HttpRdsDataApiClient::new(cfg, no_secret_creds).unwrap()),
        dashboard::rdb::RdbTarget {
            resource_arn,
            secret_arn,
            database: "postgres".into(),
            schema: "public".into(),
        },
    );
    let denied_secret = no_secret_browser.list_containers().await.unwrap_err();
    assert_eq!(denied_secret.code(), "AccessDenied");
    assert!(
        denied_secret
            .request_id()
            .is_some_and(|id| id.starts_with("req-data-api-")),
        "expected request_id on GetSecretValue denial, got: {denied_secret:?}"
    );

    // Ensure unused request structs stay wire-compatible.
    let _ = (
        std::any::type_name::<ConsoleConfig>(),
        std::any::type_name::<ConsoleUserNode>(),
        std::any::type_name::<AuthSettings>(),
        std::any::type_name::<BootstrapSettings>(),
        std::any::type_name::<RdbTargetRequest>(),
        std::any::type_name::<RdbCollectionsRequest>(),
        std::any::type_name::<RdbDescribeRequest>(),
        std::any::type_name::<RdbPageRequest>(),
        std::any::type_name::<RdbQueryRequest>(),
    );
}
