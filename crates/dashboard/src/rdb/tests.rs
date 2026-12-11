#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{
    NO_PRIMARY_KEY_NOTICE, RdbBrowser, RdbTarget, SQL_RUNNER_MAX_BYTES, SQL_RUNNER_MAX_ROWS,
    client::{
        AwsField, DataApiBatchExecuteRequest, DataApiBatchExecuteResponse, DataApiBeginTxRequest,
        DataApiBeginTxResponse, DataApiColumnMetadata, DataApiExecuteRequest,
        DataApiExecuteResponse, DataApiResultCap, DataApiRollbackTxRequest,
        DataApiRollbackTxResponse, RdsDataApiTransport,
    },
};
use crate::data_source::{
    Collection, DataSource, DataSourceError, ItemKey, MAX_PAGE_LIMIT, PageRequest, Value,
};
use async_trait::async_trait;
use parking_lot::Mutex;
use std::sync::Arc;

#[derive(Clone, Debug)]
enum RecordedCall {
    BeginTx,
    Execute {
        sql: String,
        tx_id: Option<String>,
        cap: Option<DataApiResultCap>,
        params: Vec<super::client::DataApiSqlParameter>,
    },
    RollbackTx {
        tx_id: String,
    },
}

#[derive(Clone, Debug)]
enum RollbackBehavior {
    Ok,
    FailOnceThenOk { err: DataSourceError },
    AlwaysFail { err: DataSourceError },
}

struct MockDataApi {
    calls: Mutex<Vec<RecordedCall>>,
    total_rows: i64,
    fail_delete_readonly: bool,
    fail_timeout: bool,
    fail_access_denied: Option<String>,
    truncate_sql: bool,
    rollback_behavior: Mutex<RollbackBehavior>,
}

impl MockDataApi {
    fn new(total_rows: i64) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            total_rows,
            fail_delete_readonly: true,
            fail_timeout: false,
            fail_access_denied: None,
            truncate_sql: false,
            rollback_behavior: Mutex::new(RollbackBehavior::Ok),
        }
    }

    fn with_rollback(self, behavior: RollbackBehavior) -> Self {
        *self.rollback_behavior.lock() = behavior;
        self
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().clone()
    }
}

fn s(v: &str) -> AwsField {
    AwsField {
        string_value: Some(v.to_owned()),
        ..Default::default()
    }
}

fn n(v: i64) -> AwsField {
    AwsField {
        long_value: Some(v),
        ..Default::default()
    }
}

#[async_trait]
impl RdsDataApiTransport for MockDataApi {
    async fn execute_statement(
        &self,
        req: &DataApiExecuteRequest,
    ) -> Result<DataApiExecuteResponse, DataSourceError> {
        self.calls.lock().push(RecordedCall::Execute {
            sql: req.sql.clone(),
            tx_id: req.transaction_id.clone(),
            cap: req.result_cap,
            params: req.parameters.clone(),
        });

        if let Some(req_id) = &self.fail_access_denied {
            return Err(DataSourceError::AccessDenied {
                message: "User is not authorized to perform: rds-data:ExecuteStatement".into(),
                request_id: Some(req_id.clone()),
            });
        }

        let sql = req.sql.as_str();
        if sql == "SET TRANSACTION READ ONLY" || sql.starts_with("SET LOCAL statement_timeout") {
            return Ok(DataApiExecuteResponse::default());
        }

        if sql.contains("pg_catalog.pg_database") {
            return Ok(DataApiExecuteResponse {
                records: Some(vec![vec![s("appdb")], vec![s("postgres")]]),
                ..Default::default()
            });
        }

        if sql.contains("information_schema.tables") {
            return Ok(DataApiExecuteResponse {
                records: Some(vec![
                    vec![s("public"), s("items"), s("BASE TABLE")],
                    vec![s("public"), s("composite_items"), s("BASE TABLE")],
                    vec![s("public"), s("no_pk_logs"), s("BASE TABLE")],
                ]),
                ..Default::default()
            });
        }

        if sql.contains("information_schema.columns") {
            let table = req
                .parameters
                .iter()
                .find(|p| p.name == "table")
                .and_then(|p| p.value.string_value.as_deref())
                .unwrap_or("");
            return match table {
                "items" => Ok(DataApiExecuteResponse {
                    records: Some(vec![
                        vec![s("id"), n(1), s("NO"), s("bigint")],
                        vec![s("name"), n(2), s("NO"), s("text")],
                    ]),
                    ..Default::default()
                }),
                "composite_items" => Ok(DataApiExecuteResponse {
                    records: Some(vec![
                        vec![s("tenant_id"), n(1), s("NO"), s("text")],
                        vec![s("id"), n(2), s("NO"), s("bigint")],
                        vec![s("val"), n(3), s("YES"), s("text")],
                    ]),
                    ..Default::default()
                }),
                "no_pk_logs" => Ok(DataApiExecuteResponse {
                    records: Some(vec![
                        vec![s("ts"), n(1), s("NO"), s("bigint")],
                        vec![s("msg"), n(2), s("YES"), s("text")],
                    ]),
                    ..Default::default()
                }),
                "uuid_events" => Ok(DataApiExecuteResponse {
                    records: Some(vec![
                        vec![s("id"), n(1), s("NO"), s("uuid")],
                        vec![s("created_at"), n(2), s("NO"), s("timestamptz")],
                        vec![s("payload"), n(3), s("YES"), s("text")],
                    ]),
                    ..Default::default()
                }),
                _ => Ok(DataApiExecuteResponse {
                    records: Some(Vec::new()),
                    ..Default::default()
                }),
            };
        }

        if sql.contains("information_schema.key_column_usage") {
            let table = req
                .parameters
                .iter()
                .find(|p| p.name == "table")
                .and_then(|p| p.value.string_value.as_deref())
                .unwrap_or("");
            return match table {
                "items" => Ok(DataApiExecuteResponse {
                    records: Some(vec![vec![s("id"), n(1)]]),
                    ..Default::default()
                }),
                "composite_items" => Ok(DataApiExecuteResponse {
                    records: Some(vec![vec![s("tenant_id"), n(1)], vec![s("id"), n(2)]]),
                    ..Default::default()
                }),
                "uuid_events" => Ok(DataApiExecuteResponse {
                    records: Some(vec![vec![s("id"), n(1)], vec![s("created_at"), n(2)]]),
                    ..Default::default()
                }),
                _ => Ok(DataApiExecuteResponse {
                    records: Some(Vec::new()),
                    ..Default::default()
                }),
            };
        }

        if self.fail_timeout {
            return Err(DataSourceError::Timeout {
                message: "canceling statement due to statement timeout".into(),
                request_id: Some("req-timeout-30s".into()),
            });
        }

        if self.fail_delete_readonly && sql.to_ascii_uppercase().starts_with("DELETE") {
            return Err(DataSourceError::ReadOnlyViolation {
                message: "cannot execute DELETE in a read-only transaction".into(),
                request_id: Some("req-ro-1".into()),
            });
        }

        if sql.contains("\"public\".\"items\"") && sql.contains("WHERE \"id\" = :k0") {
            let id = req
                .parameters
                .first()
                .and_then(|p| p.value.long_value)
                .unwrap_or(0);
            if (1..=self.total_rows).contains(&id) {
                return Ok(DataApiExecuteResponse {
                    records: Some(vec![vec![n(id), s(&format!("item-{id}"))]]),
                    ..Default::default()
                });
            }
            return Ok(DataApiExecuteResponse {
                records: Some(Vec::new()),
                ..Default::default()
            });
        }

        if sql.contains("\"public\".\"items\"") {
            let start = req
                .parameters
                .first()
                .and_then(|p| p.value.long_value)
                .map_or(1, |v| v + 1);
            let limit: i64 = sql
                .rsplit_once("LIMIT ")
                .and_then(|(_, n_str)| n_str.trim().parse().ok())
                .unwrap_or(201);
            let end = (start + limit - 1).min(self.total_rows);
            let rows = if start <= end {
                (start..=end)
                    .map(|id| vec![n(id), s(&format!("item-{id}"))])
                    .collect()
            } else {
                Vec::new()
            };
            return Ok(DataApiExecuteResponse {
                records: Some(rows),
                ..Default::default()
            });
        }

        if sql.contains("\"public\".\"composite_items\"") {
            return Ok(DataApiExecuteResponse {
                records: Some(vec![vec![s("t1"), n(10), s("ok")]]),
                ..Default::default()
            });
        }

        if sql.contains("\"public\".\"uuid_events\"") {
            return Ok(DataApiExecuteResponse {
                records: Some(vec![vec![
                    s("00000000-0000-0000-0000-000000000002"),
                    s("2026-01-01T00:00:02Z"),
                    s("ev-2"),
                ]]),
                ..Default::default()
            });
        }

        Ok(DataApiExecuteResponse {
            column_metadata: Some(vec![DataApiColumnMetadata {
                name: "count".into(),
                label: "count".into(),
                type_name: "int8".into(),
                nullable: 0,
            }]),
            records: Some(vec![vec![n(self.total_rows)]]),
            truncated: self.truncate_sql,
            request_id: Some("req-sql-1".into()),
            ..Default::default()
        })
    }

    async fn batch_execute_statement(
        &self,
        _req: &DataApiBatchExecuteRequest,
    ) -> Result<DataApiBatchExecuteResponse, DataSourceError> {
        Ok(DataApiBatchExecuteResponse::default())
    }

    async fn begin_transaction(
        &self,
        _req: &DataApiBeginTxRequest,
    ) -> Result<DataApiBeginTxResponse, DataSourceError> {
        self.calls.lock().push(RecordedCall::BeginTx);
        if let Some(req_id) = &self.fail_access_denied {
            return Err(DataSourceError::AccessDenied {
                message: "User is not authorized to perform: rds-data:BeginTransaction".into(),
                request_id: Some(req_id.clone()),
            });
        }
        Ok(DataApiBeginTxResponse {
            transaction_id: "tx-token-1".into(),
        })
    }

    async fn rollback_transaction(
        &self,
        req: &DataApiRollbackTxRequest,
    ) -> Result<DataApiRollbackTxResponse, DataSourceError> {
        self.calls.lock().push(RecordedCall::RollbackTx {
            tx_id: req.transaction_id.clone(),
        });
        let mut behavior = self.rollback_behavior.lock();
        match behavior.clone() {
            RollbackBehavior::Ok => Ok(DataApiRollbackTxResponse {
                transaction_status: "Rollback Complete".into(),
            }),
            RollbackBehavior::FailOnceThenOk { err } => {
                *behavior = RollbackBehavior::Ok;
                Err(err)
            }
            RollbackBehavior::AlwaysFail { err } => Err(err),
        }
    }
}

fn test_target() -> RdbTarget {
    RdbTarget {
        resource_arn: "arn:gamja:rdb:us-east-1:root:cluster:orders".into(),
        secret_arn: "arn:aws:secretsmanager:us-east-1:000000000000:secret:db-creds".into(),
        database: "postgres".into(),
        schema: "public".into(),
    }
}

fn items_collection() -> Collection {
    Collection {
        id: "public.items".into(),
        container_id: "appdb".into(),
        namespace: Some("public".into()),
        name: "items".into(),
        kind: "BASE TABLE".into(),
    }
}

#[tokio::test]
async fn browse_containers_collections_and_page_1000_rows_by_pk() {
    let mock = Arc::new(MockDataApi::new(1_000));
    let browser = RdbBrowser::new(mock.clone(), test_target());

    let containers = browser.list_containers().await.unwrap();
    assert_eq!(containers[0].kind, "cluster");
    assert_eq!(containers[0].name, "orders");
    assert_eq!(containers[1].name, "appdb");

    let collections = browser.list_collections("appdb").await.unwrap();
    assert_eq!(collections.len(), 3);

    // Page through all 1,000 rows in 5 pages of 200 using keyset cursor.
    let mut cursor = None;
    let mut seen_ids = Vec::with_capacity(1_000);
    let mut pages = 0;
    loop {
        let page = browser
            .page(&PageRequest {
                collection: items_collection(),
                cursor: cursor.clone(),
                limit: MAX_PAGE_LIMIT,
            })
            .await
            .unwrap();
        pages += 1;
        for row in &page.rows {
            seen_ids.push(row[0].as_i64().unwrap());
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(pages, 5);
    assert_eq!(seen_ids.len(), 1_000);
    assert_eq!(seen_ids.first().copied(), Some(1));
    assert_eq!(seen_ids.last().copied(), Some(1_000));

    // Point lookup via get_item.
    let item = browser
        .get_item(
            &items_collection(),
            &ItemKey {
                values: vec![("id".into(), Value::Int(42))],
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(item[0], Value::Int(42));
    assert_eq!(item[1], Value::String("item-42".into()));
}

#[tokio::test]
async fn page_enforces_limit_200_boundary_and_composite_pk_row_value_predicate() {
    let mock = Arc::new(MockDataApi::new(10));
    let browser = RdbBrowser::new(mock.clone(), test_target());

    for bad_limit in [0, MAX_PAGE_LIMIT + 1] {
        let err = browser
            .page(&PageRequest {
                collection: items_collection(),
                cursor: None,
                limit: bad_limit,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, DataSourceError::InvalidArgument(_)));
    }

    let comp = Collection {
        id: "public.composite_items".into(),
        container_id: "appdb".into(),
        namespace: Some("public".into()),
        name: "composite_items".into(),
        kind: "BASE TABLE".into(),
    };
    let cursor = super::sql::encode_cursor(&[Value::String("t1".into()), Value::Int(5)]).unwrap();
    let _ = browser
        .page(&PageRequest {
            collection: comp,
            cursor: Some(cursor),
            limit: 50,
        })
        .await
        .unwrap();

    let exec_sqls: Vec<String> = mock
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            RecordedCall::Execute { sql, .. } => Some(sql),
            _ => None,
        })
        .collect();
    assert!(
        exec_sqls.iter().any(|sql| {
            sql.contains("WHERE (\"tenant_id\", \"id\") > (:pk0, :pk1)")
                && sql.contains("ORDER BY \"tenant_id\" ASC, \"id\" ASC LIMIT 51")
        }),
        "expected composite row-value keyset SQL, got: {exec_sqls:?}"
    );
}

#[tokio::test]
async fn table_without_primary_key_shows_columns_and_notice_with_no_paging() {
    let mock = Arc::new(MockDataApi::new(10));
    let browser = RdbBrowser::new(mock.clone(), test_target());

    let no_pk = Collection {
        id: "public.no_pk_logs".into(),
        container_id: "appdb".into(),
        namespace: Some("public".into()),
        name: "no_pk_logs".into(),
        kind: "BASE TABLE".into(),
    };
    let schema = browser.describe(&no_pk).await.unwrap();
    assert_eq!(schema.fields.len(), 2);
    assert!(schema.key_fields.is_empty());
    assert!(!schema.paging_supported);
    assert_eq!(schema.notice.as_deref(), Some(NO_PRIMARY_KEY_NOTICE));

    let err = browser
        .page(&PageRequest {
            collection: no_pk,
            cursor: None,
            limit: 50,
        })
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DataSourceError::PagingUnavailable {
            message: NO_PRIMARY_KEY_NOTICE.into(),
        }
    );
    // Verify no SELECT on the table rows was ever issued.
    assert!(
        !mock.calls().iter().any(|c| matches!(
            c,
            RecordedCall::Execute { sql, .. } if sql.contains("\"no_pk_logs\"")
        )),
        "no-PK table must never issue a row SELECT"
    );
}

#[tokio::test]
async fn sql_runner_runs_read_only_tx_with_timeout_caps_and_always_rolls_back() {
    let mut inner = MockDataApi::new(1_000);
    inner.truncate_sql = true;
    let mock = Arc::new(inner);
    let browser = RdbBrowser::new(mock.clone(), test_target());

    let res = browser
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT count(*) FROM items")
        .await
        .unwrap();
    assert_eq!(res.rows, vec![vec![Value::Int(1_000)]]);
    assert!(res.truncated);
    assert!(res.truncation_notice.is_some());

    let calls = mock.calls();
    assert_eq!(calls.len(), 5);
    assert!(matches!(calls[0], RecordedCall::BeginTx));
    assert!(matches!(
        &calls[1],
        RecordedCall::Execute { sql, tx_id: Some(t), .. }
            if sql == "SET TRANSACTION READ ONLY" && t == "tx-token-1"
    ));
    assert!(matches!(
        &calls[2],
        RecordedCall::Execute { sql, tx_id: Some(t), .. }
            if sql == "SET LOCAL statement_timeout = '30s'" && t == "tx-token-1"
    ));
    assert!(matches!(
        &calls[3],
        RecordedCall::Execute {
            sql,
            tx_id: Some(t),
            cap: Some(DataApiResultCap {
                max_rows: Some(SQL_RUNNER_MAX_ROWS),
                max_bytes: Some(SQL_RUNNER_MAX_BYTES),
            }),
            ..
        } if sql == "SELECT count(*) FROM items" && t == "tx-token-1"
    ));
    assert!(matches!(
        &calls[4],
        RecordedCall::RollbackTx { tx_id } if tx_id == "tx-token-1"
    ));
}

#[tokio::test]
async fn sql_runner_delete_fails_read_only_and_still_rolls_back() {
    let mock = Arc::new(MockDataApi::new(10));
    let browser = RdbBrowser::new(mock.clone(), test_target());

    let err = browser
        .run_sql_readonly(
            Some("appdb"),
            Some("public"),
            "DELETE FROM items WHERE id = 1",
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DataSourceError::ReadOnlyViolation { .. }));
    assert!(matches!(
        mock.calls().last(),
        Some(RecordedCall::RollbackTx { tx_id }) if tx_id == "tx-token-1"
    ));
}

#[tokio::test]
async fn sql_runner_timeout_and_access_denied_preserve_request_id() {
    let mut timeout_mock = MockDataApi::new(10);
    timeout_mock.fail_timeout = true;
    let browser = RdbBrowser::new(Arc::new(timeout_mock), test_target());
    let err = browser
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT pg_sleep(60)")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DataSourceError::Timeout {
            request_id: Some(ref id),
            ..
        } if id == "req-timeout-30s"
    ));

    let mut denied_mock = MockDataApi::new(10);
    denied_mock.fail_access_denied = Some("req-denied-99".into());
    let browser = RdbBrowser::new(Arc::new(denied_mock), test_target());
    let err = browser.list_containers().await.unwrap_err();
    assert!(matches!(
        err,
        DataSourceError::AccessDenied {
            request_id: Some(ref id),
            ..
        } if id == "req-denied-99"
    ));
}

#[tokio::test]
async fn page_preserves_uuid_and_timestamp_sql_types_in_cursor_predicate() {
    let mock = Arc::new(MockDataApi::new(10));
    let browser = RdbBrowser::new(mock.clone(), test_target());
    let uuid_events = Collection {
        id: "public.uuid_events".into(),
        container_id: "appdb".into(),
        namespace: Some("public".into()),
        name: "uuid_events".into(),
        kind: "BASE TABLE".into(),
    };
    let cursor = super::sql::encode_cursor(&[
        Value::String("00000000-0000-0000-0000-000000000001".into()),
        Value::String("2026-01-01T00:00:01Z".into()),
    ])
    .unwrap();

    let _ = browser
        .page(&PageRequest {
            collection: uuid_events,
            cursor: Some(cursor),
            limit: 25,
        })
        .await
        .unwrap();

    let page_call = mock
        .calls()
        .into_iter()
        .find_map(|c| match c {
            RecordedCall::Execute { sql, params, .. }
                if sql.contains("\"public\".\"uuid_events\"") =>
            {
                Some((sql, params))
            }
            _ => None,
        })
        .expect("expected SELECT on uuid_events");

    assert!(
        page_call.0.contains(
            "WHERE (\"id\", \"created_at\") > (CAST(:pk0 AS uuid), CAST(:pk1 AS timestamptz))"
        ),
        "expected typed CASTs in keyset predicate, got: {}",
        page_call.0
    );
    assert_eq!(page_call.1.len(), 2);
    assert_eq!(page_call.1[0].type_hint.as_deref(), Some("UUID"));
    assert_eq!(page_call.1[1].type_hint.as_deref(), Some("TIMESTAMP"));
}

#[tokio::test]
async fn sql_runner_retries_transient_rollback_and_surfaces_cleanup_failures() {
    // 1. Transient rollback failure recovers on retry.
    let retry_mock = Arc::new(MockDataApi::new(5).with_rollback(
        RollbackBehavior::FailOnceThenOk {
            err: DataSourceError::Backend {
                message: "connection reset".into(),
                request_id: Some("req-rb-transient".into()),
            },
        },
    ));
    let browser = RdbBrowser::new(retry_mock.clone(), test_target());
    let ok = browser
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT 1")
        .await
        .unwrap();
    assert_eq!(ok.row_count, 1);
    let rollback_attempts = retry_mock
        .calls()
        .iter()
        .filter(|c| matches!(c, RecordedCall::RollbackTx { .. }))
        .count();
    assert_eq!(rollback_attempts, 2);

    // 2. Rollback AccessDenied after successful statement fails immediately with request_id.
    let denied_rb = Arc::new(
        MockDataApi::new(5).with_rollback(RollbackBehavior::AlwaysFail {
            err: DataSourceError::AccessDenied {
                message: "not authorized for rds-data:RollbackTransaction".into(),
                request_id: Some("req-rb-denied-1".into()),
            },
        }),
    );
    let browser = RdbBrowser::new(denied_rb.clone(), test_target());
    let err = browser
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT 1")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DataSourceError::AccessDenied {
            ref message,
            request_id: Some(ref id),
        } if id == "req-rb-denied-1" && message.contains("rollback failed")
    ));
    let denied_attempts = denied_rb
        .calls()
        .iter()
        .filter(|c| matches!(c, RecordedCall::RollbackTx { .. }))
        .count();
    assert_eq!(denied_attempts, 1, "AccessDenied rollback must not retry");

    // 3. Persistent transport failure on rollback after successful statement exhausts retries and fails.
    let transport_rb = Arc::new(
        MockDataApi::new(5).with_rollback(RollbackBehavior::AlwaysFail {
            err: DataSourceError::Backend {
                message: "socket closed in transit".into(),
                request_id: Some("req-rb-net-2".into()),
            },
        }),
    );
    let browser = RdbBrowser::new(transport_rb.clone(), test_target());
    let err = browser
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT 1")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DataSourceError::Backend {
            ref message,
            request_id: Some(ref id),
        } if id == "req-rb-net-2" && message.contains("rollback failed")
    ));
    let transport_attempts = transport_rb
        .calls()
        .iter()
        .filter(|c| matches!(c, RecordedCall::RollbackTx { .. }))
        .count();
    assert_eq!(transport_attempts, 3);

    // 4. Rollback failure after a failed statement surfaces both errors and rollback request_id.
    let failed_stmt_and_rb = Arc::new(MockDataApi::new(5).with_rollback(
        RollbackBehavior::AlwaysFail {
            err: DataSourceError::AccessDenied {
                message: "rollback denied".into(),
                request_id: Some("req-rb-after-fail".into()),
            },
        },
    ));
    let browser = RdbBrowser::new(failed_stmt_and_rb, test_target());
    let err = browser
        .run_sql_readonly(
            Some("appdb"),
            Some("public"),
            "DELETE FROM items WHERE id = 1",
        )
        .await
        .unwrap_err();
    match err {
        DataSourceError::ReadOnlyViolation {
            message,
            request_id,
        } => {
            assert!(message.contains("cannot execute DELETE"));
            assert!(message.contains("rollback denied"));
            assert!(message.contains("req-rb-after-fail"));
            assert_eq!(request_id.as_deref(), Some("req-ro-1"));
        }
        other => panic!("expected ReadOnlyViolation with attached rollback error, got {other:?}"),
    }
}

#[tokio::test]
async fn get_item_requires_complete_unique_primary_key_supplied_once() {
    let mock = Arc::new(MockDataApi::new(100));
    let browser = RdbBrowser::new(mock.clone(), test_target());

    // Keyless table must reject point lookup with typed InvalidArgument error.
    let no_pk = Collection {
        id: "public.no_pk_logs".into(),
        container_id: "appdb".into(),
        namespace: Some("public".into()),
        name: "no_pk_logs".into(),
        kind: "BASE TABLE".into(),
    };
    let err = browser
        .get_item(
            &no_pk,
            &ItemKey {
                values: vec![("ts".into(), Value::Int(1))],
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DataSourceError::InvalidArgument(_)));

    // Non-PK column on single-PK table must be rejected.
    let err = browser
        .get_item(
            &items_collection(),
            &ItemKey {
                values: vec![("name".into(), Value::String("item-1".into()))],
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DataSourceError::InvalidArgument(_)));

    // Duplicate PK column must be rejected.
    let err = browser
        .get_item(
            &items_collection(),
            &ItemKey {
                values: vec![("id".into(), Value::Int(1)), ("id".into(), Value::Int(2))],
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DataSourceError::InvalidArgument(_)));

    // NULL PK value must be rejected.
    let err = browser
        .get_item(
            &items_collection(),
            &ItemKey {
                values: vec![("id".into(), Value::Null)],
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DataSourceError::InvalidArgument(_)));

    // Partial composite key must be rejected.
    let comp = Collection {
        id: "public.composite_items".into(),
        container_id: "appdb".into(),
        namespace: Some("public".into()),
        name: "composite_items".into(),
        kind: "BASE TABLE".into(),
    };
    let err = browser
        .get_item(
            &comp,
            &ItemKey {
                values: vec![("tenant_id".into(), Value::String("t1".into()))],
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DataSourceError::InvalidArgument(_)));

    // Complete composite key (even supplied in reverse order) succeeds and binds in PK order.
    let item = browser
        .get_item(
            &comp,
            &ItemKey {
                values: vec![
                    ("id".into(), Value::Int(10)),
                    ("tenant_id".into(), Value::String("t1".into())),
                ],
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(item[0], Value::String("t1".into()));
    assert_eq!(item[1], Value::Int(10));
}

#[test]
fn value_int_serializes_losslessly_as_decimal_string_for_large_bigint() {
    let a = Value::Int(9_007_199_254_740_992); // Number.MAX_SAFE_INTEGER + 1
    let b = Value::Int(9_007_199_254_740_993); // Number.MAX_SAFE_INTEGER + 2
    let max = Value::Int(i64::MAX);
    let min = Value::Int(i64::MIN);

    let json_a = serde_json::to_string(&a).unwrap();
    let json_b = serde_json::to_string(&b).unwrap();
    assert_eq!(json_a, r#"{"type":"int","value":"9007199254740992"}"#);
    assert_eq!(json_b, r#"{"type":"int","value":"9007199254740993"}"#);
    assert_ne!(json_a, json_b);

    assert_eq!(serde_json::from_str::<Value>(&json_a).unwrap(), a);
    assert_eq!(serde_json::from_str::<Value>(&json_b).unwrap(), b);
    assert_eq!(
        serde_json::from_str::<Value>(&serde_json::to_string(&max).unwrap()).unwrap(),
        max
    );
    assert_eq!(
        serde_json::from_str::<Value>(&serde_json::to_string(&min).unwrap()).unwrap(),
        min
    );
}
