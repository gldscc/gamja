#![allow(clippy::unwrap_used)]
use auth::PlatformTableClient;
use contracts::table::{
    AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
    CommitTransactReq, ConditionExpr, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
    EnsurePlatformTablesRequest, EnsuredPlatformTable, GetItemReq, GetItemResp, Item,
    PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId, PartitionRange,
    PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
    QueryReq, QueryResp, ReplicaGroupId, ScanReq, ScanResp, TableId, TableKey,
    TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteAction, TransactWriteReq,
    TransactWriteResp, UpdateItemReq, UpdateItemResp,
};
use dashboard::{Dashboard, Settings, model::Snapshot, provider::Provider};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

#[derive(Default)]
struct MemoryTable {
    next_id: Mutex<u64>,
    schemas: Mutex<BTreeMap<TableId, TableSchema>>,
    names: Mutex<BTreeMap<String, TableId>>,
    rows: Mutex<BTreeMap<TableId, BTreeMap<Vec<u8>, Item>>>,
}

impl MemoryTable {
    fn check_cond(cond: Option<&ConditionExpr>, existing: Option<&Item>) -> Result<()> {
        let Some(c) = cond else { return Ok(()) };
        let ok = if c.expression == "attribute_not_exists(pk)" {
            existing.is_none()
        } else if c.expression == "rev = :rev" {
            existing.is_some_and(|it| it.get("rev") == c.expr_attr_values.get(":rev"))
        } else {
            true
        };
        if !ok {
            return Err(Error::Conflict("CAS".into()));
        }
        Ok(())
    }
}

impl TablePort for MemoryTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let schemas = self.schemas.lock();
        let schema = schemas.get(&req.table_id).ok_or(Error::NotFound)?;
        let enc = TableKey::from_item(&req.item, &schema.key_schema)?.encode_composite_key()?;
        let mut rows = self.rows.lock();
        let tbl = rows.get_mut(&req.table_id).ok_or(Error::NotFound)?;
        Self::check_cond(req.condition.as_ref(), tbl.get(&enc))?;
        tbl.insert(enc, req.item.clone());
        Ok(PutItemResp { attributes: None })
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let enc = req.key.encode_composite_key()?;
        let rows = self.rows.lock();
        let item = rows.get(&req.table_id).and_then(|r| r.get(&enc)).cloned();
        Ok(GetItemResp { item })
    }
    fn update_item(&self, _req: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(Error::InvalidArgument("unsupported".into()))
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let enc = req.key.encode_composite_key()?;
        let mut rows = self.rows.lock();
        let tbl = rows.get_mut(&req.table_id).ok_or(Error::NotFound)?;
        Self::check_cond(req.condition.as_ref(), tbl.get(&enc))?;
        tbl.remove(&enc);
        Ok(DeleteItemResp { attributes: None })
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        let schemas = self.schemas.lock();
        let schema = schemas.get(&req.table_id).ok_or(Error::NotFound)?;
        let rows = self.rows.lock();
        let tbl = rows.get(&req.table_id).ok_or(Error::NotFound)?;
        let pk_val = req.key_condition.expr_attr_values.get(":pk");
        let sk_prefix = match req.key_condition.expr_attr_values.get(":sk") {
            Some(AttributeValue::S(s)) => Some(s.as_str()),
            _ => None,
        };
        let mut items = Vec::new();
        for item in tbl.values() {
            if let Some(pv) = pk_val
                && item.get(&schema.key_schema.partition_key.name) != Some(pv)
            {
                continue;
            }
            if let (Some(pref), Some(sk_attr)) = (sk_prefix, &schema.key_schema.sort_key)
                && !matches!(item.get(&sk_attr.name), Some(AttributeValue::S(s)) if s.starts_with(pref))
            {
                continue;
            }
            items.push(item.clone());
            if items.len() >= req.limit {
                break;
            }
        }
        let count = items.len();
        Ok(QueryResp {
            items,
            last_evaluated_key: None,
            scanned_count: count,
        })
    }
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        let rows = self.rows.lock();
        let tbl = rows.get(&req.table_id).ok_or(Error::NotFound)?;
        let items: Vec<Item> = tbl.values().take(req.limit).cloned().collect();
        let count = items.len();
        Ok(ScanResp {
            items,
            last_evaluated_key: None,
            scanned_count: count,
        })
    }
    fn batch_get(&self, _req: &BatchGetReq) -> Result<BatchGetResp> {
        Err(Error::InvalidArgument("unsupported".into()))
    }
    fn batch_write(&self, _req: &BatchWriteReq) -> Result<BatchWriteResp> {
        Err(Error::InvalidArgument("unsupported".into()))
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let schemas = self.schemas.lock();
        let mut rows = self.rows.lock();
        let snap = rows.clone();
        for act in &req.items {
            match act {
                TransactWriteAction::Put {
                    table_id,
                    item,
                    condition,
                } => {
                    let schema = schemas.get(table_id).ok_or(Error::NotFound)?;
                    let enc =
                        TableKey::from_item(item, &schema.key_schema)?.encode_composite_key()?;
                    let tbl = rows.get_mut(table_id).ok_or(Error::NotFound)?;
                    if let Err(e) = Self::check_cond(condition.as_ref(), tbl.get(&enc)) {
                        *rows = snap;
                        return Err(e);
                    }
                    tbl.insert(enc, item.clone());
                }
                TransactWriteAction::Delete {
                    table_id,
                    key,
                    condition,
                } => {
                    let enc = key.encode_composite_key()?;
                    let tbl = rows.get_mut(table_id).ok_or(Error::NotFound)?;
                    if let Err(e) = Self::check_cond(condition.as_ref(), tbl.get(&enc)) {
                        *rows = snap;
                        return Err(e);
                    }
                    tbl.remove(&enc);
                }
                _ => return Err(Error::InvalidArgument("unsupported".into())),
            }
        }
        Ok(TransactWriteResp {
            committed_at_ms: model::time::now_ms(),
        })
    }
    fn prepare_transact_item(&self, _req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Err(Error::InvalidArgument("unsupported".into()))
    }
    fn commit_transact(&self, _req: &CommitTransactReq) -> Result<()> {
        Ok(())
    }
    fn abort_transact(&self, _req: &AbortTransactReq) -> Result<()> {
        Ok(())
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            ..TableMetricsSnapshot::default()
        })
    }
}

impl PartitionDirectoryPort for MemoryTable {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.schemas
            .lock()
            .get(&table_id)
            .cloned()
            .ok_or(Error::NotFound)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let id = *self
            .names
            .lock()
            .get(name.as_str())
            .ok_or(Error::NotFound)?;
        self.get_table_schema(id)
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id,
                start_key: Vec::new(),
                end_key: None,
                group_id: ReplicaGroupId([1; 16]),
                epoch: 1,
            }],
        })
    }
    fn route_key(&self, table_id: TableId, _pk_bytes: &[u8]) -> Result<PartitionRange> {
        Ok(self.get_directory(table_id)?.partitions.remove(0))
    }
}

impl PlatformTableEnsurePort for MemoryTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        let mut next = self.next_id.lock();
        let mut schemas = self.schemas.lock();
        let mut names = self.names.lock();
        let mut rows = self.rows.lock();
        let mut tables = Vec::with_capacity(req.tables.len());
        for spec in &req.tables {
            if let Some(&id) = names.get(&spec.name) {
                tables.push(EnsuredPlatformTable {
                    table_id: id,
                    name: spec.name.clone(),
                    service: spec.service,
                    created: false,
                });
            } else {
                *next += 1;
                let id = TableId(*next);
                let schema = spec.to_table_schema(id, model::time::now_ms())?;
                names.insert(schema.name.clone(), id);
                schemas.insert(id, schema);
                rows.insert(id, BTreeMap::new());
                tables.push(EnsuredPlatformTable {
                    table_id: id,
                    name: spec.name.clone(),
                    service: spec.service,
                    created: true,
                });
            }
        }
        Ok(EnsurePlatformTablesReply { tables })
    }
}

fn mem_tables() -> PlatformTableClient {
    PlatformTableClient::from_unified(Arc::new(MemoryTable::default()))
}
struct Fixture(Arc<AtomicUsize>);
impl Provider for Fixture {
    fn preview_placement(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        if bytes != b"{\"revision\":1}" {
            return Err(Error::InvalidArgument(
                "fixture requires exact JSON bytes".into(),
            ));
        }
        Ok(br#"{"revision":1,"changes":[]}"#.to_vec())
    }
    fn snapshot(&self) -> Result<Snapshot> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let mut s: Snapshot =
            serde_json::from_str(include_str!("../examples/fixtures/overview.json")).unwrap();
        s.captured_at_ms = model::time::now_ms();
        Ok(s)
    }
}

#[tokio::test]
async fn console_reuses_real_auth_and_serves_only_cached_bounded_snapshots() -> Result<()> {
    let port = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = port.local_addr()?;
    drop(port);
    let origin = format!("http://{address}");
    let samples = Arc::new(AtomicUsize::new(0));
    let ui = Dashboard::new(
        Arc::new(Fixture(samples.clone())),
        Settings {
            interval: Duration::from_secs(60),
            history_samples: 120,
        },
    )
    .await?;
    let mut config = auth::Config::new(&origin)?;
    config.network.allow_insecure_loopback = true;
    config.providers.bootstrap_admin_password = Some(zeroize::Zeroizing::new(
        "isolated-dashboard-test-password".into(),
    ));
    config.ports.console = Some(ui);
    let authority = auth::Authority::new(mem_tables(), config).await?;
    let server = authority.serve(address).await?;
    use transport::http_client::{HttpClient, HttpRequest, Method};
    let client = HttpClient::new(Default::default()).unwrap();
    let shell = client
        .send(HttpRequest::get(format!("{origin}/console/")))
        .await
        .unwrap();
    assert!(shell.status.is_success());
    assert!(
        shell.headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("script-src 'self'")
    );
    let shell_body = shell.text().unwrap();
    assert!(shell_body.contains("/console/assets/console.js"));
    assert!(shell_body.contains("/console/assets/console.css"));
    assert!(shell_body.contains("<div id=\"root\"></div>"));
    let unauth = client
        .send(HttpRequest::get(format!("{origin}/console/api/snapshot")))
        .await
        .unwrap();
    assert_eq!(unauth.status, 401);
    let forgery = client
        .send(
            HttpRequest::get(format!("{origin}/console/api/snapshot"))
                .header("Cookie", "gamja_session=forged")
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forgery.status, 401);
    let login = client
        .send(
            HttpRequest::post(format!("{origin}/auth/local/login"))
                .header("Origin", &origin)
                .unwrap()
                .json(&serde_json::json!({"username":"admin","password":"isolated-dashboard-test-password"}))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(login.status.is_success());
    let raw = login.headers["set-cookie"].to_str().unwrap().to_owned();
    assert!(raw.contains("HttpOnly"));
    let cookie = raw.split(';').next().unwrap().to_owned();
    let session: serde_json::Value = login.json().unwrap();
    let preview = |token: &str| {
        HttpRequest::post(format!("{origin}/console/api/placement/preview"))
            .header("Origin", &origin)
            .unwrap()
            .header("Cookie", &cookie)
            .unwrap()
            .header("X-CSRF-Token", token)
            .unwrap()
            .body("{\"revision\":1}")
    };
    assert_eq!(client.send(preview("forged")).await.unwrap().status, 401);
    let planned = client
        .send(preview(session["csrf_token"].as_str().unwrap()))
        .await
        .unwrap();
    assert_eq!(planned.status, 200);
    assert_eq!(planned.headers["cache-control"], "no-store");
    assert_eq!(planned.json::<serde_json::Value>().unwrap()["revision"], 1);
    for _ in 0..3 {
        let response = client
            .send(
                HttpRequest::get(format!("{origin}/console/api/snapshot"))
                    .header("Cookie", &cookie)
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response.status.is_success());
        assert_eq!(response.headers["cache-control"], "no-store");
        let value: Snapshot = response.json().unwrap();
        assert_eq!(value.devices.len(), 3);
        assert_eq!(value.source, "preview");
    }
    assert_eq!(
        samples.load(Ordering::SeqCst),
        1,
        "page reads must not rescan storage"
    );
    let missing = client
        .send(HttpRequest::get(format!(
            "{origin}/console/assets/unknown.js"
        )))
        .await
        .unwrap();
    assert_eq!(missing.status, 404);
    for method in [Method::GET, Method::HEAD] {
        let missing_page = client
            .send(HttpRequest::new(
                method.clone(),
                format!("{origin}/console/missing"),
            ))
            .await
            .unwrap();
        assert_eq!(missing_page.status, 404);
        assert!(
            missing_page.headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        assert!(missing_page.headers.contains_key("content-security-policy"));
        let body = missing_page.text().unwrap();
        if method == Method::GET {
            assert!(body.contains("Page not found"));
            assert!(body.contains("/console/#/overview"));
        } else {
            assert!(body.is_empty());
        }
    }
    let missing_api = client
        .send(HttpRequest::get(format!("{origin}/console/api/unknown")))
        .await
        .unwrap();
    assert_eq!(missing_api.status, 404);
    assert!(!missing_api.text().unwrap().contains("<!doctype html>"));
    let script = client
        .send(HttpRequest::get(format!(
            "{origin}/console/assets/console.js"
        )))
        .await
        .unwrap();
    assert!(script.status.is_success());
    assert!(
        script.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    let styles = client
        .send(HttpRequest::get(format!(
            "{origin}/console/assets/console.css"
        )))
        .await
        .unwrap();
    assert!(styles.status.is_success());
    assert!(
        styles.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/css")
    );
    for method in [Method::GET, Method::HEAD] {
        let not_found_asset = client
            .send(HttpRequest::new(
                method.clone(),
                format!("{origin}/console/404"),
            ))
            .await
            .unwrap();
        assert!(not_found_asset.status.is_success() || not_found_asset.status == 404);
        assert!(
            not_found_asset.headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        let body = not_found_asset.text().unwrap();
        if method == Method::GET {
            assert!(body.contains("Page not found"));
        } else {
            assert!(body.is_empty());
        }
    }
    let no_csrf = client
        .send(
            HttpRequest::post(format!("{origin}/auth/logout"))
                .header("Origin", &origin)
                .unwrap()
                .header("Cookie", &cookie)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status, 401);
    let logout = client
        .send(
            HttpRequest::post(format!("{origin}/auth/logout"))
                .header("Origin", &origin)
                .unwrap()
                .header("Cookie", &cookie)
                .unwrap()
                .header("X-CSRF-Token", session["csrf_token"].as_str().unwrap())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout.status, 204);
    assert_eq!(
        client
            .send(
                HttpRequest::get(format!("{origin}/console/api/snapshot"))
                    .header("Cookie", &cookie)
                    .unwrap(),
            )
            .await
            .unwrap()
            .status,
        401
    );
    server.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn console_serves_dynamic_split_js_chunks_and_rejects_unknown_assets() -> Result<()> {
    let assets_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/dist/assets");
    let mut split_chunks: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in std::fs::read_dir(&assets_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        if name.ends_with(".js") && name != "console.js" {
            #[allow(clippy::disallowed_methods)]
            split_chunks.push((name, std::fs::read(&path)?));
        }
    }
    split_chunks.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(
        !split_chunks.is_empty(),
        "expected React.lazy split .js chunks in {}",
        assets_dir.display()
    );

    let port = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = port.local_addr()?;
    drop(port);
    let origin = format!("http://{address}");
    let ui = Dashboard::new(
        Arc::new(Fixture(Arc::new(AtomicUsize::new(0)))),
        Settings {
            interval: Duration::from_secs(60),
            history_samples: 120,
        },
    )
    .await?;
    let mut config = auth::Config::new(&origin)?;
    config.network.allow_insecure_loopback = true;
    config.providers.bootstrap_admin_password = Some(zeroize::Zeroizing::new(
        "isolated-dashboard-test-password".into(),
    ));
    config.ports.console = Some(ui);
    let authority = auth::Authority::new(mem_tables(), config).await?;
    let server = authority.serve(address).await?;
    use transport::http_client::{HttpClient, HttpRequest};
    let client = HttpClient::new(Default::default()).unwrap();

    let entry = client
        .send(HttpRequest::get(format!(
            "{origin}/console/assets/console.js"
        )))
        .await
        .unwrap();
    assert_eq!(entry.status, 200);
    assert!(
        entry.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );

    for (name, expected_bytes) in &split_chunks {
        let resp = client
            .send(HttpRequest::get(format!("{origin}/console/assets/{name}")))
            .await
            .unwrap();
        assert_eq!(resp.status, 200, "chunk {name} should return 200 OK");
        assert!(
            resp.headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/javascript"),
            "chunk {name} should have text/javascript content-type"
        );
        assert_eq!(resp.body.as_ref(), expected_bytes.as_slice());
    }

    let unknown = client
        .send(HttpRequest::get(format!(
            "{origin}/console/assets/unknown.js"
        )))
        .await
        .unwrap();
    assert_eq!(unknown.status, 404);

    server.shutdown().await?;
    Ok(())
}

#[test]
fn telemetry_rejects_nonfinite_metrics_oversized_fields_and_unbounded_history() -> Result<()> {
    let mut s: Snapshot =
        serde_json::from_str(include_str!("../examples/fixtures/overview.json")).unwrap();
    s.validate().unwrap();
    s.performance.p99_ms = Some(f64::NAN);
    assert!(s.validate().is_err());
    s.performance.p99_ms = None;
    s.runtime.name = "x".repeat(129);
    assert!(s.validate().is_err());
    s.runtime.name = "Gamja".into();
    s.history.resize(121, s.history[0].clone());
    assert!(s.validate().is_err());

    // PerformanceWindow derives rates from contracts::agent::IoTelemetryCounters without volume.
    let initial = contracts::agent::IoTelemetryCounters::default();
    let mut window = dashboard::provider::PerformanceWindow::new(initial);
    let idle = window.sample(initial);
    assert_eq!(idle.read_iops, Some(0.0));
    assert!(idle.p99_ms.is_none());
    let mut next = initial;
    next.reads = 10;
    next.read_bytes = 40_960;
    next.latency[15] = 10;
    let active = window.sample(next);
    assert!(active.read_iops.unwrap_or(0.0) > 0.0);
    assert!(active.p99_ms.is_some());
    Ok(())
}
