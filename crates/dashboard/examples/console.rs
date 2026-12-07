//! Isolated embedded console preview backed by fixture telemetry and in-memory auth state.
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
use dashboard::{
    Dashboard, Settings,
    model::{Service, Snapshot},
    provider::{Provider, now_ms},
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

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
            committed_at_ms: now_ms(),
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
                let schema = spec.to_table_schema(id, now_ms())?;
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

struct PreviewProvider {
    bind: SocketAddr,
}

impl Provider for PreviewProvider {
    fn snapshot(&self) -> Result<Snapshot> {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("fixtures/overview.json")).map_err(Error::backend)?;
        snapshot.captured_at_ms = now_ms();
        snapshot.services = vec![Service {
            name: "Console / IAM".into(),
            state: "listening".into(),
            endpoint: Some(self.bind.to_string()),
            detail: "Shared auth listener".into(),
        }];
        snapshot.validate()?;
        Ok(snapshot)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut bind: SocketAddr = "127.0.0.1:9797"
        .parse()
        .map_err(|_| Error::InvalidArgument("invalid default bind address".into()))?;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--bind") => {
                bind = args
                    .next()
                    .and_then(|s| s.into_string().ok())
                    .ok_or(Error::InvalidArgument("--bind requires an address".into()))?
                    .parse()
                    .map_err(|_| Error::InvalidArgument("invalid bind address".into()))?
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "usage: console [--bind 127.0.0.1:9797]".into(),
                ));
            }
        }
    }
    if !bind.ip().is_loopback() || bind.port() == 0 {
        return Err(Error::InvalidArgument(
            "example requires a fixed loopback port".into(),
        ));
    }
    let password = std::env::var(model::env::CONSOLE_PASSWORD).map_err(|_| {
        Error::InvalidArgument("set GAMJA_CONSOLE_PASSWORD for this isolated example".into())
    })?;
    let provider: Arc<dyn Provider> = Arc::new(PreviewProvider { bind });
    let ui = Dashboard::new(provider, Settings::default()).await?;
    let snapshot_bytes = auth::http::console::ConsoleUi::snapshot(ui.as_ref()).await?;
    let mut config = auth::Config::new(&format!("http://{bind}"))?;
    config.network.allow_insecure_loopback = true;
    config.providers.bootstrap_admin_password = Some(zeroize::Zeroizing::new(password));
    let tables = PlatformTableClient::from_unified(Arc::new(MemoryTable::default()));
    let authority = auth::Authority::new(tables, config).await?;
    let listener = authority.serve(bind).await?;
    eprintln!(
        "Preview snapshot ready ({} bytes); Auth listening at http://{}/",
        snapshot_bytes.len(),
        listener.local_addr()
    );
    tokio::signal::ctrl_c().await?;
    listener.shutdown().await?;
    Ok(())
}
