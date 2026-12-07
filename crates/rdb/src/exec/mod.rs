//! `RdbEngine`: top-level distributed MVCC SQL engine implementing [`contracts::rdb::RdbPort`].

pub mod ddl;
pub mod dml;
pub mod pg_catalog;
pub mod query;

use crate::{
    catalog::{DatabaseMeta, IndexMeta, RdbCatalog, TableMeta},
    expr::{EvalContext, EvalRow, eval_expr},
    mvcc::TxManager,
    sql::{Statement, ast::SelectItem, parse_sql},
    storage::{
        RdbStoreRouter,
        branch_io::{read_key, scan_prefix_all},
        keys::table_row_prefix,
        shard_key_for_table,
        tuple::decode_tuple,
    },
    vector_idx::VectorIndexRegistry,
};
use contracts::{
    branch::AsOfPoint,
    rdb::{
        RdbBatchExecuteResp, RdbBeginTxResp, RdbColumnMeta, RdbColumnType, RdbCommandTag,
        RdbCopyOutResp, RdbError, RdbFuture, RdbIsolationLevel, RdbOutboxMessage, RdbPort,
        RdbQueryResult, RdbResult, RdbRoleAuthInfo, RdbRow, RdbSessionContext, RdbTxId, RdbValue,
    },
    slab::SlabPort,
    sqs::SqsPort,
    table::PlatformTableClient,
};
use std::{collections::BTreeMap, sync::Arc};
use volume::Store;

/// Runtime configuration for [`RdbEngine`].
#[derive(Clone, Debug)]
pub struct RdbConfig {
    pub region: String,
    pub default_cluster: String,
}

impl Default for RdbConfig {
    fn default() -> Self {
        Self {
            region: "us-east-1".into(),
            default_cluster: "default".into(),
        }
    }
}

/// Distributed MVCC SQL engine combining `_gamja.rdb.*` catalog, `OverlayWal`/`SlabFabric` TOAST
/// tuples, `crates/branch` 0ms COW branching, `crates/vector` `pgvector`, and `SqsPort` outbox.
pub struct RdbEngine {
    pub(crate) store_router: Arc<dyn RdbStoreRouter>,
    pub(crate) slab: Arc<dyn SlabPort>,
    pub(crate) catalog: Arc<RdbCatalog>,
    pub(crate) tx_manager: Arc<TxManager>,
    pub(crate) vector_indexes: Arc<VectorIndexRegistry>,
    pub(crate) sqs: Option<Arc<dyn SqsPort>>,
    pub(crate) config: RdbConfig,
}

/// Decoded row `(row_key, raw_tuple_bytes, decoded_column_values)` from a table scan.
pub(crate) type ScannedRow = (Vec<u8>, Vec<u8>, Vec<RdbValue>);

impl RdbEngine {
    pub fn open(
        store_router: Arc<dyn RdbStoreRouter>,
        slab: Arc<dyn SlabPort>,
        platform_tables: PlatformTableClient,
        sqs: Option<Arc<dyn SqsPort>>,
        config: RdbConfig,
    ) -> Arc<Self> {
        // Keep `open` strictly lazy w.r.t. `_gamja.rdb.*` platform-table creation so idle
        // `gamja-agent` nodes do not allocate local `TableId`s before `gamja-controller`
        // assigns cluster-authoritative IDs. Persisted `pgvector` indexes hydrate automatically
        // from shard KV + `SlabFabric` on first query/DML/DDL or via `hydrate_vector_indexes`.
        Arc::new(Self {
            store_router,
            slab,
            catalog: Arc::new(RdbCatalog::new(platform_tables)),
            tx_manager: Arc::new(TxManager::new()),
            vector_indexes: Arc::new(VectorIndexRegistry::new()),
            sqs,
            config,
        })
    }

    pub fn catalog(&self) -> &Arc<RdbCatalog> {
        &self.catalog
    }

    pub fn vector_indexes(&self) -> &Arc<VectorIndexRegistry> {
        &self.vector_indexes
    }

    /// Hydrate all persisted `USING hnsw|spfresh` vector indexes belonging to `cluster`
    /// from shard `volume::Store` KV + `SlabFabric` extents into memory.
    pub fn hydrate_vector_indexes(&self, cluster: &str) -> RdbResult<usize> {
        let mut hydrated = 0usize;
        for db in self.catalog.list_databases(cluster)? {
            let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
            for ix in self.catalog.list_indexes(db.db_id)? {
                if !matches!(
                    ix.method,
                    crate::catalog::IndexMethod::Hnsw | crate::catalog::IndexMethod::Spfresh
                ) {
                    continue;
                }
                let store = self.store_for_table(root_db_id, ix.table_oid)?;
                if self.vector_indexes.hydrate_index(
                    (db.db_id, ix.index_oid),
                    &store,
                    self.slab.as_ref(),
                )? {
                    hydrated += 1;
                }
            }
        }
        Ok(hydrated)
    }

    /// Current monotonic MVCC commit sequence (for `AS OF SYSTEM TIME <seq>` queries).
    pub fn current_commit_seq(&self) -> u64 {
        self.tx_manager.current_commit_seq()
    }

    pub(crate) fn store_for_table(&self, root_db_id: u32, table_oid: u32) -> RdbResult<Arc<Store>> {
        let key = shard_key_for_table(root_db_id, table_oid);
        self.store_router
            .store_for_shard(&key)
            .map_err(RdbError::from_model_error)
    }

    pub(crate) fn resolve_table_and_indexes(
        &self,
        session: &RdbSessionContext,
        schema: Option<&str>,
        table: &str,
    ) -> RdbResult<(DatabaseMeta, TableMeta, Vec<IndexMeta>)> {
        self.catalog.ensure_bootstrap(&session.cluster)?;
        let db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;
        let s = schema.unwrap_or(&session.schema);
        let tbl = self.catalog.get_table(db.db_id, s, table)?.ok_or_else(|| {
            RdbError::undefined_table(format!("relation \"{s}.{table}\" does not exist"))
        })?;
        let indexes = self
            .catalog
            .list_indexes_for_table(db.db_id, tbl.table_oid)?;
        Ok((db, tbl, indexes))
    }

    pub(crate) fn stage_outbox_in_tx(
        &self,
        tx_id: RdbTxId,
        msgs: Vec<RdbOutboxMessage>,
    ) -> RdbResult<()> {
        if msgs.is_empty() {
            return Ok(());
        }
        self.tx_manager.with_tx_mut(tx_id, |tx| {
            for m in msgs {
                tx.stage_outbox(m);
            }
            Ok(())
        })
    }

    /// Read one key through optional active transaction write-buffer -> COW branch overlay -> base.
    pub(crate) fn read_kv_in_tx(
        &self,
        tx_id: Option<RdbTxId>,
        db: &DatabaseMeta,
        root_db_id: u32,
        table_oid: u32,
        key: &[u8],
        as_of: Option<AsOfPoint>,
    ) -> RdbResult<Option<Vec<u8>>> {
        if let Some(tid) = tx_id {
            let buffered = self.tx_manager.with_tx_mut(tid, |tx| {
                tx.record_read_key(key);
                Ok(tx.writes.get(key).cloned())
            })?;
            if let Some(opt_val) = buffered {
                return Ok(opt_val);
            }
        }
        let store = self.store_for_table(root_db_id, table_oid)?;
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        let base_seq = db.branch_id.as_ref().map(|_| db.base_snapshot_seq);
        read_key(&store, &snap, db.branch_id.as_deref(), base_seq, as_of, key)
            .map_err(RdbError::from_model_error)
    }

    /// Scan all live decoded rows of `tbl`, merging uncommitted transaction writes on top of
    /// COW branch overlay / `AS OF SYSTEM TIME` snapshot.
    pub(crate) fn scan_table_rows_in_tx(
        &self,
        tx_id: Option<RdbTxId>,
        db: &DatabaseMeta,
        root_db_id: u32,
        tbl: &TableMeta,
        as_of: Option<AsOfPoint>,
    ) -> RdbResult<Vec<ScannedRow>> {
        let prefix = table_row_prefix(root_db_id, tbl.table_oid);
        let store = self.store_for_table(root_db_id, tbl.table_oid)?;
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        let base_seq = db.branch_id.as_ref().map(|_| db.base_snapshot_seq);
        let base_entries = scan_prefix_all(
            &store,
            &snap,
            db.branch_id.as_deref(),
            base_seq,
            as_of,
            &prefix,
        )
        .map_err(RdbError::from_model_error)?;

        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> = base_entries.into_iter().collect();
        if let Some(tid) = tx_id {
            self.tx_manager.with_tx_mut(tid, |tx| {
                tx.record_read_prefix(&prefix);
                for (k, v) in &tx.writes {
                    if k.starts_with(&prefix) {
                        match v {
                            Some(bytes) => {
                                merged.insert(k.clone(), bytes.clone());
                            }
                            None => {
                                merged.remove(k);
                            }
                        }
                    }
                }
                Ok(())
            })?;
        }

        let col_types: Vec<RdbColumnType> =
            tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        let mut out = Vec::with_capacity(merged.len());
        for (k, raw) in merged {
            let vals = decode_tuple(&raw, &col_types, self.slab.as_ref())
                .map_err(RdbError::from_model_error)?;
            out.push((k, raw, vals));
        }
        Ok(out)
    }

    async fn exec_statement_inner(
        &self,
        session: &RdbSessionContext,
        sql: &str,
        params: &[RdbValue],
    ) -> RdbResult<RdbQueryResult> {
        let stmt = parse_sql(sql)?;
        match stmt {
            Statement::Empty => Ok(empty_result(RdbCommandTag::Empty, session.tx_id)),
            Statement::Begin {
                isolation,
                read_only,
            } => {
                let iso = isolation.unwrap_or(session.isolation);
                let resp = self.begin_tx_sync(session, iso, read_only)?;
                Ok(empty_result(RdbCommandTag::Begin, Some(resp.tx_id)))
            }
            Statement::Commit => {
                if let Some(tx_id) = session.tx_id {
                    self.tx_manager
                        .commit(tx_id, self.slab.as_ref(), self.sqs.as_ref())
                        .await?;
                }
                Ok(empty_result(RdbCommandTag::Commit, None))
            }
            Statement::Rollback => {
                if let Some(tx_id) = session.tx_id {
                    self.tx_manager.rollback(tx_id, self.slab.as_ref())?;
                }
                Ok(empty_result(RdbCommandTag::Rollback, None))
            }
            Statement::Savepoint(name) => {
                let tx_id = session.tx_id.ok_or_else(|| {
                    RdbError::syntax("SAVEPOINT can only be used in transaction blocks")
                })?;
                self.tx_manager.with_tx_mut(tx_id, |tx| {
                    tx.create_savepoint(&name);
                    Ok(())
                })?;
                Ok(empty_result(RdbCommandTag::Savepoint, Some(tx_id)))
            }
            Statement::ReleaseSavepoint(name) => {
                let tx_id = session.tx_id.ok_or_else(|| {
                    RdbError::syntax("RELEASE SAVEPOINT can only be used in transaction blocks")
                })?;
                self.tx_manager
                    .with_tx_mut(tx_id, |tx| tx.release_savepoint(&name))?;
                Ok(empty_result(RdbCommandTag::Release, Some(tx_id)))
            }
            Statement::RollbackToSavepoint(name) => {
                let tx_id = session.tx_id.ok_or_else(|| {
                    RdbError::syntax("ROLLBACK TO SAVEPOINT can only be used in transaction blocks")
                })?;
                let excess = self
                    .tx_manager
                    .with_tx_mut(tx_id, |tx| tx.rollback_to_savepoint(&name))?;
                if !excess.is_empty() {
                    let _ = self.slab.release_batch(&excess);
                }
                Ok(empty_result(RdbCommandTag::Rollback, Some(tx_id)))
            }
            Statement::Insert(ins) => self.exec_insert(session, ins, params).await,
            Statement::Update(upd) => self.exec_update(session, upd, params).await,
            Statement::Delete(del) => self.exec_delete(session, del, params).await,
            Statement::Select(sel) => self.exec_select(session, *sel, params).await,
            Statement::Explain(inner) => {
                let plan_line = format!("GamjaRdbPlan: {inner:?}");
                Ok(RdbQueryResult {
                    columns: vec![RdbColumnMeta::simple(
                        "QUERY PLAN",
                        RdbColumnType::Text,
                        false,
                    )],
                    rows: vec![RdbRow {
                        values: vec![RdbValue::Text(plan_line)],
                    }],
                    command_tag: RdbCommandTag::Explain,
                    rows_affected: 1,
                    tx_id: session.tx_id,
                })
            }
            Statement::Set { .. } => Ok(empty_result(RdbCommandTag::Set, session.tx_id)),
            Statement::Show(name) => {
                let val = match name.to_ascii_lowercase().as_str() {
                    "server_version" => "16.4".into(),
                    "server_encoding" | "client_encoding" => "UTF8".into(),
                    "standard_conforming_strings" => "on".into(),
                    "timezone" => "UTC".into(),
                    "transaction_isolation" => session.isolation.as_str().to_owned(),
                    "search_path" => session.search_path.join(", "),
                    other => session
                        .params
                        .get(other)
                        .cloned()
                        .unwrap_or_else(|| "default".into()),
                };
                Ok(RdbQueryResult {
                    columns: vec![RdbColumnMeta::simple(&name, RdbColumnType::Text, false)],
                    rows: vec![RdbRow {
                        values: vec![RdbValue::Text(val)],
                    }],
                    command_tag: RdbCommandTag::Show,
                    rows_affected: 1,
                    tx_id: session.tx_id,
                })
            }
            Statement::Copy { .. } => Err(RdbError::feature_not_supported(
                "use RdbPort::copy_in or copy_out for COPY statements",
            )),
            ddl_stmt => self.exec_ddl(session, ddl_stmt),
        }
    }

    fn begin_tx_sync(
        &self,
        session: &RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    ) -> RdbResult<RdbBeginTxResp> {
        self.catalog.ensure_bootstrap(&session.cluster)?;
        let db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let store = self.store_for_table(root_db_id, 0)?;
        let tx_id = self
            .tx_manager
            .begin(db.name, db.branch_id, isolation, read_only, store);
        Ok(RdbBeginTxResp { tx_id })
    }
}

impl RdbPort for RdbEngine {
    fn execute_statement<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(self.exec_statement_inner(session, sql, params))
    }

    fn batch_execute<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async move {
            let mut results = Vec::with_capacity(param_sets.len());
            for params in param_sets {
                results.push(self.exec_statement_inner(session, sql, params).await?);
            }
            Ok(RdbBatchExecuteResp { results })
        })
    }

    fn begin_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async move { self.begin_tx_sync(session, isolation, read_only) })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async move {
            let _ = self
                .tx_manager
                .commit(tx_id, self.slab.as_ref(), self.sqs.as_ref())
                .await?;
            Ok(())
        })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async move { self.tx_manager.rollback(tx_id, self.slab.as_ref()) })
    }

    fn copy_in<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async move {
            let stmt = parse_sql(sql)?;
            match stmt {
                Statement::Copy {
                    schema,
                    table,
                    columns,
                    from_stdin: true,
                    delimiter,
                } => {
                    self.exec_copy_in(session, schema, table, columns, delimiter, payload)
                        .await
                }
                _ => Err(RdbError::syntax("expected COPY ... FROM STDIN")),
            }
        })
    }

    fn copy_out<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async move {
            let stmt = parse_sql(sql)?;
            match stmt {
                Statement::Copy {
                    schema,
                    table,
                    columns,
                    from_stdin: false,
                    delimiter,
                } => self.exec_copy_out(session, schema, table, columns, delimiter),
                _ => Err(RdbError::syntax("expected COPY ... TO STDOUT")),
            }
        })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        Box::pin(async move {
            self.catalog.ensure_bootstrap(cluster)?;
            let role = self.catalog.get_role(cluster, role_name)?.ok_or_else(|| {
                RdbError::new(
                    contracts::rdb::RdbErrorCode::InvalidPassword,
                    format!("role \"{role_name}\" does not exist"),
                )
            })?;
            Ok(RdbRoleAuthInfo {
                role_name: role.name.clone(),
                can_login: role.can_login,
                is_superuser: role.is_superuser,
                has_rds_iam: role.has_rds_iam(),
                scram_verifier: role.scram_verifier,
            })
        })
    }
}

pub(crate) fn empty_result(tag: RdbCommandTag, tx_id: Option<RdbTxId>) -> RdbQueryResult {
    RdbQueryResult {
        columns: Vec::new(),
        rows: Vec::new(),
        command_tag: tag,
        rows_affected: 0,
        tx_id,
    }
}

pub(crate) fn table_eval_columns(
    tbl: &TableMeta,
    alias: Option<&str>,
) -> Vec<(Option<String>, String)> {
    let qualifier = alias.unwrap_or(&tbl.name).to_owned();
    tbl.columns
        .iter()
        .map(|c| (Some(qualifier.clone()), c.name.clone()))
        .collect()
}

pub(crate) fn eval_projection_row(
    items: &[SelectItem],
    eval_cols: &[(Option<String>, String)],
    values: &[RdbValue],
    session: &RdbSessionContext,
    params: &[RdbValue],
    region: &str,
) -> RdbResult<(Vec<RdbColumnMeta>, RdbRow)> {
    let erow = EvalRow {
        columns: eval_cols,
        values,
    };
    let mut cols = Vec::new();
    let mut out = Vec::new();
    let mut dummy = Vec::new();
    for item in items {
        match item {
            SelectItem::Wildcard => {
                for ((_, name), v) in eval_cols.iter().zip(values.iter()) {
                    cols.push(RdbColumnMeta::simple(name, v.inferred_type(), true));
                    out.push(v.clone());
                }
            }
            SelectItem::QualifiedWildcard(q) => {
                for ((t, name), v) in eval_cols.iter().zip(values.iter()) {
                    if t.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(q)) {
                        cols.push(RdbColumnMeta::simple(name, v.inferred_type(), true));
                        out.push(v.clone());
                    }
                }
            }
            SelectItem::Expr { expr, alias } => {
                let mut ctx = EvalContext {
                    session,
                    params,
                    region,
                    outbox: &mut dummy,
                };
                let val = eval_expr(expr, &erow, &mut ctx)?;
                let name = alias
                    .clone()
                    .unwrap_or_else(|| query::default_expr_name(expr));
                cols.push(RdbColumnMeta::simple(name, val.inferred_type(), true));
                out.push(val);
            }
        }
    }
    Ok((cols, RdbRow { values: out }))
}
