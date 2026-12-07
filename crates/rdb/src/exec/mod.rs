//! `RdbEngine`: top-level distributed MVCC SQL engine implementing [`contracts::rdb::RdbPort`].

pub mod ddl;
pub mod dml;
pub mod pg_catalog;
mod projection;
pub mod query;

pub(crate) use projection::{empty_result, eval_projection_row, table_eval_columns};

use crate::{
    catalog::{DatabaseMeta, IndexMeta, RdbCatalog, TableMeta},
    mvcc::{
        BeginTxParams, DEFAULT_IDLE_IN_TX_TIMEOUT_MS, MAX_ACTIVE_TXS, TxManager,
        drain_outbox_for_store_durable,
    },
    sql::{Statement, parse_sql},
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
use model::time::{Clock, SystemClock};
use std::{collections::BTreeMap, sync::Arc};
use volume::Store;

/// Runtime configuration for [`RdbEngine`].
#[derive(Clone, Debug)]
pub struct RdbConfig {
    pub region: String,
    pub default_cluster: String,
    pub max_active_txs: usize,
    pub idle_in_transaction_timeout_ms: u64,
    pub bootstrap_scram_verifier: Option<String>,
}

impl Default for RdbConfig {
    fn default() -> Self {
        Self {
            region: "us-east-1".into(),
            default_cluster: "default".into(),
            max_active_txs: MAX_ACTIVE_TXS,
            idle_in_transaction_timeout_ms: DEFAULT_IDLE_IN_TX_TIMEOUT_MS,
            bootstrap_scram_verifier: None,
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
        Self::open_with_clock(
            store_router,
            slab,
            platform_tables,
            sqs,
            config,
            Arc::new(SystemClock),
        )
    }

    pub fn open_with_clock(
        store_router: Arc<dyn RdbStoreRouter>,
        slab: Arc<dyn SlabPort>,
        platform_tables: PlatformTableClient,
        sqs: Option<Arc<dyn SqsPort>>,
        config: RdbConfig,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        // Keep `open` strictly lazy w.r.t. `_gamja.rdb.*` platform-table creation so idle
        // `gamja-agent` nodes do not allocate local `TableId`s before `gamja-controller`
        // assigns cluster-authoritative IDs. Persisted `commit_seq` recovers immediately from
        // all mounted local shard stores so post-restart commits remain strictly monotonic.
        let tx_manager = Arc::new(TxManager::with_limits(
            config.max_active_txs,
            config.idle_in_transaction_timeout_ms,
            clock,
        ));
        let _ = tx_manager.recover_from_stores(&store_router.all_stores());
        let catalog = Arc::new(RdbCatalog::with_bootstrap_scram_verifier(
            platform_tables,
            config.bootstrap_scram_verifier.clone(),
        ));
        let vector_indexes = Arc::new(VectorIndexRegistry::with_router(Arc::clone(&store_router)));
        Arc::new(Self {
            store_router,
            slab,
            catalog,
            tx_manager,
            vector_indexes,
            sqs,
            config,
        })
    }

    pub fn tx_manager(&self) -> &Arc<TxManager> {
        &self.tx_manager
    }

    /// Reap idle-in-transaction abandoned sessions, releasing row locks and TOAST extents.
    pub fn reap_idle_transactions(&self) -> usize {
        self.tx_manager.reap_idle_transactions()
    }

    /// Pin an explicit `AS OF SYSTEM TIME` generation across all mounted shard stores via
    /// canonical `\x82branch_pin/` so subsequent mutations retain pre-image history until unpinned.
    pub fn pin_time_travel(&self, pin_name: &str) -> RdbResult<u64> {
        let seq = self.current_commit_seq();
        for store in self.store_router.all_stores() {
            crate::storage::branch_io::pin_time_travel_point(&store, pin_name, seq)
                .map_err(RdbError::from_model_error)?;
        }
        Ok(seq)
    }

    /// Release an explicit time-travel pin created by [`Self::pin_time_travel`] and prune any
    /// unreferenced RDB history entries and their retained TOAST extents.
    pub fn unpin_time_travel(&self, pin_name: &str, commit_seq: u64) -> RdbResult<usize> {
        let mut pruned = 0usize;
        for store in self.store_router.all_stores() {
            pruned += crate::storage::branch_io::unpin_time_travel_point(
                &store,
                pin_name,
                commit_seq,
                self.slab.as_ref(),
            )
            .map_err(RdbError::from_model_error)?;
        }
        Ok(pruned)
    }

    /// Drain committed but undelivered SQS outbox records across all mounted shard stores.
    pub async fn drain_pending_outbox(&self) -> RdbResult<usize> {
        let Some(sqs) = &self.sqs else {
            return Ok(0);
        };
        let mut total = 0usize;
        for store in self.store_router.all_stores() {
            let durability = self
                .store_router
                .durability_for_store(&store)
                .map_err(RdbError::from_model_error)?;
            total +=
                drain_outbox_for_store_durable(&store, durability.as_ref(), sqs.as_ref()).await?;
        }
        Ok(total)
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
        read_key(&store, &snap, db.branch_id.as_deref(), as_of, key)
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
        let base_entries = scan_prefix_all(&store, &snap, db.branch_id.as_deref(), as_of, &prefix)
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
        let _ = self.reap_idle_transactions();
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
                    self.tx_manager.rollback(tx_id)?;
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
                self.tx_manager
                    .with_tx_mut(tx_id, |tx| tx.rollback_to_savepoint(&name))?;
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
        let durability = self
            .store_router
            .durability_for_store(&store)
            .map_err(RdbError::from_model_error)?;
        let tx_id = self.tx_manager.begin(BeginTxParams {
            database: db.name,
            branch: db.branch_id,
            isolation,
            read_only,
            store,
            slab: Arc::clone(&self.slab),
            durability,
        })?;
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
            let _ = self.reap_idle_transactions();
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
        Box::pin(async move {
            let _ = self.reap_idle_transactions();
            self.tx_manager.rollback(tx_id)
        })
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
