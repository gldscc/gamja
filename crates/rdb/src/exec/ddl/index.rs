//! Secondary B+Tree & `pgvector` (`USING hnsw|spfresh`) index and extension DDL execution.

use super::super::{RdbEngine, empty_result};
use crate::{
    catalog::{
        DatabaseMeta, ExtensionMeta, IndexMeta, IndexMethod, TableConstraint, TableMeta,
        VectorOpClass,
    },
    storage::{
        branch_io::{LogicalMutation, commit_branch_mutations_durable, scan_prefix_all},
        keys::{encode_order_key, index_entry_key, table_row_prefix},
        tuple::decode_tuple,
    },
};
use contracts::rdb::{
    RdbColumnType, RdbCommandTag, RdbError, RdbQueryResult, RdbResult, RdbSessionContext, RdbValue,
};
use model::time::now_ms;

struct BackfillBtreeCtx<'a> {
    db: &'a DatabaseMeta,
    tbl: &'a TableMeta,
    meta: &'a IndexMeta,
    col_indices: &'a [usize],
    store: &'a std::sync::Arc<volume::Store>,
    durability: &'a dyn contracts::storage::KvDurabilityPort,
}

pub(super) struct CreateIndexParams {
    pub(super) name: String,
    pub(super) if_not_exists: bool,
    pub(super) unique: bool,
    pub(super) schema: Option<String>,
    pub(super) table: String,
    pub(super) method: IndexMethod,
    pub(super) columns: Vec<String>,
    pub(super) vector_op_class: Option<VectorOpClass>,
}

impl RdbEngine {
    pub(super) fn exec_create_index(
        &self,
        session: &RdbSessionContext,
        p: CreateIndexParams,
    ) -> RdbResult<RdbQueryResult> {
        let cluster = &session.cluster;
        let db = self.catalog.require_database(cluster, &session.database)?;
        let s = p.schema.unwrap_or_else(|| session.schema.clone());
        let tbl = self
            .catalog
            .get_table(db.db_id, &s, &p.table)?
            .ok_or_else(|| {
                RdbError::undefined_table(format!("table \"{s}.{}\" does not exist", p.table))
            })?;
        let existing = self.catalog.list_indexes(db.db_id)?;
        if existing.iter().any(|ix| {
            ix.schema_name.eq_ignore_ascii_case(&s) && ix.name.eq_ignore_ascii_case(&p.name)
        }) {
            if p.if_not_exists {
                return Ok(empty_result(RdbCommandTag::CreateIndex, session.tx_id));
            }
            return Err(RdbError::duplicate_object(format!(
                "index \"{}\" already exists",
                p.name
            )));
        }
        let mut col_indices = Vec::with_capacity(p.columns.len());
        for cname in &p.columns {
            let idx = tbl.column_index(cname).ok_or_else(|| {
                RdbError::undefined_column(format!("column \"{cname}\" does not exist"))
            })?;
            col_indices.push(idx);
        }

        let index_oid = self.catalog.alloc_oid(cluster)?;
        let meta = IndexMeta {
            index_oid,
            db_id: db.db_id,
            schema_name: s,
            table_oid: tbl.table_oid,
            table_name: tbl.name.clone(),
            name: p.name,
            unique: p.unique,
            method: p.method,
            columns: p.columns,
            vector_op_class: p.vector_op_class,
            created_at_ms: now_ms(),
        };

        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let store = self.store_for_database(root_db_id)?;
        let durability = self
            .store_router
            .durability_for_store(&store)
            .map_err(RdbError::from_model_error)?;
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        let prefix = table_row_prefix(root_db_id, tbl.table_oid);
        let existing_rows = scan_prefix_all(&store, &snap, db.branch_id.as_deref(), None, &prefix)
            .map_err(RdbError::from_model_error)?;
        let col_types: Vec<RdbColumnType> =
            tbl.columns.iter().map(|c| c.col_type.clone()).collect();

        if matches!(meta.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
            let col_idx = *col_indices
                .first()
                .ok_or_else(|| RdbError::syntax("vector index requires at least one column"))?;
            let dim = match tbl.columns[col_idx].col_type {
                RdbColumnType::Vector(Some(d)) => d as usize,
                RdbColumnType::Vector(None) => 0,
                _ => {
                    return Err(RdbError::datatype_mismatch(
                        "HNSW/SPFresh index requires a vector column",
                    ));
                }
            };
            let mut initial = Vec::new();
            for (k, v) in existing_rows {
                let pk_bytes = k[prefix.len()..].to_vec();
                let vals = decode_tuple(&v, &col_types, self.slab.as_ref())
                    .map_err(RdbError::from_model_error)?;
                if let RdbValue::Vector(vec) = &vals[col_idx] {
                    initial.push((pk_bytes, vec.clone()));
                }
            }
            self.vector_indexes
                .build_index(&meta, dim, &initial, &store, self.slab.as_ref())?;
        } else {
            self.backfill_btree_index(
                &BackfillBtreeCtx {
                    db: &db,
                    tbl: &tbl,
                    meta: &meta,
                    col_indices: &col_indices,
                    store: &store,
                    durability: durability.as_ref(),
                },
                &existing_rows,
            )?;
        }

        self.catalog.put_index(cluster, &meta)?;
        Ok(empty_result(RdbCommandTag::CreateIndex, session.tx_id))
    }

    /// Synthesize backing unique B-tree `IndexMeta` entries for every column-level `UNIQUE`
    /// and table-level `TableConstraint::Unique` declared on `CREATE TABLE`.
    pub(super) fn synthesize_unique_indexes_for_table(
        &self,
        cluster: &str,
        db: &DatabaseMeta,
        tbl: &TableMeta,
    ) -> RdbResult<()> {
        let mut seen_col_sets: Vec<Vec<usize>> = Vec::new();
        if !tbl.primary_key_cols.is_empty() {
            seen_col_sets.push(tbl.primary_key_cols.clone());
        }
        let mut pending: Vec<(Option<String>, Vec<String>)> = Vec::new();
        for (idx, col) in tbl.columns.iter().enumerate() {
            if col.is_unique && !col.is_primary_key && !seen_col_sets.contains(&vec![idx]) {
                seen_col_sets.push(vec![idx]);
                pending.push((None, vec![col.name.clone()]));
            }
        }
        for con in &tbl.constraints {
            if let TableConstraint::Unique { name, columns } = con {
                let mut idxs = Vec::with_capacity(columns.len());
                for c in columns {
                    let pos = tbl.column_index(c).ok_or_else(|| {
                        RdbError::undefined_column(format!(
                            "UNIQUE constraint column \"{c}\" does not exist"
                        ))
                    })?;
                    idxs.push(pos);
                }
                if !idxs.is_empty() && !seen_col_sets.contains(&idxs) {
                    seen_col_sets.push(idxs);
                    let hint = (!name.is_empty()).then(|| name.clone());
                    pending.push((hint, columns.clone()));
                }
            }
        }
        for (hint, cols) in pending {
            self.create_backing_unique_index(cluster, db, tbl, hint.as_deref(), cols)?;
        }
        Ok(())
    }

    /// Create and backfill a backing unique B-tree [`IndexMeta`] for a `UNIQUE` constraint.
    pub(super) fn create_backing_unique_index(
        &self,
        cluster: &str,
        db: &DatabaseMeta,
        tbl: &TableMeta,
        hint_name: Option<&str>,
        columns: Vec<String>,
    ) -> RdbResult<()> {
        if columns.is_empty() {
            return Ok(());
        }
        let mut col_indices = Vec::with_capacity(columns.len());
        for cname in &columns {
            let idx = tbl.column_index(cname).ok_or_else(|| {
                RdbError::undefined_column(format!("column \"{cname}\" does not exist"))
            })?;
            col_indices.push(idx);
        }
        // Skip if an identical unique B-tree index already exists on these exact columns.
        let existing = self.catalog.list_indexes(db.db_id)?;
        let already_covered = existing.iter().any(|ix| {
            ix.table_oid == tbl.table_oid
                && ix.unique
                && ix.method == IndexMethod::BTree
                && ix.columns.len() == columns.len()
                && ix
                    .columns
                    .iter()
                    .zip(columns.iter())
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
        });
        if already_covered {
            return Ok(());
        }

        let base_name = hint_name
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{}_{}_key", tbl.name, columns.join("_")));
        let mut idx_name = base_name.clone();
        let mut suffix = 1u32;
        while existing.iter().any(|ix| {
            ix.schema_name.eq_ignore_ascii_case(&tbl.schema_name)
                && ix.name.eq_ignore_ascii_case(&idx_name)
        }) {
            idx_name = format!("{base_name}_{suffix}");
            suffix = suffix.saturating_add(1);
        }

        let index_oid = self.catalog.alloc_oid(cluster)?;
        let meta = IndexMeta {
            index_oid,
            db_id: db.db_id,
            schema_name: tbl.schema_name.clone(),
            table_oid: tbl.table_oid,
            table_name: tbl.name.clone(),
            name: idx_name,
            unique: true,
            method: IndexMethod::BTree,
            columns,
            vector_op_class: None,
            created_at_ms: now_ms(),
        };

        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let store = self.store_for_database(root_db_id)?;
        let durability = self
            .store_router
            .durability_for_store(&store)
            .map_err(RdbError::from_model_error)?;
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        let prefix = table_row_prefix(root_db_id, tbl.table_oid);
        let existing_rows = scan_prefix_all(&store, &snap, db.branch_id.as_deref(), None, &prefix)
            .map_err(RdbError::from_model_error)?;
        drop(snap);

        self.backfill_btree_index(
            &BackfillBtreeCtx {
                db,
                tbl,
                meta: &meta,
                col_indices: &col_indices,
                store: &store,
                durability: durability.as_ref(),
            },
            &existing_rows,
        )?;
        self.catalog.put_index(cluster, &meta)
    }

    fn backfill_btree_index(
        &self,
        ctx: &BackfillBtreeCtx<'_>,
        existing_rows: &[(Vec<u8>, Vec<u8>)],
    ) -> RdbResult<()> {
        if existing_rows.is_empty() {
            return Ok(());
        }
        let root_db_id = ctx.db.parent_db_id.unwrap_or(ctx.db.db_id);
        let prefix = table_row_prefix(root_db_id, ctx.tbl.table_oid);
        let col_types: Vec<RdbColumnType> =
            ctx.tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        let mut mutations = Vec::with_capacity(existing_rows.len());
        let mut seen_unique = std::collections::BTreeSet::new();
        for (k, v) in existing_rows {
            let pk_bytes = k[prefix.len()..].to_vec();
            let vals = decode_tuple(v, &col_types, self.slab.as_ref())
                .map_err(RdbError::from_model_error)?;
            let idx_vals: Vec<RdbValue> =
                ctx.col_indices.iter().map(|&i| vals[i].clone()).collect();
            if ctx.meta.unique && idx_vals.iter().any(RdbValue::is_null) {
                continue;
            }
            let enc_idx = encode_order_key(&idx_vals);
            if ctx.meta.unique && !seen_unique.insert(enc_idx.clone()) {
                return Err(RdbError::unique_violation(format!(
                    "could not create unique index \"{}\": duplicate key",
                    ctx.meta.name
                )));
            }
            let ik = index_entry_key(
                root_db_id,
                ctx.tbl.table_oid,
                ctx.meta.index_oid,
                &enc_idx,
                if ctx.meta.unique {
                    None
                } else {
                    Some(&pk_bytes)
                },
            );
            mutations.push(LogicalMutation::Put(ik, pk_bytes));
        }
        if !mutations.is_empty() {
            let seq = self.tx_manager.next_ddl_commit_seq();
            commit_branch_mutations_durable(
                ctx.store,
                ctx.durability,
                u64::from(ctx.meta.index_oid),
                ctx.db.branch_id.as_deref(),
                seq,
                &mutations,
                &[],
            )
            .map_err(RdbError::from_model_error)?;
        }
        Ok(())
    }

    pub(super) fn exec_create_extension(
        &self,
        session: &RdbSessionContext,
        name: &str,
        if_not_exists: bool,
    ) -> RdbResult<RdbQueryResult> {
        let lname = name.to_ascii_lowercase();
        let version = match lname.as_str() {
            "vector" => "0.7.4",
            "aws_commons" => "1.2",
            "aws_sqs" => "1.1",
            _ => {
                return Err(RdbError::feature_not_supported(format!(
                    "extension \"{name}\" is not available"
                )));
            }
        };
        let mut db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;
        if db
            .extensions
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(&lname))
        {
            if if_not_exists {
                return Ok(empty_result(RdbCommandTag::CreateExtension, session.tx_id));
            }
            return Err(RdbError::duplicate_object(format!(
                "extension \"{name}\" already exists"
            )));
        }
        db.extensions.push(ExtensionMeta {
            name: lname,
            version: version.into(),
            schema: "public".into(),
        });
        self.catalog.put_database(&db)?;
        Ok(empty_result(RdbCommandTag::CreateExtension, session.tx_id))
    }
}
