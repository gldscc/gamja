//! Secondary B+Tree & `pgvector` (`USING hnsw|spfresh`) index and extension DDL execution.

use super::super::{RdbEngine, empty_result};
use crate::{
    catalog::{ExtensionMeta, IndexMeta, IndexMethod, VectorOpClass},
    storage::{
        branch_io::{LogicalMutation, commit_branch_mutations, scan_prefix_all},
        keys::{encode_order_key, index_entry_key, table_row_prefix},
        tuple::decode_tuple,
    },
};
use contracts::rdb::{
    RdbColumnType, RdbCommandTag, RdbError, RdbQueryResult, RdbResult, RdbSessionContext, RdbValue,
};
use model::time::now_ms;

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
        let store = self.store_for_table(root_db_id, tbl.table_oid)?;
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        let prefix = table_row_prefix(root_db_id, tbl.table_oid);
        let base_seq = db.branch_id.as_ref().map(|_| db.base_snapshot_seq);
        let existing_rows = scan_prefix_all(
            &store,
            &snap,
            db.branch_id.as_deref(),
            base_seq,
            None,
            &prefix,
        )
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
            let mut mutations = Vec::new();
            let mut seen_unique = std::collections::BTreeSet::new();
            for (k, v) in existing_rows {
                let pk_bytes = k[prefix.len()..].to_vec();
                let vals = decode_tuple(&v, &col_types, self.slab.as_ref())
                    .map_err(RdbError::from_model_error)?;
                let idx_vals: Vec<RdbValue> =
                    col_indices.iter().map(|&i| vals[i].clone()).collect();
                if meta.unique && idx_vals.iter().all(RdbValue::is_null) {
                    continue;
                }
                let enc_idx = encode_order_key(&idx_vals);
                if meta.unique && !seen_unique.insert(enc_idx.clone()) {
                    return Err(RdbError::unique_violation(format!(
                        "could not create unique index \"{}\": duplicate key",
                        meta.name
                    )));
                }
                let ik = index_entry_key(
                    root_db_id,
                    tbl.table_oid,
                    meta.index_oid,
                    &enc_idx,
                    if meta.unique { None } else { Some(&pk_bytes) },
                );
                mutations.push(LogicalMutation::Put(ik, pk_bytes));
            }
            if !mutations.is_empty() {
                let seq = self.tx_manager.current_commit_seq();
                commit_branch_mutations(&store, db.branch_id.as_deref(), seq, &mutations, &[])
                    .map_err(RdbError::from_model_error)?;
            }
        }

        self.catalog.put_index(cluster, &meta)?;
        Ok(empty_result(RdbCommandTag::CreateIndex, session.tx_id))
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
