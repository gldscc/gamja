//! DML constraint validation, conflict detection, sequences, and secondary/vector index maintenance.

use super::{DmlTableCtx, ReplaceRowInput};
use crate::{
    catalog::{IndexMethod, TableConstraint, TableMeta},
    exec::{RdbEngine, table_eval_columns},
    expr::{EvalContext, EvalRow, eval_expr, is_truthy},
    sql::parse_expr_str,
    storage::{
        keys::{encode_order_key, index_entry_key, sequence_key, table_row_key, table_row_prefix},
        tuple::{collect_toast_ptrs, decode_tuple, encode_tuple},
    },
};
use contracts::rdb::{RdbError, RdbResult, RdbSessionContext, RdbValue};

pub(super) type ConflictRow = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<RdbValue>);

impl RdbEngine {
    pub(super) fn compute_pk_bytes(
        &self,
        dctx: &DmlTableCtx<'_>,
        values: &[RdbValue],
    ) -> RdbResult<Vec<u8>> {
        if !dctx.tbl.primary_key_cols.is_empty() {
            let pk_vals: Vec<RdbValue> = dctx
                .tbl
                .primary_key_cols
                .iter()
                .map(|&i| values[i].clone())
                .collect();
            Ok(encode_order_key(&pk_vals))
        } else {
            let rowid = self.next_sequence_value(dctx, u16::MAX)?;
            Ok(encode_order_key(&[RdbValue::Int8(rowid)]))
        }
    }

    pub(super) fn next_sequence_value(
        &self,
        dctx: &DmlTableCtx<'_>,
        col_idx: u16,
    ) -> RdbResult<i64> {
        let skey = sequence_key(dctx.root_db_id, dctx.tbl.table_oid, col_idx);
        let cur = match self.read_kv_in_tx(
            Some(dctx.tx_id),
            dctx.db,
            dctx.root_db_id,
            dctx.tbl.table_oid,
            &skey,
            None,
        )? {
            Some(bytes) if bytes.len() == 8 => i64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            _ => 0,
        };
        let next = cur.saturating_add(1);
        self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
            tx.stage_put(skey, next.to_be_bytes().to_vec());
            Ok(())
        })?;
        Ok(next)
    }

    pub(super) fn validate_row_constraints(
        &self,
        session: &RdbSessionContext,
        dctx: &DmlTableCtx<'_>,
        values: &[RdbValue],
        params: &[RdbValue],
    ) -> RdbResult<()> {
        for (col, val) in dctx.tbl.columns.iter().zip(values.iter()) {
            if !col.nullable && val.is_null() {
                return Err(RdbError::not_null_violation(format!(
                    "null value in column \"{}\" of relation \"{}\" violates not-null constraint",
                    col.name, dctx.tbl.name
                )));
            }
        }
        let eval_cols = table_eval_columns(dctx.tbl, None);
        let erow = EvalRow {
            columns: &eval_cols,
            values,
        };
        for con in &dctx.tbl.constraints {
            match con {
                TableConstraint::Check { name, expr_sql } => {
                    let expr = parse_expr_str(expr_sql)?;
                    let mut outbox = Vec::new();
                    let mut ctx = EvalContext {
                        session,
                        params,
                        region: &self.config.region,
                        outbox: &mut outbox,
                    };
                    let val = eval_expr(&expr, &erow, &mut ctx)?;
                    if !val.is_null() && !is_truthy(&val) {
                        return Err(RdbError::check_violation(format!(
                            "new row for relation \"{}\" violates check constraint \"{name}\"",
                            dctx.tbl.name
                        )));
                    }
                }
                TableConstraint::ForeignKey {
                    columns,
                    ref_schema,
                    ref_table,
                    ref_columns,
                    ..
                } => {
                    let vals: Vec<RdbValue> = columns
                        .iter()
                        .filter_map(|c| dctx.tbl.column_index(c).map(|i| values[i].clone()))
                        .collect();
                    if vals.iter().any(RdbValue::is_null) {
                        continue;
                    }
                    let Some(target_tbl) =
                        self.catalog
                            .get_table(dctx.db.db_id, ref_schema, ref_table)?
                    else {
                        return Err(RdbError::foreign_key_violation(format!(
                            "referenced table \"{ref_schema}.{ref_table}\" does not exist"
                        )));
                    };
                    let target_indices: Vec<usize> = if ref_columns.is_empty() {
                        target_tbl.primary_key_cols.clone()
                    } else {
                        ref_columns
                            .iter()
                            .filter_map(|c| target_tbl.column_index(c))
                            .collect()
                    };
                    let target_rows = self.scan_table_rows_in_tx(
                        Some(dctx.tx_id),
                        dctx.db,
                        dctx.root_db_id,
                        &target_tbl,
                        None,
                    )?;
                    let found = target_rows.iter().any(|(_, _, r)| {
                        target_indices
                            .iter()
                            .zip(vals.iter())
                            .all(|(&ti, v)| r.get(ti) == Some(v))
                    });
                    if !found {
                        return Err(RdbError::foreign_key_violation(format!(
                            "insert or update on table \"{}\" violates foreign key constraint referencing \"{ref_table}\"",
                            dctx.tbl.name
                        )));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub(super) fn find_conflict_row(
        &self,
        dctx: &DmlTableCtx<'_>,
        row_key: &[u8],
        values: &[RdbValue],
    ) -> RdbResult<Option<ConflictRow>> {
        let prefix = table_row_prefix(dctx.root_db_id, dctx.tbl.table_oid);
        if let Some(existing_bytes) = self.read_kv_in_tx(
            Some(dctx.tx_id),
            dctx.db,
            dctx.root_db_id,
            dctx.tbl.table_oid,
            row_key,
            None,
        )? {
            let existing_vals = decode_tuple(&existing_bytes, dctx.col_types, self.slab.as_ref())
                .map_err(RdbError::from_model_error)?;
            let pk = row_key[prefix.len()..].to_vec();
            return Ok(Some((row_key.to_vec(), pk, existing_bytes, existing_vals)));
        }
        for ix in dctx
            .indexes
            .iter()
            .filter(|i| i.unique && i.method == IndexMethod::BTree)
        {
            let idx_vals: Vec<RdbValue> = ix
                .columns
                .iter()
                .filter_map(|c| dctx.tbl.column_index(c).map(|i| values[i].clone()))
                .collect();
            if idx_vals.iter().all(RdbValue::is_null) {
                continue;
            }
            let ik = index_entry_key(
                dctx.root_db_id,
                dctx.tbl.table_oid,
                ix.index_oid,
                &encode_order_key(&idx_vals),
                None,
            );
            if let Some(existing_pk) = self.read_kv_in_tx(
                Some(dctx.tx_id),
                dctx.db,
                dctx.root_db_id,
                dctx.tbl.table_oid,
                &ik,
                None,
            )? {
                let rk = table_row_key(dctx.root_db_id, dctx.tbl.table_oid, &existing_pk);
                if let Some(existing_bytes) = self.read_kv_in_tx(
                    Some(dctx.tx_id),
                    dctx.db,
                    dctx.root_db_id,
                    dctx.tbl.table_oid,
                    &rk,
                    None,
                )? {
                    let existing_vals =
                        decode_tuple(&existing_bytes, dctx.col_types, self.slab.as_ref())
                            .map_err(RdbError::from_model_error)?;
                    return Ok(Some((rk, existing_pk, existing_bytes, existing_vals)));
                }
            }
        }
        let unique_sets = collect_unique_column_sets(dctx.tbl);
        if !unique_sets.is_empty() {
            let all_rows = self.scan_table_rows_in_tx(
                Some(dctx.tx_id),
                dctx.db,
                dctx.root_db_id,
                dctx.tbl,
                None,
            )?;
            for col_set in &unique_sets {
                if col_set.iter().any(|&i| values[i].is_null()) {
                    continue;
                }
                for (rk, rb, rv) in &all_rows {
                    if col_set.iter().all(|&i| rv[i] == values[i]) {
                        let pk = rk[prefix.len()..].to_vec();
                        return Ok(Some((rk.clone(), pk, rb.clone(), rv.clone())));
                    }
                }
            }
        }
        Ok(None)
    }

    pub(super) fn replace_row_in_tx(
        &self,
        dctx: &DmlTableCtx<'_>,
        inp: ReplaceRowInput<'_>,
    ) -> RdbResult<()> {
        self.delete_index_entries_in_tx(dctx, inp.old_pk, inp.old_vals)?;
        let new_pk = if !dctx.tbl.primary_key_cols.is_empty() {
            let pk_vals: Vec<RdbValue> = dctx
                .tbl
                .primary_key_cols
                .iter()
                .map(|&i| inp.new_vals[i].clone())
                .collect();
            encode_order_key(&pk_vals)
        } else {
            inp.old_pk.to_vec()
        };
        let new_row_key = table_row_key(dctx.root_db_id, dctx.tbl.table_oid, &new_pk);
        let old_ptrs = collect_toast_ptrs(inp.old_bytes, dctx.col_types)
            .map_err(RdbError::from_model_error)?;
        let enc = encode_tuple(
            dctx.tbl.schema_version,
            dctx.col_types,
            inp.new_vals,
            self.slab.as_ref(),
        )
        .map_err(RdbError::from_model_error)?;
        self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
            if new_row_key != inp.old_row_key {
                tx.stage_delete(inp.old_row_key.to_vec());
            }
            tx.stage_put(new_row_key, enc.bytes);
            tx.allocated_toast.extend(enc.allocated_toast_ptrs);
            tx.retired_toast.extend(old_ptrs);
            Ok(())
        })?;
        self.write_index_entries_in_tx(dctx, &new_pk, inp.new_vals)
    }

    pub(super) fn write_index_entries_in_tx(
        &self,
        dctx: &DmlTableCtx<'_>,
        pk_bytes: &[u8],
        values: &[RdbValue],
    ) -> RdbResult<()> {
        for ix in dctx.indexes {
            if matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
                if let Some(cname) = ix.columns.first()
                    && let Some(cidx) = dctx.tbl.column_index(cname)
                    && let RdbValue::Vector(vec) = &values[cidx]
                {
                    let store = self.store_for_table(dctx.root_db_id, dctx.tbl.table_oid)?;
                    self.vector_indexes.upsert(
                        (dctx.db.db_id, ix.index_oid),
                        pk_bytes.to_vec(),
                        vec.clone(),
                        &store,
                        self.slab.as_ref(),
                    )?;
                }
                continue;
            }
            let idx_vals: Vec<RdbValue> = ix
                .columns
                .iter()
                .filter_map(|c| dctx.tbl.column_index(c).map(|i| values[i].clone()))
                .collect();
            if ix.unique && idx_vals.iter().all(RdbValue::is_null) {
                continue;
            }
            let ik = index_entry_key(
                dctx.root_db_id,
                dctx.tbl.table_oid,
                ix.index_oid,
                &encode_order_key(&idx_vals),
                if ix.unique { None } else { Some(pk_bytes) },
            );
            if ix.unique
                && self
                    .read_kv_in_tx(
                        Some(dctx.tx_id),
                        dctx.db,
                        dctx.root_db_id,
                        dctx.tbl.table_oid,
                        &ik,
                        None,
                    )?
                    .is_some()
            {
                return Err(RdbError::unique_violation(format!(
                    "duplicate key value violates unique index \"{}\"",
                    ix.name
                )));
            }
            self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
                tx.stage_put(ik, pk_bytes.to_vec());
                Ok(())
            })?;
        }
        Ok(())
    }

    pub(super) fn delete_index_entries_in_tx(
        &self,
        dctx: &DmlTableCtx<'_>,
        pk_bytes: &[u8],
        old_vals: &[RdbValue],
    ) -> RdbResult<()> {
        for ix in dctx.indexes {
            if matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
                let store = self.store_for_table(dctx.root_db_id, dctx.tbl.table_oid)?;
                self.vector_indexes.delete(
                    (dctx.db.db_id, ix.index_oid),
                    pk_bytes,
                    &store,
                    self.slab.as_ref(),
                )?;
                continue;
            }
            let idx_vals: Vec<RdbValue> = ix
                .columns
                .iter()
                .filter_map(|c| dctx.tbl.column_index(c).map(|i| old_vals[i].clone()))
                .collect();
            let ik = index_entry_key(
                dctx.root_db_id,
                dctx.tbl.table_oid,
                ix.index_oid,
                &encode_order_key(&idx_vals),
                if ix.unique { None } else { Some(pk_bytes) },
            );
            self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
                tx.stage_delete(ik);
                Ok(())
            })?;
        }
        Ok(())
    }
}

fn collect_unique_column_sets(tbl: &TableMeta) -> Vec<Vec<usize>> {
    let mut sets = Vec::new();
    for (idx, col) in tbl.columns.iter().enumerate() {
        if col.is_unique && !col.is_primary_key {
            sets.push(vec![idx]);
        }
    }
    for con in &tbl.constraints {
        if let TableConstraint::Unique { columns, .. } = con {
            let idxs: Vec<usize> = columns.iter().filter_map(|c| tbl.column_index(c)).collect();
            if !idxs.is_empty() {
                sets.push(idxs);
            }
        }
    }
    sets
}
