//! SQL `SELECT` planner & executor: CTEs (`WITH`), `pg_catalog`/`information_schema`,
//! `AS OF SYSTEM TIME`, COW branch overlays, `pgvector` HNSW/SPFresh Top-K pushdown,
//! `JOIN`s, `WHERE`, `GROUP BY`/`HAVING`/aggregates, `DISTINCT`, `ORDER BY`, `LIMIT`/`OFFSET`,
//! and `FOR UPDATE` / `FOR SHARE` row locking.

mod agg;

use super::{RdbEngine, pg_catalog::scan_virtual_table, table_eval_columns};
use crate::{
    catalog::{DatabaseMeta, IndexMethod},
    expr::{
        EvalContext, EvalRow,
        cast::{compare_values, to_i64, to_vector},
        eval_expr, is_truthy,
    },
    sql::ast::{BinaryOp, Expr, JoinKind, SelectStmt, TableRef},
    storage::{keys::table_row_key, tuple::decode_tuple},
};
use agg::{eval_grouped_select, eval_plain_select, expr_has_agg, select_item_has_agg};
use contracts::{
    branch::AsOfPoint,
    rdb::{
        RdbColumnType, RdbCommandTag, RdbError, RdbOutboxMessage, RdbQueryResult, RdbResult,
        RdbRow, RdbSessionContext, RdbValue,
    },
};
use std::{cmp::Ordering, collections::BTreeMap};

pub(super) struct MaterializedRelation {
    pub(super) columns: Vec<(Option<String>, String)>,
    pub(super) col_types: Vec<RdbColumnType>,
    /// Optional row lock key per row (when scanned from a single base table).
    pub(super) row_keys: Vec<Option<Vec<u8>>>,
    pub(super) rows: Vec<Vec<RdbValue>>,
}

impl RdbEngine {
    pub(super) async fn exec_select(
        &self,
        session: &RdbSessionContext,
        stmt: SelectStmt,
        params: &[RdbValue],
    ) -> RdbResult<RdbQueryResult> {
        let mut ctes: BTreeMap<String, MaterializedRelation> = BTreeMap::new();
        for cte in &stmt.ctes {
            let res =
                Box::pin(self.exec_select_with_ctes(session, &cte.query, params, &ctes)).await?;
            let cols: Vec<(Option<String>, String)> = res
                .columns
                .iter()
                .map(|c| (Some(cte.name.clone()), c.name.clone()))
                .collect();
            let col_types: Vec<RdbColumnType> =
                res.columns.iter().map(|c| c.col_type.clone()).collect();
            let row_keys = vec![None; res.rows.len()];
            let rows = res.rows.into_iter().map(|r| r.values).collect();
            ctes.insert(
                cte.name.to_ascii_lowercase(),
                MaterializedRelation {
                    columns: cols,
                    col_types,
                    row_keys,
                    rows,
                },
            );
        }
        self.exec_select_with_ctes(session, &stmt, params, &ctes)
            .await
    }

    async fn exec_select_with_ctes(
        &self,
        session: &RdbSessionContext,
        stmt: &SelectStmt,
        params: &[RdbValue],
        ctes: &BTreeMap<String, MaterializedRelation>,
    ) -> RdbResult<RdbQueryResult> {
        self.catalog.ensure_bootstrap(&session.cluster)?;
        let db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;

        let mut outbox_collected: Vec<RdbOutboxMessage> = Vec::new();

        // 1. Materialize FROM + JOINs (with optional pgvector index pushdown).
        let mut rel = if stmt.from.is_empty() {
            MaterializedRelation {
                columns: Vec::new(),
                col_types: Vec::new(),
                row_keys: vec![None],
                rows: vec![Vec::new()],
            }
        } else {
            let base_ref = &stmt.from[0];
            let mut cur = self.scan_table_ref(session, &db, base_ref, stmt, params, ctes)?;
            for join in &stmt.joins {
                let rhs = self.scan_table_ref(session, &db, &join.table, stmt, params, ctes)?;
                let mut jctx = JoinEvalCtx {
                    session,
                    params,
                    region: &self.config.region,
                    outbox: &mut outbox_collected,
                };
                cur = apply_join(cur, rhs, join.kind, join.on.as_ref(), &mut jctx)?;
            }
            cur
        };

        // 2. Apply WHERE filter.
        if let Some(pred) = &stmt.selection {
            let mut filtered_rows = Vec::with_capacity(rel.rows.len());
            let mut filtered_keys = Vec::with_capacity(rel.row_keys.len());
            for (row, rk) in rel.rows.into_iter().zip(rel.row_keys) {
                let erow = EvalRow {
                    columns: &rel.columns,
                    values: &row,
                };
                let mut ctx = EvalContext {
                    session,
                    params,
                    region: &self.config.region,
                    outbox: &mut outbox_collected,
                };
                if is_truthy(&eval_expr(pred, &erow, &mut ctx)?) {
                    filtered_rows.push(row);
                    filtered_keys.push(rk);
                }
            }
            rel.rows = filtered_rows;
            rel.row_keys = filtered_keys;
        }

        // 3. Enforce SELECT ... FOR UPDATE / FOR SHARE row locks if inside a transaction.
        if let Some(mode) = stmt.lock_mode
            && let Some(tx_id) = session.tx_id
        {
            for rk in rel.row_keys.iter().flatten() {
                self.tx_manager.acquire_row_lock(tx_id, rk, mode)?;
            }
        }

        // 4. GROUP BY / Aggregates + HAVING vs regular projection.
        let has_aggs = !stmt.group_by.is_empty()
            || stmt.projection.iter().any(select_item_has_agg)
            || stmt.having.as_ref().is_some_and(expr_has_agg);

        let (proj_cols, mut proj_rows, mut sort_rows) = if has_aggs {
            eval_grouped_select(
                stmt,
                &rel,
                session,
                params,
                &self.config.region,
                &mut outbox_collected,
            )?
        } else {
            eval_plain_select(
                stmt,
                &rel,
                session,
                params,
                &self.config.region,
                &mut outbox_collected,
            )?
        };

        // 5. Stage or immediately dispatch any `aws_sqs.send_message(...)` outbox entries.
        if !outbox_collected.is_empty() {
            if let Some(tx_id) = session.tx_id {
                self.stage_outbox_in_tx(tx_id, outbox_collected)?;
            } else {
                let sqs = self.sqs.as_ref().ok_or_else(|| {
                    RdbError::feature_not_supported("aws_sqs extension requires SqsPort wiring")
                })?;
                for msg in &outbox_collected {
                    crate::mvcc::dispatch_outbox_message(sqs.as_ref(), msg).await?;
                }
            }
        }

        // 6. ORDER BY
        if !stmt.order_by.is_empty() {
            let mut order_keys: Vec<Vec<RdbValue>> = Vec::with_capacity(proj_rows.len());
            let out_col_names: Vec<(Option<String>, String)> =
                proj_cols.iter().map(|c| (None, c.name.clone())).collect();
            for (idx, row) in proj_rows.iter().enumerate() {
                let mut combined_cols = sort_rows
                    .as_ref()
                    .map_or_else(|| out_col_names.clone(), |(sc, _)| sc.clone());
                let mut combined_vals = sort_rows
                    .as_ref()
                    .map_or_else(|| row.clone(), |(_, sr)| sr[idx].clone());
                combined_cols.extend(out_col_names.iter().cloned());
                combined_vals.extend(row.iter().cloned());
                let erow = EvalRow {
                    columns: &combined_cols,
                    values: &combined_vals,
                };
                let mut keys = Vec::with_capacity(stmt.order_by.len());
                let mut dummy_outbox = Vec::new();
                for item in &stmt.order_by {
                    let mut ctx = EvalContext {
                        session,
                        params,
                        region: &self.config.region,
                        outbox: &mut dummy_outbox,
                    };
                    keys.push(eval_expr(&item.expr, &erow, &mut ctx)?);
                }
                order_keys.push(keys);
            }
            let mut perm: Vec<usize> = (0..proj_rows.len()).collect();
            perm.sort_by(|&a, &b| {
                for (i, item) in stmt.order_by.iter().enumerate() {
                    let va = &order_keys[a][i];
                    let vb = &order_keys[b][i];
                    let ord = match (va.is_null(), vb.is_null()) {
                        (true, true) => Ordering::Equal,
                        (true, false) => {
                            let nf = item.nulls_first.unwrap_or(item.desc);
                            if nf {
                                Ordering::Less
                            } else {
                                Ordering::Greater
                            }
                        }
                        (false, true) => {
                            let nf = item.nulls_first.unwrap_or(item.desc);
                            if nf {
                                Ordering::Greater
                            } else {
                                Ordering::Less
                            }
                        }
                        (false, false) => {
                            let raw = compare_values(va, vb);
                            if item.desc { raw.reverse() } else { raw }
                        }
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                Ordering::Equal
            });
            proj_rows = perm.iter().map(|&i| proj_rows[i].clone()).collect();
            let _ = sort_rows.take();
        }

        // 7. DISTINCT
        if stmt.distinct {
            let mut deduped: Vec<Vec<RdbValue>> = Vec::with_capacity(proj_rows.len());
            for row in proj_rows {
                if !deduped.contains(&row) {
                    deduped.push(row);
                }
            }
            proj_rows = deduped;
        }

        // 8. OFFSET / LIMIT
        if let Some(off_expr) = &stmt.offset {
            let mut dummy = Vec::new();
            let mut ctx = EvalContext {
                session,
                params,
                region: &self.config.region,
                outbox: &mut dummy,
            };
            let off = to_i64(&eval_expr(off_expr, &EvalRow::empty(), &mut ctx)?)?.max(0) as usize;
            if off >= proj_rows.len() {
                proj_rows.clear();
            } else {
                proj_rows.drain(0..off);
            }
        }
        if let Some(lim_expr) = &stmt.limit {
            let mut dummy = Vec::new();
            let mut ctx = EvalContext {
                session,
                params,
                region: &self.config.region,
                outbox: &mut dummy,
            };
            let lim = to_i64(&eval_expr(lim_expr, &EvalRow::empty(), &mut ctx)?)?.max(0) as usize;
            proj_rows.truncate(lim);
        }

        let count = proj_rows.len() as u64;
        let rows = proj_rows
            .into_iter()
            .map(|values| RdbRow { values })
            .collect();
        Ok(RdbQueryResult {
            columns: proj_cols,
            rows,
            command_tag: RdbCommandTag::Select(count),
            rows_affected: count,
            tx_id: session.tx_id,
        })
    }

    fn scan_table_ref(
        &self,
        session: &RdbSessionContext,
        db: &DatabaseMeta,
        tref: &TableRef,
        stmt: &SelectStmt,
        params: &[RdbValue],
        ctes: &BTreeMap<String, MaterializedRelation>,
    ) -> RdbResult<MaterializedRelation> {
        let alias = tref.alias.as_deref().unwrap_or(&tref.name);
        // 1. Check CTEs first
        if tref.schema.is_none()
            && let Some(cte) = ctes.get(&tref.name.to_ascii_lowercase())
        {
            return Ok(MaterializedRelation {
                columns: cte
                    .columns
                    .iter()
                    .map(|(_, c)| (Some(alias.to_owned()), c.clone()))
                    .collect(),
                col_types: cte.col_types.clone(),
                row_keys: vec![None; cte.rows.len()],
                rows: cte.rows.clone(),
            });
        }
        // 2. Check pg_catalog & information_schema virtual tables
        if let Some(virt) = scan_virtual_table(
            &self.catalog,
            &session.cluster,
            db,
            tref.schema.as_deref(),
            &tref.name,
        )? {
            return Ok(MaterializedRelation {
                columns: virt
                    .columns
                    .iter()
                    .map(|c| (Some(alias.to_owned()), c.name.clone()))
                    .collect(),
                col_types: virt.columns.iter().map(|c| c.col_type.clone()).collect(),
                row_keys: vec![None; virt.rows.len()],
                rows: virt.rows.into_iter().map(|r| r.values).collect(),
            });
        }
        // 3. Resolve physical table
        let s = tref.schema.as_deref().unwrap_or(&session.schema);
        let tbl = self
            .catalog
            .get_table(db.db_id, s, &tref.name)?
            .ok_or_else(|| {
                RdbError::undefined_table(format!("relation \"{s}.{}\" does not exist", tref.name))
            })?;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let as_of = resolve_as_of_clause(
            tref.as_of_system_time.as_ref(),
            session,
            params,
            &self.config.region,
        )?;

        // 4. pgvector HNSW/SPFresh Top-K index pushdown when ORDER BY vec_col <op> query LIMIT k
        if stmt.joins.is_empty()
            && stmt.selection.is_none()
            && as_of.is_none()
            && session.tx_id.is_none()
            && let Some(hits) = self.try_vector_index_pushdown(db, &tbl, stmt, session, params)?
        {
            let col_types: Vec<RdbColumnType> =
                tbl.columns.iter().map(|c| c.col_type.clone()).collect();
            let mut rows = Vec::with_capacity(hits.len());
            let mut row_keys = Vec::with_capacity(hits.len());
            for (pk_bytes, _dist) in hits {
                let rk = table_row_key(root_db_id, tbl.table_oid, &pk_bytes);
                if let Some(raw) =
                    self.read_kv_in_tx(None, db, root_db_id, tbl.table_oid, &rk, None)?
                {
                    let vals = decode_tuple(&raw, &col_types, self.slab.as_ref())
                        .map_err(RdbError::from_model_error)?;
                    row_keys.push(Some(rk));
                    rows.push(vals);
                }
            }
            return Ok(MaterializedRelation {
                columns: table_eval_columns(&tbl, Some(alias)),
                col_types,
                row_keys,
                rows,
            });
        }

        let scanned = self.scan_table_rows_in_tx(session.tx_id, db, root_db_id, &tbl, as_of)?;
        let col_types: Vec<RdbColumnType> =
            tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        let mut row_keys = Vec::with_capacity(scanned.len());
        let mut rows = Vec::with_capacity(scanned.len());
        for (rk, _, vals) in scanned {
            row_keys.push(Some(rk));
            rows.push(vals);
        }
        Ok(MaterializedRelation {
            columns: table_eval_columns(&tbl, Some(alias)),
            col_types,
            row_keys,
            rows,
        })
    }

    fn try_vector_index_pushdown(
        &self,
        db: &DatabaseMeta,
        tbl: &crate::catalog::TableMeta,
        stmt: &SelectStmt,
        session: &RdbSessionContext,
        params: &[RdbValue],
    ) -> RdbResult<Option<Vec<crate::vector_idx::VectorSearchHit>>> {
        let Some(first_order) = stmt.order_by.first() else {
            return Ok(None);
        };
        if first_order.desc {
            return Ok(None);
        }
        let Expr::Binary { left, op, right } = &first_order.expr else {
            return Ok(None);
        };
        let (metric, want_op) = match op {
            BinaryOp::VecL2 => (
                vector::DistanceMetric::L2,
                crate::catalog::VectorOpClass::L2,
            ),
            BinaryOp::VecCosine => (
                vector::DistanceMetric::Cosine,
                crate::catalog::VectorOpClass::Cosine,
            ),
            BinaryOp::VecInner => (
                vector::DistanceMetric::Dot,
                crate::catalog::VectorOpClass::InnerProduct,
            ),
            _ => return Ok(None),
        };
        let (col_name, q_expr) = match (left.as_ref(), right.as_ref()) {
            (Expr::Column { name, .. }, q) => (name.as_str(), q),
            (q, Expr::Column { name, .. }) => (name.as_str(), q),
            _ => return Ok(None),
        };
        let indexes = self
            .catalog
            .list_indexes_for_table(db.db_id, tbl.table_oid)?;
        let matches_col = |ix: &&crate::catalog::IndexMeta| {
            matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh)
                && ix
                    .columns
                    .first()
                    .is_some_and(|c| c.eq_ignore_ascii_case(col_name))
        };
        let Some(ix) = indexes
            .iter()
            .find(|ix| matches_col(ix) && ix.vector_op_class == Some(want_op))
            .or_else(|| indexes.iter().find(matches_col))
        else {
            return Ok(None);
        };
        let mut dummy = Vec::new();
        let mut ctx = EvalContext {
            session,
            params,
            region: &self.config.region,
            outbox: &mut dummy,
        };
        let qv = to_vector(&eval_expr(q_expr, &EvalRow::empty(), &mut ctx)?)?;
        let top_k = if let Some(lim_expr) = &stmt.limit {
            let mut ctx2 = EvalContext {
                session,
                params,
                region: &self.config.region,
                outbox: &mut dummy,
            };
            to_i64(&eval_expr(lim_expr, &EvalRow::empty(), &mut ctx2)?)?.clamp(1, 1024) as usize
        } else {
            64
        };
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let store = self.store_for_table(root_db_id, tbl.table_oid)?;
        self.vector_indexes.search_top_k(
            (db.db_id, ix.index_oid),
            &store,
            self.slab.as_ref(),
            crate::vector_idx::VectorQueryParams {
                query: &qv,
                metric,
                top_k,
            },
        )
    }
}

fn resolve_as_of_clause(
    clause: Option<&Expr>,
    session: &RdbSessionContext,
    params: &[RdbValue],
    region: &str,
) -> RdbResult<Option<AsOfPoint>> {
    let Some(expr) = clause else {
        return Ok(session.as_of);
    };
    let mut dummy = Vec::new();
    let mut ctx = EvalContext {
        session,
        params,
        region,
        outbox: &mut dummy,
    };
    let val = eval_expr(expr, &EvalRow::empty(), &mut ctx)?;
    match val {
        RdbValue::Int2(g) => Ok(Some(AsOfPoint::Generation(g.max(0) as u64))),
        RdbValue::Int4(g) => Ok(Some(AsOfPoint::Generation(g.max(0) as u64))),
        RdbValue::Int8(g) => Ok(Some(AsOfPoint::Generation(g.max(0) as u64))),
        RdbValue::Timestamp(us) | RdbValue::Timestamptz(us) => {
            Ok(Some(AsOfPoint::TimestampMs((us / 1000).max(0) as u64)))
        }
        RdbValue::Text(s) => {
            if let Ok(g) = s.trim().parse::<u64>() {
                Ok(Some(AsOfPoint::Generation(g)))
            } else if let Ok(secs) = model::time::parse_rfc3339_utc(s.trim()) {
                Ok(Some(AsOfPoint::TimestampMs(secs.saturating_mul(1000))))
            } else {
                Err(RdbError::invalid_text_rep(format!(
                    "invalid AS OF SYSTEM TIME value '{s}'"
                )))
            }
        }
        _ => Err(RdbError::invalid_text_rep(
            "AS OF SYSTEM TIME requires integer snapshot generation or RFC3339 timestamp",
        )),
    }
}

struct JoinEvalCtx<'a> {
    session: &'a RdbSessionContext,
    params: &'a [RdbValue],
    region: &'a str,
    outbox: &'a mut Vec<RdbOutboxMessage>,
}

fn apply_join(
    lhs: MaterializedRelation,
    rhs: MaterializedRelation,
    kind: JoinKind,
    on: Option<&Expr>,
    jctx: &mut JoinEvalCtx<'_>,
) -> RdbResult<MaterializedRelation> {
    let mut columns = lhs.columns.clone();
    columns.extend(rhs.columns.iter().cloned());
    let mut col_types = lhs.col_types.clone();
    col_types.extend(rhs.col_types.iter().cloned());

    let mut out_rows = Vec::new();
    let mut rhs_matched = vec![false; rhs.rows.len()];

    for lrow in &lhs.rows {
        let mut any_match = false;
        for (ri, rrow) in rhs.rows.iter().enumerate() {
            let mut combined = lrow.clone();
            combined.extend(rrow.iter().cloned());
            let matched = match on {
                Some(pred) => {
                    let erow = EvalRow {
                        columns: &columns,
                        values: &combined,
                    };
                    let mut ctx = EvalContext {
                        session: jctx.session,
                        params: jctx.params,
                        region: jctx.region,
                        outbox: jctx.outbox,
                    };
                    is_truthy(&eval_expr(pred, &erow, &mut ctx)?)
                }
                None => true,
            };
            if matched {
                any_match = true;
                rhs_matched[ri] = true;
                out_rows.push(combined);
            }
        }
        if !any_match && kind == JoinKind::Left {
            let mut combined = lrow.clone();
            combined.extend(vec![RdbValue::Null; rhs.columns.len()]);
            out_rows.push(combined);
        }
    }

    if kind == JoinKind::Right {
        for (ri, rrow) in rhs.rows.iter().enumerate() {
            if !rhs_matched[ri] {
                let mut combined = vec![RdbValue::Null; lhs.columns.len()];
                combined.extend(rrow.iter().cloned());
                out_rows.push(combined);
            }
        }
    }

    let row_keys = vec![None; out_rows.len()];
    Ok(MaterializedRelation {
        columns,
        col_types,
        row_keys,
        rows: out_rows,
    })
}

pub(super) fn default_expr_name(expr: &Expr) -> String {
    match expr {
        Expr::Column { name, .. } => name.clone(),
        Expr::Function { name, .. } => name.clone(),
        _ => "?column?".into(),
    }
}
