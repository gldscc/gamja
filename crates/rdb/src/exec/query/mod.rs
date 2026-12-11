//! SQL `SELECT` planner & executor: CTEs (`WITH`), `pg_catalog`/`information_schema`,
//! `AS OF SYSTEM TIME`, COW branch overlays, unified [`RdbAccessPlan`] pushdown
//! (PK/B-tree point & range, `pgvector` HNSW/SPFresh Top-K, bounded streaming scan with
//! `OFFSET`/`LIMIT` short-circuiting), indexed `JOIN`s, `WHERE`, `GROUP BY`/`HAVING`/aggregates,
//! `DISTINCT`, `ORDER BY`, `FOR UPDATE`/`FOR SHARE` row locking, and `OutOfMemory` caps.

mod agg;
mod join;

use super::{
    RdbEngine,
    pg_catalog::scan_virtual_table,
    plan::{PlanExecSpec, PlanRequest, plan_table_access},
    table_eval_columns,
    transaction::StatementSession,
};
use crate::{
    catalog::DatabaseMeta,
    expr::{
        EvalContext, EvalRow,
        cast::{compare_values, to_i64},
        eval_expr, is_truthy,
    },
    sql::ast::{Expr, JoinKind, SelectStmt, TableRef},
};
use agg::{eval_grouped_select, eval_plain_select, expr_has_agg, select_item_has_agg};
use contracts::{
    branch::AsOfPoint,
    rdb::{
        RdbColumnType, RdbCommandTag, RdbError, RdbOutboxMessage, RdbQueryResult, RdbResult,
        RdbRow, RdbSessionContext, RdbValue,
    },
};
use join::{JoinEvalCtx, apply_join};
use std::{cmp::Ordering, collections::BTreeMap};

pub(super) struct MaterializedRelation {
    pub(super) columns: Vec<(Option<String>, String)>,
    pub(super) col_types: Vec<RdbColumnType>,
    /// Optional row lock key per row (when scanned from a single base table).
    pub(super) row_keys: Vec<Option<Vec<u8>>>,
    pub(super) rows: Vec<Vec<RdbValue>>,
}

pub(super) struct SelectExecCtx<'a> {
    pub(super) session: &'a StatementSession<'a>,
    pub(super) db: &'a DatabaseMeta,
    pub(super) stmt: &'a SelectStmt,
    pub(super) params: &'a [RdbValue],
    pub(super) ctes: &'a BTreeMap<String, MaterializedRelation>,
}

struct TableScanOpts<'a> {
    plan_selection: Option<&'a Expr>,
    inline_filter: Option<&'a Expr>,
    skip_offset: usize,
    take_limit: Option<usize>,
    allow_vector_topk: bool,
}

struct TableScanOutcome {
    rel: MaterializedRelation,
    filter_applied: bool,
    offset_limit_applied: bool,
}

impl RdbEngine {
    pub(super) async fn exec_select(
        &self,
        session: &StatementSession<'_>,
        stmt: SelectStmt,
        params: &[RdbValue],
    ) -> RdbResult<RdbQueryResult> {
        let mut outbox_collected = Vec::new();
        let mut ctes: BTreeMap<String, MaterializedRelation> = BTreeMap::new();
        for cte in &stmt.ctes {
            session.check_timeout()?;
            let res = Box::pin(self.exec_select_with_ctes(
                session,
                &cte.query,
                params,
                &ctes,
                &mut outbox_collected,
            ))
            .await?;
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
        let result = self
            .exec_select_with_ctes(session, &stmt, params, &ctes, &mut outbox_collected)
            .await?;
        session.check_timeout()?;
        if !outbox_collected.is_empty() {
            if let Some(tx_id) = session.tx_id {
                self.stage_outbox_in_tx(tx_id, outbox_collected)?;
            } else {
                let delivery = self.outbox.as_ref().ok_or_else(|| {
                    RdbError::feature_not_supported("aws_sqs extension requires SqsPort wiring")
                })?;
                for msg in &outbox_collected {
                    delivery.send_autocommit(msg).await?;
                }
            }
        }
        Ok(result)
    }

    async fn exec_select_with_ctes(
        &self,
        session: &StatementSession<'_>,
        stmt: &SelectStmt,
        params: &[RdbValue],
        ctes: &BTreeMap<String, MaterializedRelation>,
        outbox_collected: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<RdbQueryResult> {
        session.check_timeout()?;
        if session.read_only && stmt.lock_mode.is_some() {
            return Err(RdbError::read_only_transaction());
        }
        self.catalog.ensure_bootstrap(&session.cluster)?;
        let db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;

        let has_aggs = !stmt.group_by.is_empty()
            || stmt.projection.iter().any(select_item_has_agg)
            || stmt.having.as_ref().is_some_and(expr_has_agg);
        let can_short_circuit =
            stmt.joins.is_empty() && !has_aggs && stmt.order_by.is_empty() && !stmt.distinct;

        let pushed_offset = if can_short_circuit {
            eval_opt_usize(stmt.offset.as_ref(), session, params, &self.config.region)?.unwrap_or(0)
        } else {
            0
        };
        let pushed_limit = if can_short_circuit {
            eval_opt_usize(stmt.limit.as_ref(), session, params, &self.config.region)?
        } else {
            None
        };

        let sctx = SelectExecCtx {
            session,
            db: &db,
            stmt,
            params,
            ctes,
        };

        // 1. Materialize FROM + JOINs using unified `RdbAccessPlan` pushdown & indexed joins.
        let mut filter_applied = false;
        let mut offset_limit_applied = false;
        let mut rel = if stmt.from.is_empty() {
            MaterializedRelation {
                columns: Vec::new(),
                col_types: Vec::new(),
                row_keys: vec![None],
                rows: vec![Vec::new()],
            }
        } else {
            let base_ref = &stmt.from[0];
            let has_right_join = stmt.joins.iter().any(|j| j.kind == JoinKind::Right);
            let base_opts = TableScanOpts {
                plan_selection: (!has_right_join)
                    .then_some(stmt.selection.as_ref())
                    .flatten(),
                inline_filter: stmt
                    .joins
                    .is_empty()
                    .then_some(stmt.selection.as_ref())
                    .flatten(),
                skip_offset: pushed_offset,
                take_limit: pushed_limit,
                allow_vector_topk: stmt.joins.is_empty()
                    && stmt.selection.is_none()
                    && session.tx_id.is_none(),
            };
            let outcome = self.scan_table_ref(&sctx, base_ref, &base_opts, outbox_collected)?;
            filter_applied = outcome.filter_applied;
            offset_limit_applied = outcome.offset_limit_applied;
            let mut cur = outcome.rel;

            for join in &stmt.joins {
                session.check_timeout()?;
                if let Some(joined) = self.try_indexed_join(&cur, join, &sctx, outbox_collected)? {
                    cur = joined;
                    continue;
                }
                let rhs_opts = TableScanOpts {
                    plan_selection: None,
                    inline_filter: None,
                    skip_offset: 0,
                    take_limit: None,
                    allow_vector_topk: false,
                };
                let rhs = self
                    .scan_table_ref(&sctx, &join.table, &rhs_opts, outbox_collected)?
                    .rel;
                let mut jctx = JoinEvalCtx {
                    session,
                    params,
                    region: &self.config.region,
                    max_query_bytes: self.config.max_query_bytes,
                    outbox: outbox_collected,
                };
                cur = apply_join(cur, rhs, join.kind, join.on.as_ref(), &mut jctx)?;
            }
            cur
        };

        // 2. Apply residual WHERE filter when not already applied inline during streaming scan.
        if !filter_applied && let Some(pred) = &stmt.selection {
            let mut filtered_rows = Vec::with_capacity(rel.rows.len());
            let mut filtered_keys = Vec::with_capacity(rel.row_keys.len());
            for (row, rk) in rel.rows.into_iter().zip(rel.row_keys) {
                session.check_timeout()?;
                let erow = EvalRow {
                    columns: &rel.columns,
                    values: &row,
                };
                let mut ctx = EvalContext {
                    session,
                    params,
                    region: &self.config.region,
                    outbox: outbox_collected,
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
                session.check_timeout()?;
                self.tx_manager.acquire_row_lock(tx_id, rk, mode)?;
            }
        }

        // 4. GROUP BY / Aggregates + HAVING vs regular projection.
        let (proj_cols, mut proj_rows, mut sort_rows) = if has_aggs {
            eval_grouped_select(
                stmt,
                &rel,
                session,
                params,
                &self.config.region,
                outbox_collected,
            )?
        } else {
            eval_plain_select(
                stmt,
                &rel,
                session,
                params,
                &self.config.region,
                outbox_collected,
            )?
        };

        // 6. ORDER BY
        if !stmt.order_by.is_empty() {
            let mut order_keys: Vec<Vec<RdbValue>> = Vec::with_capacity(proj_rows.len());
            let out_col_names: Vec<(Option<String>, String)> =
                proj_cols.iter().map(|c| (None, c.name.clone())).collect();
            for (idx, row) in proj_rows.iter().enumerate() {
                session.check_timeout()?;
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
                session.check_timeout()?;
                if !deduped.contains(&row) {
                    deduped.push(row);
                }
            }
            proj_rows = deduped;
        }

        // 8. OFFSET / LIMIT (skipped when already pushed down into streaming scan).
        if !offset_limit_applied {
            if let Some(off) =
                eval_opt_usize(stmt.offset.as_ref(), session, params, &self.config.region)?
            {
                if off >= proj_rows.len() {
                    proj_rows.clear();
                } else {
                    proj_rows.drain(0..off);
                }
            }
            if let Some(lim) =
                eval_opt_usize(stmt.limit.as_ref(), session, params, &self.config.region)?
            {
                proj_rows.truncate(lim);
            }
        }

        session.check_timeout()?;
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
        sctx: &SelectExecCtx<'_>,
        tref: &TableRef,
        opts: &TableScanOpts<'_>,
        outbox: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<TableScanOutcome> {
        let alias = tref.alias.as_deref().unwrap_or(&tref.name);
        if tref.schema.is_none()
            && let Some(cte) = sctx.ctes.get(&tref.name.to_ascii_lowercase())
        {
            return Ok(TableScanOutcome {
                rel: MaterializedRelation {
                    columns: cte
                        .columns
                        .iter()
                        .map(|(_, c)| (Some(alias.to_owned()), c.clone()))
                        .collect(),
                    col_types: cte.col_types.clone(),
                    row_keys: vec![None; cte.rows.len()],
                    rows: cte.rows.clone(),
                },
                filter_applied: false,
                offset_limit_applied: false,
            });
        }
        if let Some(virt) = scan_virtual_table(
            &self.catalog,
            &sctx.session.cluster,
            sctx.db,
            tref.schema.as_deref(),
            &tref.name,
        )? {
            return Ok(TableScanOutcome {
                rel: MaterializedRelation {
                    columns: virt
                        .columns
                        .iter()
                        .map(|c| (Some(alias.to_owned()), c.name.clone()))
                        .collect(),
                    col_types: virt.columns.iter().map(|c| c.col_type.clone()).collect(),
                    row_keys: vec![None; virt.rows.len()],
                    rows: virt.rows.into_iter().map(|r| r.values).collect(),
                },
                filter_applied: false,
                offset_limit_applied: false,
            });
        }
        let s = tref.schema.as_deref().unwrap_or(&sctx.session.schema);
        let tbl = self
            .catalog
            .get_table(sctx.db.db_id, s, &tref.name)?
            .ok_or_else(|| {
                RdbError::undefined_table(format!("relation \"{s}.{}\" does not exist", tref.name))
            })?;
        let indexes = self
            .catalog
            .list_indexes_for_table(sctx.db.db_id, tbl.table_oid)?;
        let root_db_id = sctx.db.parent_db_id.unwrap_or(sctx.db.db_id);
        let as_of = resolve_as_of_clause(
            tref.as_of_system_time.as_ref(),
            sctx.session,
            sctx.params,
            &self.config.region,
        )?;

        let plan = plan_table_access(&PlanRequest {
            root_db_id,
            tbl: &tbl,
            alias: Some(alias),
            indexes: &indexes,
            selection: opts.plan_selection,
            order_by: &sctx.stmt.order_by,
            limit: sctx.stmt.limit.as_ref(),
            allow_vector_topk: opts.allow_vector_topk && as_of.is_none(),
            session: sctx.session,
            params: sctx.params,
            region: &self.config.region,
        })?;
        let scanned = self.execute_access_plan(
            &plan,
            &PlanExecSpec {
                tx_id: sctx.session.tx_id,
                db: sctx.db,
                root_db_id,
                tbl: &tbl,
                alias: Some(alias),
                as_of,
                filter: opts.inline_filter,
                skip_offset: opts.skip_offset,
                take_limit: opts.take_limit,
                session: sctx.session,
                params: sctx.params,
            },
            outbox,
        )?;
        let col_types: Vec<RdbColumnType> =
            tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        let mut row_keys = Vec::with_capacity(scanned.len());
        let mut rows = Vec::with_capacity(scanned.len());
        for (rk, _, vals) in scanned {
            sctx.session.check_timeout()?;
            row_keys.push(Some(rk));
            rows.push(vals);
        }
        Ok(TableScanOutcome {
            rel: MaterializedRelation {
                columns: table_eval_columns(&tbl, Some(alias)),
                col_types,
                row_keys,
                rows,
            },
            filter_applied: opts.inline_filter.is_some(),
            offset_limit_applied: opts.skip_offset > 0 || opts.take_limit.is_some(),
        })
    }
}

fn eval_opt_usize(
    expr: Option<&Expr>,
    session: &RdbSessionContext,
    params: &[RdbValue],
    region: &str,
) -> RdbResult<Option<usize>> {
    let Some(e) = expr else {
        return Ok(None);
    };
    let mut dummy = Vec::new();
    let mut ctx = EvalContext {
        session,
        params,
        region,
        outbox: &mut dummy,
    };
    let v = to_i64(&eval_expr(e, &EvalRow::empty(), &mut ctx)?)?;
    Ok(Some(v.max(0) as usize))
}

pub(super) fn resolve_as_of_clause(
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

pub(super) fn default_expr_name(expr: &Expr) -> String {
    match expr {
        Expr::Column { name, .. } => name.clone(),
        Expr::Function { name, .. } => name.clone(),
        _ => "?column?".into(),
    }
}
