//! Projection, `GROUP BY`, `HAVING`, and aggregate evaluation (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`).

use super::{MaterializedRelation, default_expr_name};
use crate::{
    expr::{
        EvalContext, EvalRow,
        cast::{compare_values, to_f64, to_i64},
        eval_expr, is_truthy,
    },
    sql::ast::{Expr, SelectItem, SelectStmt},
};
use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbOutboxMessage, RdbResult, RdbValue};
use std::cmp::Ordering;

pub(super) type SortCarrier = Option<(Vec<(Option<String>, String)>, Vec<Vec<RdbValue>>)>;

pub(super) fn eval_plain_select(
    stmt: &SelectStmt,
    rel: &MaterializedRelation,
    session: &crate::exec::transaction::StatementSession<'_>,
    params: &[RdbValue],
    region: &str,
    outbox: &mut Vec<RdbOutboxMessage>,
) -> RdbResult<(Vec<RdbColumnMeta>, Vec<Vec<RdbValue>>, SortCarrier)> {
    let mut out_cols: Vec<RdbColumnMeta> = Vec::new();
    let mut out_rows: Vec<Vec<RdbValue>> = Vec::with_capacity(rel.rows.len());

    // Build header metadata even when 0 rows match.
    for item in &stmt.projection {
        match item {
            SelectItem::Wildcard => {
                for ((_, name), ty) in rel.columns.iter().zip(rel.col_types.iter()) {
                    out_cols.push(RdbColumnMeta::simple(name, ty.clone(), true));
                }
            }
            SelectItem::QualifiedWildcard(qual) => {
                for ((tbl, name), ty) in rel.columns.iter().zip(rel.col_types.iter()) {
                    if tbl.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(qual)) {
                        out_cols.push(RdbColumnMeta::simple(name, ty.clone(), true));
                    }
                }
            }
            SelectItem::Expr { expr, alias } => {
                let name = alias.clone().unwrap_or_else(|| default_expr_name(expr));
                out_cols.push(RdbColumnMeta::simple(name, RdbColumnType::Text, true));
            }
        }
    }

    for row in &rel.rows {
        session.check_timeout()?;
        let erow = EvalRow {
            columns: &rel.columns,
            values: row,
        };
        let mut projected = Vec::with_capacity(out_cols.len());
        let mut col_idx = 0usize;
        for item in &stmt.projection {
            match item {
                SelectItem::Wildcard => {
                    for v in row {
                        projected.push(v.clone());
                        col_idx += 1;
                    }
                }
                SelectItem::QualifiedWildcard(qual) => {
                    for ((tbl, _), v) in rel.columns.iter().zip(row.iter()) {
                        if tbl.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(qual)) {
                            projected.push(v.clone());
                            col_idx += 1;
                        }
                    }
                }
                SelectItem::Expr { expr, .. } => {
                    let mut ctx = EvalContext {
                        session,
                        params,
                        region,
                        outbox,
                    };
                    let val = eval_expr(expr, &erow, &mut ctx)?;
                    if !val.is_null() && col_idx < out_cols.len() {
                        let ty = val.inferred_type();
                        out_cols[col_idx].type_oid = ty.pg_type_oid();
                        out_cols[col_idx].col_type = ty;
                    }
                    projected.push(val);
                    col_idx += 1;
                }
            }
        }
        out_rows.push(projected);
    }

    Ok((
        out_cols,
        out_rows,
        Some((rel.columns.clone(), rel.rows.clone())),
    ))
}

pub(super) fn eval_grouped_select(
    stmt: &SelectStmt,
    rel: &MaterializedRelation,
    session: &crate::exec::transaction::StatementSession<'_>,
    params: &[RdbValue],
    region: &str,
    outbox: &mut Vec<RdbOutboxMessage>,
) -> RdbResult<(Vec<RdbColumnMeta>, Vec<Vec<RdbValue>>, SortCarrier)> {
    let mut groups: Vec<(Vec<RdbValue>, Vec<&Vec<RdbValue>>)> = Vec::new();
    for row in &rel.rows {
        session.check_timeout()?;
        let erow = EvalRow {
            columns: &rel.columns,
            values: row,
        };
        let mut key = Vec::with_capacity(stmt.group_by.len());
        for ge in &stmt.group_by {
            let mut ctx = EvalContext {
                session,
                params,
                region,
                outbox,
            };
            key.push(eval_expr(ge, &erow, &mut ctx)?);
        }
        if let Some((_, members)) = groups.iter_mut().find(|(k, _)| *k == key) {
            members.push(row);
        } else {
            groups.push((key, vec![row]));
        }
    }
    // Global aggregate over 0 rows produces 1 aggregate row (e.g. COUNT(*) = 0).
    if groups.is_empty() && stmt.group_by.is_empty() {
        groups.push((Vec::new(), Vec::new()));
    }

    let mut out_cols: Vec<RdbColumnMeta> = stmt
        .projection
        .iter()
        .map(|item| match item {
            SelectItem::Expr { expr, alias } => RdbColumnMeta::simple(
                alias.clone().unwrap_or_else(|| default_expr_name(expr)),
                RdbColumnType::Text,
                true,
            ),
            _ => RdbColumnMeta::simple("?", RdbColumnType::Text, true),
        })
        .collect();

    let mut out_rows = Vec::new();
    for (_, group_rows) in &groups {
        session.check_timeout()?;
        if let Some(having) = &stmt.having {
            let hv = eval_agg_expr(
                having,
                &rel.columns,
                group_rows,
                session,
                params,
                region,
                outbox,
            )?;
            if !is_truthy(&hv) {
                continue;
            }
        }
        let mut projected = Vec::with_capacity(stmt.projection.len());
        for (idx, item) in stmt.projection.iter().enumerate() {
            if let SelectItem::Expr { expr, .. } = item {
                let val = eval_agg_expr(
                    expr,
                    &rel.columns,
                    group_rows,
                    session,
                    params,
                    region,
                    outbox,
                )?;
                if !val.is_null() {
                    let ty = val.inferred_type();
                    out_cols[idx].type_oid = ty.pg_type_oid();
                    out_cols[idx].col_type = ty;
                }
                projected.push(val);
            }
        }
        out_rows.push(projected);
    }

    Ok((out_cols, out_rows, None))
}

fn eval_agg_expr(
    expr: &Expr,
    columns: &[(Option<String>, String)],
    group_rows: &[&Vec<RdbValue>],
    session: &crate::exec::transaction::StatementSession<'_>,
    params: &[RdbValue],
    region: &str,
    outbox: &mut Vec<RdbOutboxMessage>,
) -> RdbResult<RdbValue> {
    if let Expr::Function {
        schema: None,
        name,
        args,
        star,
        distinct,
    } = expr
    {
        match name.to_ascii_lowercase().as_str() {
            "count" => {
                if *star {
                    return Ok(RdbValue::Int8(group_rows.len() as i64));
                }
                let mut seen: Vec<RdbValue> = Vec::new();
                let mut cnt = 0i64;
                for row in group_rows {
                    session.check_timeout()?;
                    let erow = EvalRow {
                        columns,
                        values: row,
                    };
                    let mut ctx = EvalContext {
                        session,
                        params,
                        region,
                        outbox,
                    };
                    let v = eval_expr(&args[0], &erow, &mut ctx)?;
                    if !v.is_null() {
                        if *distinct {
                            if !seen.contains(&v) {
                                seen.push(v);
                                cnt += 1;
                            }
                        } else {
                            cnt += 1;
                        }
                    }
                }
                return Ok(RdbValue::Int8(cnt));
            }
            "sum" | "avg" => {
                let mut sum_f = 0.0f64;
                let mut sum_i = 0i64;
                let mut all_int = true;
                let mut cnt = 0u64;
                for row in group_rows {
                    session.check_timeout()?;
                    let erow = EvalRow {
                        columns,
                        values: row,
                    };
                    let mut ctx = EvalContext {
                        session,
                        params,
                        region,
                        outbox,
                    };
                    let v = eval_expr(&args[0], &erow, &mut ctx)?;
                    if v.is_null() {
                        continue;
                    }
                    cnt += 1;
                    if all_int
                        && matches!(v, RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_))
                    {
                        sum_i = sum_i.saturating_add(to_i64(&v)?);
                    } else {
                        if all_int {
                            sum_f = sum_i as f64;
                            all_int = false;
                        }
                        sum_f += to_f64(&v)?;
                    }
                }
                if cnt == 0 {
                    return Ok(RdbValue::Null);
                }
                if name.eq_ignore_ascii_case("avg") {
                    let total = if all_int { sum_i as f64 } else { sum_f };
                    return Ok(RdbValue::Float8(total / cnt as f64));
                }
                return Ok(if all_int {
                    RdbValue::Int8(sum_i)
                } else {
                    RdbValue::Float8(sum_f)
                });
            }
            "min" | "max" => {
                let is_max = name.eq_ignore_ascii_case("max");
                let mut best: Option<RdbValue> = None;
                for row in group_rows {
                    session.check_timeout()?;
                    let erow = EvalRow {
                        columns,
                        values: row,
                    };
                    let mut ctx = EvalContext {
                        session,
                        params,
                        region,
                        outbox,
                    };
                    let v = eval_expr(&args[0], &erow, &mut ctx)?;
                    if v.is_null() {
                        continue;
                    }
                    best = match best {
                        None => Some(v),
                        Some(cur) => {
                            let ord = compare_values(&v, &cur);
                            if (is_max && ord == Ordering::Greater)
                                || (!is_max && ord == Ordering::Less)
                            {
                                Some(v)
                            } else {
                                Some(cur)
                            }
                        }
                    };
                }
                return Ok(best.unwrap_or(RdbValue::Null));
            }
            _ => {}
        }
    }
    if let Expr::Binary { left, op, right } = expr {
        let lv = eval_agg_expr(left, columns, group_rows, session, params, region, outbox)?;
        let rv = eval_agg_expr(right, columns, group_rows, session, params, region, outbox)?;
        let synth = Expr::Binary {
            left: Box::new(Expr::Literal(lv)),
            op: *op,
            right: Box::new(Expr::Literal(rv)),
        };
        let mut ctx = EvalContext {
            session,
            params,
            region,
            outbox,
        };
        return eval_expr(&synth, &EvalRow::empty(), &mut ctx);
    }
    let sample = group_rows
        .first()
        .copied()
        .map_or(&[][..], |v| v.as_slice());
    let erow = EvalRow {
        columns,
        values: sample,
    };
    let mut ctx = EvalContext {
        session,
        params,
        region,
        outbox,
    };
    eval_expr(expr, &erow, &mut ctx)
}

pub(super) fn select_item_has_agg(item: &SelectItem) -> bool {
    match item {
        SelectItem::Expr { expr, .. } => expr_has_agg(expr),
        _ => false,
    }
}

pub(super) fn expr_has_agg(expr: &Expr) -> bool {
    match expr {
        Expr::Function {
            schema: None,
            name,
            args,
            ..
        } => {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "count" | "sum" | "avg" | "min" | "max"
            ) || args.iter().any(expr_has_agg)
        }
        Expr::Binary { left, right, .. } => expr_has_agg(left) || expr_has_agg(right),
        Expr::Unary { expr, .. } | Expr::Cast { expr, .. } | Expr::IsNull { expr, .. } => {
            expr_has_agg(expr)
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_deref().is_some_and(expr_has_agg)
                || when_then
                    .iter()
                    .any(|(c, r)| expr_has_agg(c) || expr_has_agg(r))
                || else_expr.as_deref().is_some_and(expr_has_agg)
        }
        _ => false,
    }
}
