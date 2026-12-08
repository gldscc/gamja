//! Row projection evaluation helpers shared across SQL `SELECT` and DML `RETURNING`.

use crate::{
    catalog::TableMeta,
    exec::query,
    expr::{EvalContext, EvalRow, eval_expr},
    sql::ast::SelectItem,
};
use contracts::rdb::{
    RdbColumnMeta, RdbCommandTag, RdbQueryResult, RdbResult, RdbRow, RdbSessionContext, RdbTxId,
    RdbValue,
};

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
