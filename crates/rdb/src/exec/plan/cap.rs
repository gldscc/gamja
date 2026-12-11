//! Streaming per-statement result ceiling configuration for single-table pushdown scans.

use crate::{
    catalog::TableMeta,
    exec::table_eval_columns,
    sql::ast::{Expr, SelectItem},
};
use contracts::rdb::{
    MAX_RDB_WIRE_FRAME_BYTES, RdbColumnMeta, RdbColumnType, RdbCommandTag, RdbResultCap, RdbTxId,
    rdb_query_result_envelope_bytes,
};

/// Streaming per-statement result ceiling applied inside `RowAccumulator` on single-table
/// pushdown scans so capped queries stop before buffering excessive rows or exceeding the wire cap.
pub(crate) struct StreamCapConfig<'a> {
    pub(crate) cap_rows: Option<usize>,
    pub(crate) max_frame_bytes: usize,
    pub(crate) envelope_bytes: usize,
    pub(crate) projected_col_indices: Option<Vec<usize>>,
    pub(crate) can_eval_projection_inline: bool,
    pub(crate) projection: &'a [SelectItem],
}

impl<'a> StreamCapConfig<'a> {
    pub(crate) fn for_select(
        tbl: &TableMeta,
        alias: Option<&str>,
        projection: &'a [SelectItem],
        tx_id: Option<RdbTxId>,
        cap_rows: Option<usize>,
        cap: RdbResultCap,
    ) -> Self {
        let eval_cols = table_eval_columns(tbl, alias);
        let mut out_cols = Vec::new();
        let mut col_indices = Vec::new();
        let mut simple_projection = true;
        let mut side_effect_free = true;

        for item in projection {
            match item {
                SelectItem::Wildcard => {
                    for (idx, c) in tbl.columns.iter().enumerate() {
                        out_cols.push(RdbColumnMeta::simple(&c.name, c.col_type.clone(), true));
                        col_indices.push(idx);
                    }
                }
                SelectItem::QualifiedWildcard(qual) => {
                    for (idx, ((t, _), c)) in eval_cols.iter().zip(tbl.columns.iter()).enumerate() {
                        if t.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(qual)) {
                            out_cols.push(RdbColumnMeta::simple(&c.name, c.col_type.clone(), true));
                            col_indices.push(idx);
                        }
                    }
                }
                SelectItem::Expr { expr, alias: ca } => {
                    let name = ca
                        .clone()
                        .unwrap_or_else(|| crate::exec::query::default_expr_name(expr));
                    if let Expr::Column { table, name: cname } = expr
                        && let Some(idx) = tbl.column_index(cname)
                        && table.as_deref().is_none_or(|q| {
                            alias.is_some_and(|a| a.eq_ignore_ascii_case(q))
                                || tbl.name.eq_ignore_ascii_case(q)
                        })
                    {
                        out_cols.push(RdbColumnMeta::simple(
                            name,
                            tbl.columns[idx].col_type.clone(),
                            true,
                        ));
                        col_indices.push(idx);
                    } else {
                        simple_projection = false;
                        side_effect_free &= expr_is_side_effect_free(expr);
                        out_cols.push(RdbColumnMeta::simple(name, RdbColumnType::Text, true));
                    }
                }
            }
        }
        let max_frame_bytes = cap
            .max_bytes
            .unwrap_or(MAX_RDB_WIRE_FRAME_BYTES)
            .min(MAX_RDB_WIRE_FRAME_BYTES);
        let envelope_bytes =
            rdb_query_result_envelope_bytes(&out_cols, &RdbCommandTag::Select(0), tx_id);
        Self {
            cap_rows,
            max_frame_bytes,
            envelope_bytes,
            projected_col_indices: simple_projection.then_some(col_indices),
            can_eval_projection_inline: !simple_projection && side_effect_free,
            projection,
        }
    }

    /// Resolve effective `(take_limit, stream_cap_rows)` from SQL `LIMIT` and `RdbResultCap::max_rows`.
    /// When SQL `LIMIT <= cap.max_rows`, no +1 truncation probe is needed.
    pub(crate) fn resolve_row_limits(
        sql_limit: Option<usize>,
        cap_max_rows: Option<usize>,
    ) -> (Option<usize>, Option<usize>) {
        match (sql_limit, cap_max_rows) {
            (None, None) => (None, None),
            (Some(sl), None) => (Some(sl), None),
            (None, Some(cr)) => (Some(cr), Some(cr)),
            (Some(sl), Some(cr)) if sl <= cr => (Some(sl), None),
            (Some(_), Some(cr)) => (Some(cr), Some(cr)),
        }
    }
}

pub(super) fn decimal_digits(n: u64) -> usize {
    if n == 0 {
        return 1;
    }
    let mut d = 0usize;
    let mut v = n;
    while v > 0 {
        d += 1;
        v /= 10;
    }
    d
}

fn expr_is_side_effect_free(expr: &Expr) -> bool {
    match expr {
        Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } => true,
        Expr::Unary { expr, .. } | Expr::Cast { expr, .. } | Expr::IsNull { expr, .. } => {
            expr_is_side_effect_free(expr)
        }
        Expr::Binary { left, right, .. } => {
            expr_is_side_effect_free(left) && expr_is_side_effect_free(right)
        }
        Expr::InList { expr, list, .. } => {
            expr_is_side_effect_free(expr) && list.iter().all(expr_is_side_effect_free)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            expr_is_side_effect_free(expr)
                && expr_is_side_effect_free(low)
                && expr_is_side_effect_free(high)
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_deref().is_none_or(expr_is_side_effect_free)
                && when_then
                    .iter()
                    .all(|(c, r)| expr_is_side_effect_free(c) && expr_is_side_effect_free(r))
                && else_expr.as_deref().is_none_or(expr_is_side_effect_free)
        }
        Expr::Array(elems) | Expr::Row(elems) => elems.iter().all(expr_is_side_effect_free),
        Expr::Function { schema, args, .. } => {
            schema.is_none() && args.iter().all(expr_is_side_effect_free)
        }
    }
}
