//! Streaming per-statement result ceilings for single-table pushdown scans.

use super::analyze::resolve_table_col;
use crate::{
    catalog::TableMeta,
    sql::ast::{Expr, SelectItem},
};
use contracts::rdb::{
    MAX_RDB_WIRE_FRAME_BYTES, RdbColumnMeta, RdbColumnType, RdbCommandTag, RdbResultCap, RdbTxId,
    rdb_query_result_envelope_bytes,
};

pub(super) struct ProjectedWireCap {
    pub(super) max_frame_bytes: usize,
    pub(super) envelope_bytes: usize,
    pub(super) column_indices: Vec<usize>,
}

pub(crate) struct StreamCapConfig {
    pub(crate) cap_rows: Option<usize>,
    pub(super) wire: Option<ProjectedWireCap>,
}

impl StreamCapConfig {
    pub(crate) fn for_select(
        tbl: &TableMeta,
        alias: Option<&str>,
        projection: &[SelectItem],
        tx_id: Option<RdbTxId>,
        cap_rows: Option<usize>,
        cap: RdbResultCap,
    ) -> Self {
        Self {
            cap_rows,
            wire: ProjectedWireCap::for_select(tbl, alias, projection, tx_id, cap),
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

impl ProjectedWireCap {
    fn for_select(
        tbl: &TableMeta,
        alias: Option<&str>,
        projection: &[SelectItem],
        tx_id: Option<RdbTxId>,
        cap: RdbResultCap,
    ) -> Option<Self> {
        let mut out_cols = Vec::new();
        let mut column_indices = Vec::new();
        let mut push_col = |idx: usize, name: &str| {
            column_indices.push(idx);
            out_cols.push(RdbColumnMeta::simple(
                name,
                tbl.columns[idx].col_type.clone(),
                true,
            ));
        };
        for item in projection {
            match item {
                SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => {
                    if let SelectItem::QualifiedWildcard(q) = item
                        && !q.eq_ignore_ascii_case(alias.unwrap_or(&tbl.name))
                    {
                        continue;
                    }
                    for (idx, col) in tbl.columns.iter().enumerate() {
                        push_col(idx, &col.name);
                    }
                }
                SelectItem::Expr {
                    expr: Expr::Column { table, name },
                    alias: output_name,
                } => {
                    let idx = resolve_table_col(tbl, alias, table.as_deref(), name)?;
                    let col = &tbl.columns[idx];
                    if col.nullable
                        || matches!(
                            col.col_type,
                            RdbColumnType::Array(_) | RdbColumnType::Vector(_)
                        )
                    {
                        return None;
                    }
                    push_col(idx, output_name.as_deref().unwrap_or(name));
                }
                // The final result cap measures value-dependent projections and their metadata.
                SelectItem::Expr { .. } => return None,
            }
        }
        Some(Self {
            max_frame_bytes: cap
                .max_bytes
                .unwrap_or(MAX_RDB_WIRE_FRAME_BYTES)
                .min(MAX_RDB_WIRE_FRAME_BYTES),
            envelope_bytes: rdb_query_result_envelope_bytes(
                &out_cols,
                &RdbCommandTag::Select(0),
                tx_id,
            ),
            column_indices,
        })
    }
}

pub(crate) fn expr_is_side_effect_free(expr: &Expr) -> bool {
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
        Expr::Function {
            schema, args, name, ..
        } => {
            schema
                .as_deref()
                .is_none_or(|s| s.eq_ignore_ascii_case("pg_catalog"))
                && !name.eq_ignore_ascii_case("nextval")
                && !name.eq_ignore_ascii_case("setval")
                && args.iter().all(expr_is_side_effect_free)
        }
    }
}
