//! Branch-isolated `TableEngine` read operations (`GetItem`, `Query`, `Scan`).

use crate::{
    engine::{
        TableEngine,
        branch_view::{
            ResolvedBranchView, is_main_latest_context, is_main_latest_selector,
            selector_from_context,
        },
        codec::decode_lsi_value,
        projection::{enforce_split_range_snapshot, validate_key_against_schema},
        scanner::{MAX_FILTER_SCAN_FACTOR, lsi_sk_bounds, pk_segment, primary_sk_bounds},
    },
    expr::{CompiledFilter, CompiledKeyCondition, CompiledProjection},
    keys,
};
use contracts::{
    branch::BranchSelector,
    table::{
        GetItemReq, GetItemResp, KeySchema, QueryReq, QueryResp, ScanReq, ScanResp,
        TableBranchContext, TableKey,
    },
};
use model::{Error, Result};
use std::{borrow::Cow, collections::BTreeMap};

impl TableEngine {
    pub fn get_item_branch(
        &self,
        req: &GetItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<GetItemResp> {
        if is_main_latest_context(ctx) {
            return self.get_item_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.get_item_selector(req, Some(&sel))
    }

    pub fn get_item_selector(
        &self,
        req: &GetItemReq,
        selector: Option<&BranchSelector>,
    ) -> Result<GetItemResp> {
        if is_main_latest_selector(selector) {
            return self.get_item_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        if req.consistent_read {
            let pk_ord = req.key.pk.encode_order_key()?;
            self.bridge.read_fence(req.table_id, Some(&pk_ord))?;
        }
        let proj = req
            .projection_expr
            .as_deref()
            .map(|p| CompiledProjection::compile(p, &req.expr_attr_names))
            .transpose()?;

        let snap = self.store.snapshot()?;
        let view = ResolvedBranchView::open(&snap, sel)?;
        enforce_split_range_snapshot(&snap, req.table_id, &req.key.pk)?;
        let r_key = keys::row_key(req.table_id, &req.key)?;
        let item = match view.get_key(&snap, &r_key)? {
            Some(raw) => {
                let doc = view.decode_row(&snap, &raw)?;
                match &proj {
                    Some(p) => Some(p.apply(&doc)?),
                    None => Some(doc),
                }
            }
            None => None,
        };
        self.record_read(req.table_id);
        Ok(GetItemResp { item })
    }

    pub fn query_branch(
        &self,
        req: &QueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<QueryResp> {
        if is_main_latest_context(ctx) {
            return self.query_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.query_selector(req, Some(&sel))
    }

    pub fn query_selector(
        &self,
        req: &QueryReq,
        selector: Option<&BranchSelector>,
    ) -> Result<QueryResp> {
        if is_main_latest_selector(selector) {
            return self.query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        let lsi_spec = match &req.index_name {
            None => None,
            Some(name) => Some(
                schema
                    .lsis
                    .iter()
                    .find(|l| &l.name == name)
                    .ok_or(Error::InvalidArgument("local secondary index not found"))?,
            ),
        };
        let target_key_schema = match lsi_spec {
            None => Cow::Borrowed(&schema.key_schema),
            Some(lsi) => Cow::Owned(KeySchema {
                partition_key: schema.key_schema.partition_key.clone(),
                sort_key: Some(lsi.sort_key.clone()),
            }),
        };
        let parsed = CompiledKeyCondition::compile(&req.key_condition, &target_key_schema)?;
        if req.consistent_read {
            let pk_ord = parsed.pk.encode_order_key()?;
            self.bridge.read_fence(req.table_id, Some(&pk_ord))?;
        }
        let filter = req
            .filter
            .as_ref()
            .map(CompiledFilter::compile)
            .transpose()?;
        let empty_names = BTreeMap::new();
        let proj_names = req
            .filter
            .as_ref()
            .map_or(&empty_names, |f| &f.expr_attr_names);
        let proj = req
            .projection_expr
            .as_deref()
            .map(|p| CompiledProjection::compile(p, proj_names))
            .transpose()?;

        let snap = self.store.snapshot()?;
        let view = ResolvedBranchView::open(&snap, sel)?;
        enforce_split_range_snapshot(&snap, req.table_id, &parsed.pk)?;

        let eval_cap = req
            .limit
            .saturating_mul(MAX_FILTER_SCAN_FACTOR)
            .max(req.limit);
        let mut items = Vec::with_capacity(req.limit.min(128));
        let mut scanned_count = 0usize;
        let mut last_key: Option<TableKey> = None;
        let mut has_more = false;

        match lsi_spec {
            None => {
                let prefix = keys::row_pk_prefix(req.table_id, &parsed.pk)?;
                let (range_start, range_end) = primary_sk_bounds(&prefix, parsed.sk.as_ref())?;
                let start_after = match &req.exclusive_start_key {
                    Some(k) => {
                        validate_key_against_schema(k, &schema.key_schema)?;
                        Some(keys::row_key(req.table_id, k)?)
                    }
                    None => None,
                };
                view.scan_merged_range(
                    &snap,
                    &range_start,
                    range_end.as_deref(),
                    start_after.as_deref(),
                    req.scan_index_forward,
                    |k, v| {
                        if items.len() >= req.limit || scanned_count >= eval_cap {
                            has_more = true;
                            return Ok(false);
                        }
                        let key = keys::decode_row_key(req.table_id, k)?;
                        let item = view.decode_row(&snap, v)?;
                        scanned_count += 1;
                        last_key = Some(key);
                        if let Some(f) = &filter
                            && !f.eval(&item)?
                        {
                            return Ok(true);
                        }
                        items.push(match &proj {
                            Some(p) => p.apply(&item)?,
                            None => item,
                        });
                        Ok(true)
                    },
                )?;
            }
            Some(lsi) => {
                let lsi_id = keys::deterministic_index_id(&lsi.name);
                let prefix = keys::lsi_pk_prefix(req.table_id, lsi_id, &parsed.pk)?;
                let (range_start, range_end) = lsi_sk_bounds(&prefix, parsed.sk.as_ref())?;
                let start_after = match &req.exclusive_start_key {
                    Some(k) => {
                        let lsi_sk = k.sk.as_ref().ok_or(Error::InvalidArgument(
                            "exclusive_start_key on LSI query must include sort key",
                        ))?;
                        let mut p = prefix.clone();
                        p.extend_from_slice(&lsi_sk.encode_order_key()?);
                        p.push(b'/');
                        if req.scan_index_forward {
                            p.extend_from_slice(&[0xFF; 8]);
                        }
                        Some(p)
                    }
                    None => None,
                };
                view.scan_merged_range(
                    &snap,
                    &range_start,
                    range_end.as_deref(),
                    start_after.as_deref(),
                    req.scan_index_forward,
                    |k, v| {
                        if items.len() >= req.limit || scanned_count >= eval_cap {
                            has_more = true;
                            return Ok(false);
                        }
                        let (row_pk, lsi_sk, base_sk) =
                            keys::decode_lsi_key(req.table_id, lsi_id, k)?;
                        let base_key = TableKey {
                            pk: row_pk.clone(),
                            sk: Some(base_sk),
                        };
                        let item = match decode_lsi_value(v)? {
                            Some(it) => it,
                            None => {
                                let r_key = keys::row_key(schema.id, &base_key)?;
                                match view.get_key(&snap, &r_key)? {
                                    Some(raw) => view.decode_row(&snap, &raw)?,
                                    None => return Ok(true),
                                }
                            }
                        };
                        scanned_count += 1;
                        last_key = Some(TableKey {
                            pk: row_pk,
                            sk: Some(lsi_sk),
                        });
                        if let Some(f) = &filter
                            && !f.eval(&item)?
                        {
                            return Ok(true);
                        }
                        items.push(match &proj {
                            Some(p) => p.apply(&item)?,
                            None => item,
                        });
                        Ok(true)
                    },
                )?;
            }
        }
        self.record_read(req.table_id);
        Ok(QueryResp {
            items,
            last_evaluated_key: if has_more { last_key } else { None },
            scanned_count,
        })
    }

    pub fn scan_branch(&self, req: &ScanReq, ctx: Option<&TableBranchContext>) -> Result<ScanResp> {
        if is_main_latest_context(ctx) {
            return self.scan_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.scan_selector(req, Some(&sel))
    }

    pub fn scan_selector(
        &self,
        req: &ScanReq,
        selector: Option<&BranchSelector>,
    ) -> Result<ScanResp> {
        if is_main_latest_selector(selector) {
            return self.scan_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
        req.validate()?;
        if req.index_name.is_some() {
            return Err(Error::InvalidArgument(
                "secondary index scan is not supported; use Query or base Scan",
            ));
        }
        let schema = self.get_table_schema(req.table_id)?;
        if req.consistent_read {
            self.bridge.read_fence(req.table_id, None)?;
        }
        let filter = req
            .filter
            .as_ref()
            .map(CompiledFilter::compile)
            .transpose()?;
        let empty_names = BTreeMap::new();
        let proj_names = req
            .filter
            .as_ref()
            .map_or(&empty_names, |f| &f.expr_attr_names);
        let proj = req
            .projection_expr
            .as_deref()
            .map(|p| CompiledProjection::compile(p, proj_names))
            .transpose()?;

        let start_after = match &req.exclusive_start_key {
            Some(k) => {
                validate_key_against_schema(k, &schema.key_schema)?;
                Some(keys::row_key(req.table_id, k)?)
            }
            None => None,
        };

        let snap = self.store.snapshot()?;
        let view = ResolvedBranchView::open(&snap, sel)?;
        let row_pfx = keys::row_prefix(req.table_id)?;
        let row_end = keys::prefix_end(&row_pfx);
        let eval_cap = req
            .limit
            .saturating_mul(MAX_FILTER_SCAN_FACTOR)
            .max(req.limit);
        let mut items = Vec::with_capacity(req.limit.min(128));
        let mut scanned_count = 0usize;
        let mut last_key: Option<TableKey> = None;
        let mut has_more = false;

        view.scan_merged_range(
            &snap,
            &row_pfx,
            row_end.as_deref(),
            start_after.as_deref(),
            true,
            |k, v| {
                if req.total_segments > 1 {
                    let pk_ord = crate::engine::codec::parse_pk_ord_from_row_key(req.table_id, k)?;
                    if pk_segment(pk_ord, req.total_segments) != req.segment {
                        return Ok(true);
                    }
                }
                if items.len() >= req.limit || scanned_count >= eval_cap {
                    has_more = true;
                    return Ok(false);
                }
                let key = keys::decode_row_key(req.table_id, k)?;
                let item = view.decode_row(&snap, v)?;
                scanned_count += 1;
                last_key = Some(key);
                if let Some(f) = &filter
                    && !f.eval(&item)?
                {
                    return Ok(true);
                }
                items.push(match &proj {
                    Some(p) => p.apply(&item)?,
                    None => item,
                });
                Ok(true)
            },
        )?;

        self.record_read(req.table_id);
        Ok(ScanResp {
            items,
            last_evaluated_key: if has_more { last_key } else { None },
            scanned_count,
        })
    }
}
