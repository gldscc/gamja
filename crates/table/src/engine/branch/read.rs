//! Branch-isolated `TableEngine` read operations (`GetItem`, `Query`, `Scan`).

use crate::{
    engine::{
        TableEngine,
        branch_view::{TableBranchViewExt, is_main_latest_context, selector_from_context},
        codec::{decode_lsi_value, parse_pk_ord_from_row_key},
        projection::{enforce_split_range_snapshot, project_gsi_item},
        scanner::{
            PageCollector, ResolvedIndex, gsi_query_start_after, gsi_sk_bounds,
            lsi_query_start_after, lsi_sk_bounds, pk_segment, primary_query_start_after,
            primary_sk_bounds,
        },
    },
    keys,
};
use branch::{View, is_main_latest_selector};
use contracts::{
    branch::BranchSelector,
    table::{
        GetItemReq, GetItemResp, QueryReq, QueryResp, ScanReq, ScanResp, TableBranchContext,
        TableKey,
    },
};
use model::{Error, Result};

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
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let proj = self.prepare_get_item(req)?;

        let snap = self.store.snapshot()?;
        let view = View::open(&snap, sel)?;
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
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let prepared = self.prepare_query(req)?;

        let snap = self.store.snapshot()?;
        let view = View::open(&snap, sel)?;
        let mut page =
            PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

        match prepared.index() {
            ResolvedIndex::Primary => {
                enforce_split_range_snapshot(&snap, req.table_id, &prepared.parsed.pk)?;
                let prefix = keys::row_pk_prefix(req.table_id, &prepared.parsed.pk)?;
                let (range_start, range_end) =
                    primary_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
                let start_after = primary_query_start_after(
                    req.table_id,
                    &prepared.schema.key_schema,
                    &prepared.parsed.pk,
                    req.exclusive_start_key.as_ref(),
                )?;
                view.scan_merged_range(
                    &snap,
                    &range_start,
                    range_end.as_deref(),
                    start_after.as_deref(),
                    req.scan_index_forward,
                    |k, v| {
                        if !page.has_budget() {
                            return Ok(false);
                        }
                        let key = keys::decode_row_key(req.table_id, k)?;
                        let item = view.decode_row(&snap, v)?;
                        page.accept(key, item)
                    },
                )?;
            }
            ResolvedIndex::Lsi(lsi) => {
                enforce_split_range_snapshot(&snap, req.table_id, &prepared.parsed.pk)?;
                let lsi_id = keys::deterministic_index_id(&lsi.name);
                let prefix = keys::lsi_pk_prefix(req.table_id, lsi_id, &prepared.parsed.pk)?;
                let (range_start, range_end) = lsi_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
                let start_after = lsi_query_start_after(
                    &prefix,
                    lsi,
                    &prepared.parsed.pk,
                    req.exclusive_start_key.as_ref(),
                    req.scan_index_forward,
                )?;
                view.scan_merged_range(
                    &snap,
                    &range_start,
                    range_end.as_deref(),
                    start_after.as_deref(),
                    req.scan_index_forward,
                    |k, v| {
                        if !page.has_budget() {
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
                                let r_key = keys::row_key(prepared.schema.id, &base_key)?;
                                match view.get_key(&snap, &r_key)? {
                                    Some(raw) => view.decode_row(&snap, &raw)?,
                                    None => return Ok(true),
                                }
                            }
                        };
                        page.accept(
                            TableKey {
                                pk: row_pk,
                                sk: Some(lsi_sk),
                            },
                            item,
                        )
                    },
                )?;
            }
            ResolvedIndex::Gsi(gsi) => {
                let gsi_id = keys::deterministic_index_id(&gsi.name);
                let prefix = keys::gsi_pk_prefix(req.table_id, gsi_id, &prepared.parsed.pk)?;
                let (range_start, range_end) = gsi_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
                let start_after = gsi_query_start_after(
                    &prefix,
                    gsi,
                    &prepared.parsed.pk,
                    req.exclusive_start_key.as_ref(),
                    req.scan_index_forward,
                )?;
                view.scan_merged_range(
                    &snap,
                    &range_start,
                    range_end.as_deref(),
                    start_after.as_deref(),
                    req.scan_index_forward,
                    |k, v| {
                        if !page.has_budget() {
                            return Ok(false);
                        }
                        let (gsi_pk, gsi_sk, base_key) =
                            keys::decode_gsi_key(req.table_id, gsi_id, k)?;
                        let item = match decode_lsi_value(v)? {
                            Some(it) => it,
                            None => {
                                let r_key = keys::row_key(prepared.schema.id, &base_key)?;
                                match view.get_key(&snap, &r_key)? {
                                    Some(raw) => {
                                        let full = view.decode_row(&snap, &raw)?;
                                        project_gsi_item(&full, &prepared.schema, gsi).into_owned()
                                    }
                                    None => return Ok(true),
                                }
                            }
                        };
                        page.accept(
                            TableKey {
                                pk: gsi_pk,
                                sk: gsi_sk,
                            },
                            item,
                        )
                    },
                )?;
            }
        }
        self.record_read(req.table_id);
        Ok(page.into_query_resp())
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
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let prepared = self.prepare_scan(req)?;

        let snap = self.store.snapshot()?;
        let view = View::open(&snap, sel)?;
        let row_pfx = keys::row_prefix(req.table_id)?;
        let row_end = keys::prefix_end(&row_pfx);
        let mut page =
            PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

        view.scan_merged_range(
            &snap,
            &row_pfx,
            row_end.as_deref(),
            prepared.start_after.as_deref(),
            true,
            |k, v| {
                if req.total_segments > 1 {
                    let pk_ord = parse_pk_ord_from_row_key(req.table_id, k)?;
                    if pk_segment(pk_ord, req.total_segments) != req.segment {
                        return Ok(true);
                    }
                }
                if !page.has_budget() {
                    return Ok(false);
                }
                let key = keys::decode_row_key(req.table_id, k)?;
                let item = view.decode_row(&snap, v)?;
                page.accept(key, item)
            },
        )?;

        self.record_read(req.table_id);
        Ok(page.into_scan_resp())
    }
}
