//! Composable bounded cursor scanner for Primary `Query`, `LSI` `Query`, and segmented `Scan`.

use crate::{
    engine::{
        TableEngine,
        codec::{decode_row_from_snapshot, parse_pk_ord_from_row_key},
        projection::{
            enforce_split_range_snapshot, resolve_lsi_item_from_snap, validate_key_against_schema,
        },
        store_io::scan_snapshot_range,
    },
    expr::{
        CompiledFilter, CompiledKeyCondition, CompiledProjection, ParsedKeyCondition,
        SortKeyCondition,
    },
    keys,
};
use contracts::table::{
    FilterExpr, Item, KeyScalar, KeySchema, LocalSecondaryIndex, QueryReq, QueryResp, ScanReq,
    ScanResp, TableId, TableKey, TableSchema,
};
use model::{Error, Result};
use std::{borrow::Cow, collections::BTreeMap, sync::Arc};
use volume::Snapshot;

pub(crate) const MAX_FILTER_SCAN_FACTOR: usize = 32;

/// Validated, compiled `Query` plan shared by base and branch query execution paths.
pub(crate) struct PreparedQuery<'a> {
    pub schema: Arc<TableSchema>,
    lsi_idx: Option<usize>,
    pub parsed: ParsedKeyCondition,
    pub filter: Option<CompiledFilter<'a>>,
    pub proj: Option<CompiledProjection>,
}

impl PreparedQuery<'_> {
    pub(crate) fn lsi(&self) -> Option<&LocalSecondaryIndex> {
        self.lsi_idx.map(|idx| &self.schema.lsis[idx])
    }
}

/// Validated, compiled `Scan` plan shared by base and branch scan execution paths.
pub(crate) struct PreparedScan<'a> {
    pub filter: Option<CompiledFilter<'a>>,
    pub proj: Option<CompiledProjection>,
    pub start_after: Option<Vec<u8>>,
}

/// Bounded page accumulator handling `limit`, filter evaluation cap, `FilterExpr`, and projection.
pub(crate) struct PageCollector<'a> {
    limit: usize,
    eval_cap: usize,
    filter: Option<&'a CompiledFilter<'a>>,
    proj: Option<&'a CompiledProjection>,
    items: Vec<Item>,
    scanned_count: usize,
    last_key: Option<TableKey>,
    has_more: bool,
}

impl<'a> PageCollector<'a> {
    pub(crate) fn new(
        limit: usize,
        filter: Option<&'a CompiledFilter<'a>>,
        proj: Option<&'a CompiledProjection>,
    ) -> Self {
        let eval_cap = limit.saturating_mul(MAX_FILTER_SCAN_FACTOR).max(limit);
        Self {
            limit,
            eval_cap,
            filter,
            proj,
            items: Vec::with_capacity(limit.min(128)),
            scanned_count: 0,
            last_key: None,
            has_more: false,
        }
    }

    #[inline]
    pub(crate) fn has_budget(&mut self) -> bool {
        if self.items.len() >= self.limit || self.scanned_count >= self.eval_cap {
            self.has_more = true;
            return false;
        }
        true
    }

    pub(crate) fn accept(&mut self, key: TableKey, item: Item) -> Result<bool> {
        self.scanned_count += 1;
        self.last_key = Some(key);
        if let Some(f) = self.filter
            && !f.eval(&item)?
        {
            return Ok(true);
        }
        let projected = match self.proj {
            Some(p) => p.apply(&item)?,
            None => item,
        };
        self.items.push(projected);
        Ok(true)
    }

    pub(crate) fn into_query_resp(self) -> QueryResp {
        QueryResp {
            items: self.items,
            last_evaluated_key: if self.has_more { self.last_key } else { None },
            scanned_count: self.scanned_count,
        }
    }

    pub(crate) fn into_scan_resp(self) -> ScanResp {
        ScanResp {
            items: self.items,
            last_evaluated_key: if self.has_more { self.last_key } else { None },
            scanned_count: self.scanned_count,
        }
    }
}

fn compile_filter_and_projection<'a>(
    filter: Option<&'a FilterExpr>,
    projection_expr: Option<&str>,
) -> Result<(Option<CompiledFilter<'a>>, Option<CompiledProjection>)> {
    let compiled_filter = filter.map(CompiledFilter::compile).transpose()?;
    let empty_names = BTreeMap::new();
    let proj_names = filter.map_or(&empty_names, |f| &f.expr_attr_names);
    let compiled_proj = projection_expr
        .map(|p| CompiledProjection::compile(p, proj_names))
        .transpose()?;
    Ok((compiled_filter, compiled_proj))
}

pub(crate) fn primary_query_start_after(
    table_id: TableId,
    key_schema: &KeySchema,
    pk: &KeyScalar,
    exclusive_start_key: Option<&TableKey>,
) -> Result<Option<Vec<u8>>> {
    let Some(k) = exclusive_start_key else {
        return Ok(None);
    };
    validate_key_against_schema(k, key_schema)?;
    if &k.pk != pk {
        return Err(Error::InvalidArgument(
            "exclusive_start_key partition key mismatches KeyCondition",
        ));
    }
    Ok(Some(keys::row_key(table_id, k)?))
}

pub(crate) fn lsi_query_start_after(
    prefix: &[u8],
    lsi: &LocalSecondaryIndex,
    pk: &KeyScalar,
    exclusive_start_key: Option<&TableKey>,
    scan_index_forward: bool,
) -> Result<Option<Vec<u8>>> {
    let Some(k) = exclusive_start_key else {
        return Ok(None);
    };
    if &k.pk != pk {
        return Err(Error::InvalidArgument(
            "exclusive_start_key partition key mismatches KeyCondition",
        ));
    }
    let lsi_sk = k.sk.as_ref().ok_or(Error::InvalidArgument(
        "exclusive_start_key on LSI query must include sort key",
    ))?;
    if lsi_sk.kind() != lsi.sort_key.kind {
        return Err(Error::InvalidArgument(
            "exclusive_start_key sort key type mismatches LSI sort key",
        ));
    }
    let mut key_prefix = prefix.to_vec();
    key_prefix.extend_from_slice(&lsi_sk.encode_order_key()?);
    key_prefix.push(b'/');
    if scan_index_forward {
        Ok(keys::prefix_end(&key_prefix).map(|_| {
            key_prefix.extend_from_slice(&[0xFF; 8]);
            key_prefix
        }))
    } else {
        Ok(Some(key_prefix))
    }
}

impl TableEngine {
    pub(crate) fn prepare_query<'a>(&self, req: &'a QueryReq) -> Result<PreparedQuery<'a>> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        let lsi_idx = match &req.index_name {
            None => None,
            Some(name) => Some(
                schema
                    .lsis
                    .iter()
                    .position(|l| &l.name == name)
                    .ok_or(Error::InvalidArgument("local secondary index not found"))?,
            ),
        };
        let target_key_schema = match lsi_idx {
            None => Cow::Borrowed(&schema.key_schema),
            Some(idx) => Cow::Owned(KeySchema {
                partition_key: schema.key_schema.partition_key.clone(),
                sort_key: Some(schema.lsis[idx].sort_key.clone()),
            }),
        };
        let parsed = CompiledKeyCondition::compile(&req.key_condition, &target_key_schema)?;
        if req.consistent_read {
            let pk_ord = parsed.pk.encode_order_key()?;
            self.bridge.read_fence(req.table_id, Some(&pk_ord))?;
        }
        let (filter, proj) =
            compile_filter_and_projection(req.filter.as_ref(), req.projection_expr.as_deref())?;
        Ok(PreparedQuery {
            schema,
            lsi_idx,
            parsed,
            filter,
            proj,
        })
    }

    pub(crate) fn prepare_scan<'a>(&self, req: &'a ScanReq) -> Result<PreparedScan<'a>> {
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
        let (filter, proj) =
            compile_filter_and_projection(req.filter.as_ref(), req.projection_expr.as_deref())?;
        let start_after = match &req.exclusive_start_key {
            Some(k) => {
                validate_key_against_schema(k, &schema.key_schema)?;
                Some(keys::row_key(req.table_id, k)?)
            }
            None => None,
        };
        Ok(PreparedScan {
            filter,
            proj,
            start_after,
        })
    }

    pub(crate) fn query_impl(&self, req: &QueryReq) -> Result<QueryResp> {
        let prepared = self.prepare_query(req)?;
        let snap = self.store.snapshot()?;
        enforce_split_range_snapshot(&snap, req.table_id, &prepared.parsed.pk)?;
        let resp = match prepared.lsi() {
            None => execute_primary_query(&snap, req, &prepared)?,
            Some(lsi) => execute_lsi_query(&snap, req, &prepared, lsi)?,
        };
        self.record_read(req.table_id);
        Ok(resp)
    }

    pub(crate) fn scan_impl(&self, req: &ScanReq) -> Result<ScanResp> {
        let prepared = self.prepare_scan(req)?;
        let snap = self.store.snapshot()?;
        let row_pfx = keys::row_prefix(req.table_id)?;
        let row_end = keys::prefix_end(&row_pfx);
        let mut page =
            PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

        scan_snapshot_range(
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
                let item = decode_row_from_snapshot(&snap, v)?;
                page.accept(key, item)
            },
        )?;

        self.record_read(req.table_id);
        Ok(page.into_scan_resp())
    }
}

fn execute_primary_query(
    snap: &Snapshot,
    req: &QueryReq,
    prepared: &PreparedQuery<'_>,
) -> Result<QueryResp> {
    let prefix = keys::row_pk_prefix(req.table_id, &prepared.parsed.pk)?;
    let (range_start, range_end) = primary_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
    let start_after = primary_query_start_after(
        req.table_id,
        &prepared.schema.key_schema,
        &prepared.parsed.pk,
        req.exclusive_start_key.as_ref(),
    )?;
    let mut page = PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

    scan_snapshot_range(
        snap,
        &range_start,
        range_end.as_deref(),
        start_after.as_deref(),
        req.scan_index_forward,
        |k, v| {
            if !page.has_budget() {
                return Ok(false);
            }
            let key = keys::decode_row_key(req.table_id, k)?;
            let item = decode_row_from_snapshot(snap, v)?;
            page.accept(key, item)
        },
    )?;

    Ok(page.into_query_resp())
}

fn execute_lsi_query(
    snap: &Snapshot,
    req: &QueryReq,
    prepared: &PreparedQuery<'_>,
    lsi: &LocalSecondaryIndex,
) -> Result<QueryResp> {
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
    let mut page = PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

    scan_snapshot_range(
        snap,
        &range_start,
        range_end.as_deref(),
        start_after.as_deref(),
        req.scan_index_forward,
        |k, v| {
            if !page.has_budget() {
                return Ok(false);
            }
            let (row_pk, lsi_sk, base_sk) = keys::decode_lsi_key(req.table_id, lsi_id, k)?;
            let base_key = TableKey {
                pk: row_pk.clone(),
                sk: Some(base_sk),
            };
            let Some(item) = resolve_lsi_item_from_snap(snap, prepared.schema.id, &base_key, v)?
            else {
                return Ok(true);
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

    Ok(page.into_query_resp())
}

pub(crate) type KeyRangeBounds<'a> = (Cow<'a, [u8]>, Option<Vec<u8>>);

fn sk_bounds_inner<'a>(
    prefix: &'a [u8],
    sk_cond: Option<&SortKeyCondition>,
    trailing_slash: bool,
    gt_overflow_msg: &'static str,
) -> Result<KeyRangeBounds<'a>> {
    let full_end = keys::prefix_end(prefix);
    let Some(cond) = sk_cond else {
        return Ok((Cow::Borrowed(prefix), full_end));
    };
    let join = |sk: &KeyScalar| -> Result<Vec<u8>> {
        let encoded = sk.encode_order_key()?;
        let mut out =
            Vec::with_capacity(prefix.len() + encoded.len() + usize::from(trailing_slash));
        out.extend_from_slice(prefix);
        out.extend_from_slice(&encoded);
        if trailing_slash {
            out.push(b'/');
        }
        Ok(out)
    };
    match cond {
        SortKeyCondition::Eq(v) => {
            let s = join(v)?;
            let e = keys::prefix_end(&s);
            Ok((Cow::Owned(s), e))
        }
        SortKeyCondition::Lt(v) => Ok((Cow::Borrowed(prefix), Some(join(v)?))),
        SortKeyCondition::Le(v) => Ok((Cow::Borrowed(prefix), keys::prefix_end(&join(v)?))),
        SortKeyCondition::Gt(v) => {
            let s = keys::prefix_end(&join(v)?).ok_or(Error::InvalidArgument(gt_overflow_msg))?;
            Ok((Cow::Owned(s), full_end))
        }
        SortKeyCondition::Ge(v) => Ok((Cow::Owned(join(v)?), full_end)),
        SortKeyCondition::Between { low, high } => {
            let s = join(low)?;
            let e = keys::prefix_end(&join(high)?);
            Ok((Cow::Owned(s), e))
        }
        SortKeyCondition::BeginsWith(pfx) => {
            let encoded = keys::encode_scalar_prefix(pfx)?;
            let mut s = Vec::with_capacity(prefix.len() + encoded.len());
            s.extend_from_slice(prefix);
            s.extend_from_slice(&encoded);
            let e = keys::prefix_end(&s);
            Ok((Cow::Owned(s), e))
        }
    }
}

pub(crate) fn primary_sk_bounds<'a>(
    prefix: &'a [u8],
    sk_cond: Option<&SortKeyCondition>,
) -> Result<KeyRangeBounds<'a>> {
    sk_bounds_inner(prefix, sk_cond, false, "sort key Gt bound overflow")
}

pub(crate) fn lsi_sk_bounds<'a>(
    prefix: &'a [u8],
    sk_cond: Option<&SortKeyCondition>,
) -> Result<KeyRangeBounds<'a>> {
    sk_bounds_inner(prefix, sk_cond, true, "LSI sort key Gt bound overflow")
}

pub(crate) fn pk_segment(pk_ord: &[u8], total_segments: u32) -> u32 {
    let digest = blake3::hash(pk_ord);
    let bytes = digest.as_bytes();
    let val = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    val % total_segments
}
