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
    expr::{CompiledFilter, CompiledKeyCondition, CompiledProjection, SortKeyCondition},
    keys,
};
use contracts::table::{
    Item, KeySchema, QueryReq, QueryResp, ScanReq, ScanResp, TableKey, TableSchema,
};
use model::{Error, Result};
use std::collections::BTreeMap;
use volume::Snapshot;

const MAX_FILTER_SCAN_FACTOR: usize = 32;

impl TableEngine {
    pub(crate) fn query_impl(&self, req: &QueryReq) -> Result<QueryResp> {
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
            None => schema.key_schema.clone(),
            Some(lsi) => KeySchema {
                partition_key: schema.key_schema.partition_key.clone(),
                sort_key: Some(lsi.sort_key.clone()),
            },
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
        enforce_split_range_snapshot(&snap, req.table_id, &parsed.pk)?;
        let resp = match lsi_spec {
            None => execute_primary_query(
                &snap,
                req,
                &schema,
                &parsed.pk,
                parsed.sk.as_ref(),
                filter.as_ref(),
                proj.as_ref(),
            )?,
            Some(lsi) => execute_lsi_query(
                &snap,
                req,
                &schema,
                lsi,
                &parsed.pk,
                parsed.sk.as_ref(),
                filter.as_ref(),
                proj.as_ref(),
            )?,
        };
        self.record_read(req.table_id);
        Ok(resp)
    }

    pub(crate) fn scan_impl(&self, req: &ScanReq) -> Result<ScanResp> {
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
        let row_pfx = keys::row_prefix(req.table_id)?;
        let row_end = keys::prefix_end(&row_pfx);

        let mut items: Vec<Item> = Vec::with_capacity(req.limit.min(128));
        let mut scanned_count = 0usize;
        let mut last_key: Option<TableKey> = None;
        let mut has_more = false;
        let eval_cap = req
            .limit
            .saturating_mul(MAX_FILTER_SCAN_FACTOR)
            .max(req.limit);

        scan_snapshot_range(
            &snap,
            &row_pfx,
            row_end.as_deref(),
            start_after.as_deref(),
            true,
            |k, v| {
                if req.total_segments > 1 {
                    let pk_ord = parse_pk_ord_from_row_key(req.table_id, k)?;
                    if pk_segment(pk_ord, req.total_segments) != req.segment {
                        return Ok(true);
                    }
                }
                if items.len() >= req.limit || scanned_count >= eval_cap {
                    has_more = true;
                    return Ok(false);
                }
                let key = keys::decode_row_key(req.table_id, k)?;
                let item = decode_row_from_snapshot(&snap, v)?;
                scanned_count += 1;
                last_key = Some(key);
                if let Some(f) = &filter
                    && !f.eval(&item)?
                {
                    return Ok(true);
                }
                let projected = match &proj {
                    Some(p) => p.apply(&item)?,
                    None => item,
                };
                items.push(projected);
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

#[allow(clippy::too_many_arguments)]
fn execute_primary_query(
    snap: &Snapshot,
    req: &QueryReq,
    schema: &TableSchema,
    pk: &contracts::table::KeyScalar,
    sk_cond: Option<&SortKeyCondition>,
    filter: Option<&CompiledFilter<'_>>,
    proj: Option<&CompiledProjection>,
) -> Result<QueryResp> {
    let prefix = keys::row_pk_prefix(req.table_id, pk)?;
    let (range_start, range_end) = primary_sk_bounds(&prefix, sk_cond)?;
    let start_after = match &req.exclusive_start_key {
        Some(k) => {
            validate_key_against_schema(k, &schema.key_schema)?;
            if &k.pk != pk {
                return Err(Error::InvalidArgument(
                    "exclusive_start_key partition key mismatches KeyCondition",
                ));
            }
            Some(keys::row_key(req.table_id, k)?)
        }
        None => None,
    };

    let mut items = Vec::with_capacity(req.limit.min(128));
    let mut scanned_count = 0usize;
    let mut last_key: Option<TableKey> = None;
    let mut has_more = false;
    let eval_cap = req
        .limit
        .saturating_mul(MAX_FILTER_SCAN_FACTOR)
        .max(req.limit);

    scan_snapshot_range(
        snap,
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
            let item = decode_row_from_snapshot(snap, v)?;
            scanned_count += 1;
            last_key = Some(key);
            if let Some(f) = filter
                && !f.eval(&item)?
            {
                return Ok(true);
            }
            let projected = match proj {
                Some(p) => p.apply(&item)?,
                None => item,
            };
            items.push(projected);
            Ok(true)
        },
    )?;

    Ok(QueryResp {
        items,
        last_evaluated_key: if has_more { last_key } else { None },
        scanned_count,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_lsi_query(
    snap: &Snapshot,
    req: &QueryReq,
    schema: &TableSchema,
    lsi: &contracts::table::LocalSecondaryIndex,
    pk: &contracts::table::KeyScalar,
    sk_cond: Option<&SortKeyCondition>,
    filter: Option<&CompiledFilter<'_>>,
    proj: Option<&CompiledProjection>,
) -> Result<QueryResp> {
    let lsi_id = keys::deterministic_index_id(&lsi.name);
    let prefix = keys::lsi_pk_prefix(req.table_id, lsi_id, pk)?;
    let (range_start, range_end) = lsi_sk_bounds(&prefix, sk_cond)?;

    let start_after = match &req.exclusive_start_key {
        Some(k) => {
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
            let mut key_prefix = prefix.clone();
            key_prefix.extend_from_slice(&lsi_sk.encode_order_key()?);
            key_prefix.push(b'/');
            if req.scan_index_forward {
                keys::prefix_end(&key_prefix).map(|end| {
                    // Step back 1 byte so exclusive scan starts at `end` or after `key_prefix`.
                    // Wait: `scan_snapshot_range` takes `after_exclusive` — passing `end` skips
                    // `end` itself if a key equals `end`; since `lsi_key` has `key_prefix + base_sk`,
                    // no key equals `key_prefix`, and `lsi_key` < `end`. Using `end` as `after_exclusive`
                    // when `forward == true`? Wait: if we subtract 1 or use `key_prefix`?
                    // Actually, all keys with `lsi_sk` start with `key_prefix` and are `< end`.
                    // So `end` is >= all keys with `lsi_sk` and <= all keys with `> lsi_sk`!
                    // Wait: if `end` happens to equal the next `lsi_sk`'s first byte? No, `lsi_sk`
                    // is followed by `b'/'` (0x2F), and `key_prefix` ends with `b'/'`, so `end` ends
                    // with `0x30` ('0'), while the next `lsi_sk` starts with `0x10`/`0x20`/`0x30` (same len or prefix).
                    // Even safer: append `[0xFF; 8]` to `key_prefix` as `after_exclusive` for forward!
                    let mut hi = key_prefix.clone();
                    hi.extend_from_slice(&[0xFF; 8]);
                    let _ = end;
                    hi
                })
            } else {
                Some(key_prefix)
            }
        }
        None => None,
    };

    let mut items = Vec::with_capacity(req.limit.min(128));
    let mut scanned_count = 0usize;
    let mut last_key: Option<TableKey> = None;
    let mut has_more = false;
    let eval_cap = req
        .limit
        .saturating_mul(MAX_FILTER_SCAN_FACTOR)
        .max(req.limit);

    scan_snapshot_range(
        snap,
        &range_start,
        range_end.as_deref(),
        start_after.as_deref(),
        req.scan_index_forward,
        |k, v| {
            if items.len() >= req.limit || scanned_count >= eval_cap {
                has_more = true;
                return Ok(false);
            }
            let (row_pk, lsi_sk, base_sk) = keys::decode_lsi_key(req.table_id, lsi_id, k)?;
            let base_key = TableKey {
                pk: row_pk.clone(),
                sk: Some(base_sk),
            };
            let Some(item) = resolve_lsi_item_from_snap(snap, schema.id, &base_key, v)? else {
                return Ok(true);
            };
            scanned_count += 1;
            last_key = Some(TableKey {
                pk: row_pk,
                sk: Some(lsi_sk),
            });
            if let Some(f) = filter
                && !f.eval(&item)?
            {
                return Ok(true);
            }
            let projected = match proj {
                Some(p) => p.apply(&item)?,
                None => item,
            };
            items.push(projected);
            Ok(true)
        },
    )?;

    Ok(QueryResp {
        items,
        last_evaluated_key: if has_more { last_key } else { None },
        scanned_count,
    })
}

fn primary_sk_bounds(
    prefix: &[u8],
    sk_cond: Option<&SortKeyCondition>,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let full_end = keys::prefix_end(prefix);
    let Some(cond) = sk_cond else {
        return Ok((prefix.to_vec(), full_end));
    };
    let join = |sk: &contracts::table::KeyScalar| -> Result<Vec<u8>> {
        let mut out = prefix.to_vec();
        out.extend_from_slice(&sk.encode_order_key()?);
        Ok(out)
    };
    match cond {
        SortKeyCondition::Eq(v) => {
            let s = join(v)?;
            let e = keys::prefix_end(&s);
            Ok((s, e))
        }
        SortKeyCondition::Lt(v) => Ok((prefix.to_vec(), Some(join(v)?))),
        SortKeyCondition::Le(v) => Ok((prefix.to_vec(), keys::prefix_end(&join(v)?))),
        SortKeyCondition::Gt(v) => {
            let s = keys::prefix_end(&join(v)?)
                .ok_or(Error::InvalidArgument("sort key Gt bound overflow"))?;
            Ok((s, full_end))
        }
        SortKeyCondition::Ge(v) => Ok((join(v)?, full_end)),
        SortKeyCondition::Between { low, high } => {
            let s = join(low)?;
            let e = keys::prefix_end(&join(high)?);
            Ok((s, e))
        }
        SortKeyCondition::BeginsWith(pfx) => {
            let mut s = prefix.to_vec();
            s.extend_from_slice(&keys::encode_scalar_prefix(pfx)?);
            let e = keys::prefix_end(&s);
            Ok((s, e))
        }
    }
}

fn lsi_sk_bounds(
    prefix: &[u8],
    sk_cond: Option<&SortKeyCondition>,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let full_end = keys::prefix_end(prefix);
    let Some(cond) = sk_cond else {
        return Ok((prefix.to_vec(), full_end));
    };
    let join_slash = |sk: &contracts::table::KeyScalar| -> Result<Vec<u8>> {
        let mut out = prefix.to_vec();
        out.extend_from_slice(&sk.encode_order_key()?);
        out.push(b'/');
        Ok(out)
    };
    match cond {
        SortKeyCondition::Eq(v) => {
            let s = join_slash(v)?;
            let e = keys::prefix_end(&s);
            Ok((s, e))
        }
        SortKeyCondition::Lt(v) => Ok((prefix.to_vec(), Some(join_slash(v)?))),
        SortKeyCondition::Le(v) => Ok((prefix.to_vec(), keys::prefix_end(&join_slash(v)?))),
        SortKeyCondition::Gt(v) => {
            let s = keys::prefix_end(&join_slash(v)?)
                .ok_or(Error::InvalidArgument("LSI sort key Gt bound overflow"))?;
            Ok((s, full_end))
        }
        SortKeyCondition::Ge(v) => Ok((join_slash(v)?, full_end)),
        SortKeyCondition::Between { low, high } => {
            let s = join_slash(low)?;
            let e = keys::prefix_end(&join_slash(high)?);
            Ok((s, e))
        }
        SortKeyCondition::BeginsWith(pfx) => {
            let mut s = prefix.to_vec();
            s.extend_from_slice(&keys::encode_scalar_prefix(pfx)?);
            let e = keys::prefix_end(&s);
            Ok((s, e))
        }
    }
}

fn pk_segment(pk_ord: &[u8], total_segments: u32) -> u32 {
    let digest = blake3::hash(pk_ord);
    let bytes = digest.as_bytes();
    let val = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    val % total_segments
}
