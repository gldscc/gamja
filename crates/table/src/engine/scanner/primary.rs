#![forbid(unsafe_code)]
//! Primary-key `Query` and segmented base-table `Scan` execution over a volume snapshot.

use super::{PageCollector, PreparedQuery, PreparedScan, pk_segment, primary_sk_bounds};
use crate::{
    engine::{
        codec::{
            decode_row_from_snapshot_with_limit, parse_pk_ord_from_row_key, row_is_expired,
            stored_row_logical_bytes,
        },
        projection::validate_key_against_schema,
        store_io::scan_snapshot_range,
    },
    expr::{CompiledProjection, PathSegment},
    keys,
};
use contracts::table::{
    AttributeType, Item, KeyScalar, KeySchema, QueryReq, QueryResp, ScanReq, ScanResp, TableId,
    TableKey, codec::frame_cap_for_item_limit,
};
use model::{Error, Result};
use volume::Snapshot;

#[cfg(test)]
mod tests;

/// Physical number keys preserve order but lose the original decimal spelling.
#[derive(Default)]
struct KeyProjection<'a> {
    partition: Option<&'a str>,
    sort: Option<&'a str>,
}

impl<'a> KeyProjection<'a> {
    fn plan(schema: &'a KeySchema, projection: &CompiledProjection) -> Option<Self> {
        let mut plan = Self::default();
        let pk = &schema.partition_key;
        for path in projection.paths() {
            let [PathSegment::Attr(name)] = path.0.as_slice() else {
                return None;
            };
            if *name == pk.name && pk.kind != AttributeType::Number {
                plan.partition = Some(&pk.name);
            } else if let Some(sk) = &schema.sort_key
                && *name == sk.name
                && sk.kind != AttributeType::Number
            {
                plan.sort = Some(&sk.name);
            } else {
                return None;
            }
        }
        Some(plan)
    }

    fn materialize(
        &self,
        schema: &KeySchema,
        key: &TableKey,
        raw: &[u8],
        limit: usize,
    ) -> Result<Item> {
        validate_key_against_schema(key, schema)?;
        // Check the tag, pointer structure and declared size without fetching extents.
        let bytes = stored_row_logical_bytes(raw)?;
        use crate::engine::codec::{ROW_TAG_SLAB, ROW_TAG_SLAB_MULTI};
        use contracts::table::codec::TABLE_WIRE_MAGIC;
        if bytes <= TABLE_WIRE_MAGIC.len() || bytes > frame_cap_for_item_limit(limit) {
            return Err(Error::corruption("invalid table wire frame size"));
        }
        if let Some((&tag, body)) = raw.split_first()
            && !matches!(tag, ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI)
            && !body.starts_with(TABLE_WIRE_MAGIC)
        {
            return Err(Error::corruption("invalid table wire magic"));
        }
        let mut item = Item::new();
        if let Some(name) = self.partition {
            item.insert(name.into(), key.pk.to_attribute_value());
        }
        if let (Some(name), Some(sk)) = (self.sort, &key.sk) {
            item.insert(name.into(), sk.to_attribute_value());
        }
        Ok(item)
    }
}

fn primary_page<'a>(
    snap: &'a Snapshot,
    slab: &'a dyn contracts::slab::SlabPort,
    limit: usize,
    table: &'a contracts::table::TableSchema,
    filter: Option<&'a crate::expr::CompiledFilter<'a>>,
    projection: Option<&'a CompiledProjection>,
) -> (
    PageCollector<'a>,
    impl Fn(&TableKey, &[u8]) -> Result<Item> + 'a,
) {
    let schema = &table.key_schema;
    let max_item_bytes = table.max_item_bytes();
    let keys = projection
        .filter(|_| filter.is_none())
        .and_then(|p| KeyProjection::plan(schema, p));
    let page = PageCollector::new(limit, filter, projection.filter(|_| keys.is_none()));
    let read = move |key: &TableKey, raw: &[u8]| {
        if let Some(plan) = &keys {
            return plan.materialize(schema, key, raw, max_item_bytes);
        }
        let item = decode_row_from_snapshot_with_limit(snap, slab, raw, max_item_bytes)?;
        #[cfg(test)]
        tests::record_decode(raw);
        Ok(item)
    };
    (page, read)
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
    if !k.pk.eq_canonical(pk)? {
        return Err(Error::InvalidArgument(
            "exclusive_start_key partition key mismatches KeyCondition".into(),
        ));
    }
    Ok(Some(keys::row_key(table_id, k)?))
}

pub(super) fn execute_primary_query(
    snap: &Snapshot,
    slab: &dyn contracts::slab::SlabPort,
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
    let (mut page, read) = primary_page(
        snap,
        slab,
        req.limit,
        &prepared.schema,
        prepared.filter.as_ref(),
        prepared.proj.as_ref(),
    );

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
            if row_is_expired(v) {
                return Ok(true);
            }
            let key = keys::decode_row_key(req.table_id, k)?;
            let item = read(&key, v)?;
            page.accept(key, item)?;
            Ok(true)
        },
    )?;

    Ok(page.into_query_resp())
}

pub(super) fn execute_base_scan(
    snap: &Snapshot,
    slab: &dyn contracts::slab::SlabPort,
    req: &ScanReq,
    prepared: &PreparedScan<'_>,
) -> Result<ScanResp> {
    let row_pfx = keys::row_prefix(req.table_id)?;
    let row_end = keys::prefix_end(&row_pfx);
    let (mut page, read) = primary_page(
        snap,
        slab,
        req.limit,
        &prepared.schema,
        prepared.filter.as_ref(),
        prepared.proj.as_ref(),
    );

    scan_snapshot_range(
        snap,
        &row_pfx,
        row_end.as_deref(),
        prepared.start_after.as_deref(),
        true,
        |k, v| {
            if row_is_expired(v) {
                return Ok(true);
            }
            if req.total_segments > 1 {
                let pk_ord = parse_pk_ord_from_row_key(req.table_id, k)?;
                if pk_segment(pk_ord, req.total_segments) != req.segment {
                    return Ok(true);
                }
            }
            let key = keys::decode_row_key(req.table_id, k)?;
            let item = read(&key, v)?;
            page.accept(key, item)?;
            Ok(!page.is_full())
        },
    )?;

    Ok(page.into_scan_resp())
}
