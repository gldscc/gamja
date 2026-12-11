//! Demand-gated `/cdc/` emission policy and decoupled consumer watermark metadata.

use crate::{
    engine::{
        codec::encode_cdc_for_write_tx_with_limit, projection::ItemTransition,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{CdcEventKind, TableId, TableSchema, TableStreamRecord};
use model::{Error, Result};
use volume::Snapshot;

/// Mandatory GSI consumer's persistent cursor in the per-consumer CDC cursor keyspace.
pub(crate) const GSI_CURSOR_META: &[u8] = b"cdc_cursor/gsi-applier";
/// Default time-based CDC retention window.
pub const CDC_STREAM_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

/// Controls whether [`crate::engine::projection::apply_item_transition`] may emit a `/cdc/` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdcEmission {
    /// Gate `/cdc/` emission on active consumer demand:
    /// Asynchronous GSI/vector upkeep or metadata-enabled external streams.
    DemandGated,
    /// Unconditionally suppress `/cdc/` emission (internal partition split import/purge).
    Suppress,
}

/// Returns `true` when `schema` requires asynchronous `GsiApplier` projection (user tables with GSIs).
///
/// Platform-managed tables materialize GSIs synchronously in the write transaction and never
/// emit `/cdc/` records for GSI maintenance.
#[inline]
pub const fn has_async_gsi(schema: &TableSchema) -> bool {
    !schema.is_platform_managed() && !schema.gsis.is_empty()
}

/// Canonical SSOT predicate deciding whether a table mutation emits a `/cdc/` outbox record.
#[inline]
pub fn should_emit_cdc(schema: &TableSchema) -> bool {
    has_async_gsi(schema)
        || !schema.vector_indexes.is_empty()
        || !schema.sparse_indexes.is_empty()
        || !schema.payload_indexes.is_empty()
        || !schema.multi_vector_indexes.is_empty()
        || schema.stream_enabled()
}

/// Retention uses the configured wall-clock window; a clock moving backwards cannot expire data.
pub const fn is_cdc_stream_expired(
    record_timestamp_ms: u64,
    now_ms: u64,
    retention_ms: u64,
) -> bool {
    now_ms.saturating_sub(record_timestamp_ms) >= retention_ms
}

pub(crate) fn decode_u64_be_meta(raw: Option<&[u8]>, msg: &'static str) -> Result<u64> {
    match raw {
        None => Ok(0),
        Some(b) if b.len() == 8 => model::binary::read_u64_be(b),
        Some(_) => Err(Error::corruption(msg)),
    }
}

pub(crate) fn read_u64_meta_snap(
    snap: &Snapshot,
    table_id: TableId,
    meta_name: &[u8],
    msg: &'static str,
) -> Result<u64> {
    let key = keys::meta_key(table_id, meta_name)?;
    Ok(snap
        .get_with(&key, |raw| decode_u64_be_meta(Some(raw), msg))?
        .unwrap_or(0))
}

pub(crate) fn read_u64_meta_tx(
    tx: &TableWriteTx,
    table_id: TableId,
    meta_name: &[u8],
    msg: &'static str,
) -> Result<u64> {
    let key = keys::meta_key(table_id, meta_name)?;
    Ok(tx
        .with_value(&key, |raw| decode_u64_be_meta(Some(raw), msg))?
        .unwrap_or(0))
}

/// Appends one ordered `/cdc/<seq>` record if `transition.cdc` permits and table demand is active.
/// Returns `Ok(true)` iff a `/cdc/` record was staged.
pub(crate) fn maybe_emit_cdc_tx(
    tx: &mut TableWriteTx,
    transition: &ItemTransition<'_>,
) -> Result<bool> {
    if transition.cdc == CdcEmission::Suppress {
        return Ok(false);
    }
    let schema = transition.schema;
    let table_id = schema.id;
    if !should_emit_cdc(schema) {
        return Ok(false);
    }
    let kind = match (transition.old_item, transition.new_item) {
        (None, Some(_)) => CdcEventKind::Insert,
        (Some(_), Some(_)) => CdcEventKind::Modify,
        (Some(_), None) => CdcEventKind::Remove,
        (None, None) => return Ok(false),
    };
    let seq_key = keys::meta_key(table_id, b"cdc_seq")?;
    let cur_seq = read_u64_meta_tx(tx, table_id, b"cdc_seq", "invalid cdc_seq metadata length")?;
    let next_seq = cur_seq
        .checked_add(1)
        .ok_or_else(|| Error::ResourceExhausted("CDC sequence overflow".into()))?;
    let rec = TableStreamRecord {
        table_id,
        partition_id: transition.partition_id,
        sequence: next_seq,
        timestamp_ms: transition.timestamp_ms,
        kind,
        key: transition.key.clone(),
        old_image: transition.old_item.cloned(),
        new_image: transition.new_item.cloned(),
    };
    let c_key = keys::cdc_key(table_id, next_seq)?;
    let cdc_val = encode_cdc_for_write_tx_with_limit(tx, &rec, schema.max_item_bytes())?;
    tx.put_owned(c_key, cdc_val)?;
    tx.put(&seq_key, &next_seq.to_be_bytes())?;
    Ok(true)
}
