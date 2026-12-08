//! Demand-gated `/cdc/` emission policy and decoupled consumer watermark metadata.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind, codec::encode_cdc_for_write_tx_with_limit,
        projection::ItemTransition, write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{CdcEventKind, TableId, TableSchema, TableStreamRecord};
use model::{Error, Result};
use volume::Snapshot;

/// Durable table metadata key storing whether external CDC streaming is enabled (`[1u8]`).
pub(crate) const STREAM_ENABLED_META: &[u8] = b"stream_enabled";
/// Durable table metadata key storing the `GsiApplier` acknowledged CDC sequence watermark.
pub(crate) const GSI_ACK_SEQ_META: &[u8] = b"gsi_ack_seq";
/// Durable table metadata key storing the external `PollCdcReq` stream consumer watermark.
pub(crate) const STREAM_ACK_SEQ_META: &[u8] = b"stream_ack_seq";
/// Bounded 24-hour stream retention TTL (`86_400_000 ms`) for unacknowledged external CDC streams.
pub const CDC_STREAM_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

/// Controls whether [`crate::engine::projection::apply_item_transition`] may emit a `/cdc/` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdcEmission {
    /// Gate `/cdc/` emission on active consumer demand:
    /// `(!schema.is_platform_managed() && !schema.gsis.is_empty()) || stream_enabled`.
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
pub const fn should_emit_cdc(schema: &TableSchema, stream_enabled: bool) -> bool {
    has_async_gsi(schema) || stream_enabled
}

/// Returns `true` when a CDC record stamped at `record_timestamp_ms` has exceeded the bounded
/// 24-hour external stream retention TTL relative to `now_ms`.
#[inline]
pub const fn is_cdc_stream_expired(record_timestamp_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(record_timestamp_ms) >= CDC_STREAM_RETENTION_MS
}

pub(crate) fn decode_stream_enabled_flag(raw: &[u8]) -> Result<bool> {
    match raw {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(Error::corruption("invalid stream_enabled metadata")),
    }
}

pub(crate) fn is_stream_enabled_tx(tx: &TableWriteTx, table_id: TableId) -> Result<bool> {
    let key = keys::meta_key(table_id, STREAM_ENABLED_META)?;
    Ok(tx
        .with_value(&key, decode_stream_enabled_flag)?
        .unwrap_or(false))
}

pub(crate) fn is_stream_enabled_snap(snap: &Snapshot, table_id: TableId) -> Result<bool> {
    let key = keys::meta_key(table_id, STREAM_ENABLED_META)?;
    Ok(snap
        .get_with(&key, decode_stream_enabled_flag)?
        .unwrap_or(false))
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
    let emit = if has_async_gsi(schema) {
        true
    } else {
        should_emit_cdc(schema, is_stream_enabled_tx(tx, table_id)?)
    };
    if !emit {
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

impl TableEngine {
    /// Persistently enables or disables external CDC streaming (`PollCdcReq`/`AckCdcReq`) on `table_id`.
    ///
    /// Enabling initializes `stream_ack_seq` to the current `cdc_seq` if transitioning from disabled
    /// so historical pre-enablement records are not pinned indefinitely. Disabling removes the
    /// stream enablement flag and watermark so already-GSI-acknowledged records can be reclaimed.
    pub fn set_cdc_stream_enabled(&self, table_id: TableId, enabled: bool) -> Result<()> {
        table_id.validate()?;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::CdcAck,
        };
        self.bridge.before_write(&ctx)?;
        let flag_key = keys::meta_key(table_id, STREAM_ENABLED_META)?;
        let stream_ack_key = keys::meta_key(table_id, STREAM_ACK_SEQ_META)?;
        self.execute_write_tx(table_id, &ctx, |tx| {
            let _schema = self.get_table_schema_for_write(tx, table_id)?;
            let was_enabled = is_stream_enabled_tx(tx, table_id)?;
            if enabled {
                if !was_enabled {
                    let cur_seq = read_u64_meta_tx(
                        tx,
                        table_id,
                        b"cdc_seq",
                        "invalid cdc_seq metadata length",
                    )?;
                    tx.put(&flag_key, &[1u8])?;
                    tx.put(&stream_ack_key, &cur_seq.to_be_bytes())?;
                }
            } else {
                if was_enabled {
                    tx.delete(&flag_key)?;
                }
                if tx.contains_key(&stream_ack_key)? {
                    tx.delete(&stream_ack_key)?;
                }
            }
            Ok(())
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(())
    }

    /// Returns whether external CDC streaming is explicitly enabled for `table_id`.
    pub fn is_cdc_stream_enabled(&self, table_id: TableId) -> Result<bool> {
        let _schema = self.get_table_schema(table_id)?;
        let snap = self.store.snapshot()?;
        is_stream_enabled_snap(&snap, table_id)
    }
}
