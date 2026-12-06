//! Compact deterministic binary encodings for table rows, LSI entries, and `SlabPort` extents.

mod meta;
pub mod tx_cdc;

use crate::engine::write_tx::TableWriteTx;
use contracts::{
    slab::{EXTENT_PTR_INLINE_BYTES, ExtentPtr, SlabPort},
    table::{AttributeValue, Item, decode_attribute_value, encode_item_into},
};
pub use meta::{
    SpfreshMapEntry, SplitFenceState, TableCounters, VecIndexManifest, decode_spfresh_table_key,
    decode_vec_delta, decode_vec_delta_into, encode_spfresh_table_key, encode_vec_delta_live,
    encode_vec_delta_tombstone, pk_hash_u64,
};
use model::Error;
use model::Result;
use std::borrow::Cow;
pub use tx_cdc::{
    PreparedTxRecord, decode_cdc_from_snapshot, decode_cdc_record, decode_lock_holder,
    encode_cdc_for_write_tx, encode_cdc_record, encode_lock_holder, hash_opt_item,
    key_scalar_from_attr, parse_pk_ord_from_row_key, to_vector_metric, to_vector_quantizer,
};
use volume::{Address, Snapshot};

/// Inline B+Tree payload ceiling (`4 KiB`): payloads at or above this size spill through `SlabPort`.
pub const SLAB_SPILL_THRESHOLD_BYTES: usize = 4096;

/// Inline LSI entry size ceiling before falling back to a base-row pointer marker.
pub const INLINE_ROW_LIMIT: usize = 60 * 1024;

pub(super) const ROW_TAG_INLINE: u8 = 0x00;
pub(super) const ROW_TAG_OVERFLOW: u8 = 0x01;
pub(crate) const ROW_TAG_SLAB: u8 = 0x03;
const LSI_TAG_INLINE: u8 = 0x00;
const LSI_TAG_BASE_PTR: u8 = 0x02;

/// Encodes an `Item` using `contracts::table` `GJTB01` binary codec without cloning the map.
pub fn encode_item_bytes(item: &Item) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    encode_item_into(item, &mut out)?;
    Ok(out)
}

/// Decodes a `GJTB01`-encoded `Item`.
pub fn decode_item_bytes(bytes: &[u8]) -> Result<Item> {
    match decode_attribute_value(bytes)? {
        AttributeValue::M(map) => Ok(map),
        _ => Err(Error::corruption(
            "expected map attribute for encoded table item",
        )),
    }
}

/// Decodes a `ROW_TAG_SLAB` value into its [`ExtentPtr`], returning `Ok(None)` for other tags.
pub(crate) fn decode_slab_row_ptr(raw: &[u8]) -> Result<Option<ExtentPtr>> {
    if raw.first().copied() != Some(ROW_TAG_SLAB) {
        return Ok(None);
    }
    ExtentPtr::decode(&raw[1..]).map(Some)
}

/// Schedules a post-commit [`SlabPort::release_extent`] if `old_raw` is a `ROW_TAG_SLAB` pointer.
pub(crate) fn release_slab_blob_tx(tx: &mut TableWriteTx, old_raw: Option<&[u8]>) -> Result<()> {
    let Some(raw) = old_raw else {
        return Ok(());
    };
    if let Some(ptr) = decode_slab_row_ptr(raw)? {
        tx.schedule_slab_release(ptr);
    }
    Ok(())
}

fn spill_slab_payload_tx(
    tx: &mut TableWriteTx,
    payload: &[u8],
    old_raw: Option<&[u8]>,
) -> Result<Vec<u8>> {
    release_slab_blob_tx(tx, old_raw)?;
    let ptr = tx.slab_put_chunk(payload)?;
    let encoded_ptr = ptr.encode()?;
    let mut out = Vec::with_capacity(1 + EXTENT_PTR_INLINE_BYTES);
    out.push(ROW_TAG_SLAB);
    out.extend_from_slice(&encoded_ptr);
    Ok(out)
}

pub(super) fn encode_inline_or_slab_tx(
    tx: &mut TableWriteTx,
    old_raw: Option<&[u8]>,
    write_payload: impl FnOnce(&mut Vec<u8>) -> Result<()>,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    out.push(ROW_TAG_INLINE);
    write_payload(&mut out)?;
    if out.len() - 1 < SLAB_SPILL_THRESHOLD_BYTES {
        release_slab_blob_tx(tx, old_raw)?;
        return Ok(out);
    }
    spill_slab_payload_tx(tx, &out[1..], old_raw)
}

/// Serializes an `Item` for B+Tree storage, spilling payloads `>= 4 KiB` to `SlabPort`.
pub fn encode_row_for_write_tx(
    tx: &mut TableWriteTx,
    item: &Item,
    old_raw: Option<&[u8]>,
) -> Result<Vec<u8>> {
    encode_inline_or_slab_tx(tx, old_raw, |out| encode_item_into(item, out))
}

/// Reads and decodes a stored row value from a read-only `volume::Snapshot` + `SlabPort`.
pub fn decode_row_from_snapshot(snap: &Snapshot, slab: &dyn SlabPort, raw: &[u8]) -> Result<Item> {
    decode_row_with(raw, slab, |addr, buf| snap.read_bytes(addr, buf))
}

/// Reads and decodes a stored row value from an active `TableWriteTx`.
pub fn decode_row_from_write_tx(tx: &TableWriteTx, raw: &[u8]) -> Result<Item> {
    decode_row_with(raw, tx.slab_port(), |addr, buf| tx.read_bytes(addr, buf))
}

fn decode_row_with(
    raw: &[u8],
    slab: &dyn SlabPort,
    read_overflow: impl FnOnce(Address, &mut [u8]) -> Result<()>,
) -> Result<Item> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| Error::corruption("empty stored row value"))?;
    match tag {
        ROW_TAG_INLINE => decode_item_bytes(rest),
        ROW_TAG_OVERFLOW => {
            let (addr, len) = parse_overflow_ptr(rest)?;
            let mut buf = vec![0u8; len];
            read_overflow(addr, &mut buf)?;
            decode_item_bytes(&buf)
        }
        ROW_TAG_SLAB => {
            let ptr = ExtentPtr::decode(rest)?;
            let bytes = slab.get_extent(&ptr)?;
            decode_item_bytes(&bytes)
        }
        _ => Err(Error::corruption("unknown stored row tag")),
    }
}

/// Returns the logical item byte size from a stored row value without loading external payloads.
pub fn stored_row_logical_bytes(raw: &[u8]) -> Result<usize> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| Error::corruption("empty stored row value"))?;
    match tag {
        ROW_TAG_INLINE => Ok(rest.len()),
        ROW_TAG_OVERFLOW => {
            let (_, len) = parse_overflow_ptr(rest)?;
            Ok(len)
        }
        ROW_TAG_SLAB => Ok(ExtentPtr::decode(rest)?.raw_len as usize),
        _ => Err(Error::corruption("unknown stored row tag")),
    }
}

pub(super) fn parse_overflow_ptr(rest: &[u8]) -> Result<(Address, usize)> {
    if rest.len() != Address::ENCODED_BYTES + 4 {
        return Err(Error::corruption("invalid overflow row pointer length"));
    }
    let addr = Address::decode(&rest[..Address::ENCODED_BYTES])?;
    let len = model::binary::read_u32_be(&rest[Address::ENCODED_BYTES..])? as usize;
    Ok((addr, len))
}

/// Encodes a projected LSI entry (`0x00 || item` if <= 60 KiB, else `0x02` pointer marker).
pub fn encode_lsi_value(projected: &Item) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    out.push(LSI_TAG_INLINE);
    encode_item_into(projected, &mut out)?;
    if out.len() - 1 <= INLINE_ROW_LIMIT {
        Ok(out)
    } else {
        Ok(vec![LSI_TAG_BASE_PTR])
    }
}

/// Decodes a stored LSI entry; `Ok(None)` indicates a base-row pointer fallback is required.
pub fn decode_lsi_value(raw: &[u8]) -> Result<Option<Item>> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| Error::corruption("empty LSI entry value"))?;
    match tag {
        LSI_TAG_INLINE => Ok(Some(decode_item_bytes(rest)?)),
        LSI_TAG_BASE_PTR if rest.is_empty() => Ok(None),
        _ => Err(Error::corruption("unknown LSI entry value tag")),
    }
}

/// Stores raw metadata bytes directly when `< 4 KiB` (and not `ROW_TAG_SLAB`), spilling larger
/// payloads into `SlabPort` via `ROW_TAG_SLAB`.
pub(crate) fn encode_raw_or_slab_owned_tx(
    tx: &mut TableWriteTx,
    bytes: Vec<u8>,
    old_raw: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if bytes.len() < SLAB_SPILL_THRESHOLD_BYTES && bytes.first().copied() != Some(ROW_TAG_SLAB) {
        release_slab_blob_tx(tx, old_raw)?;
        return Ok(bytes);
    }
    spill_slab_payload_tx(tx, &bytes, old_raw)
}

/// Decodes raw metadata or `ROW_TAG_SLAB`-spilled bytes via [`SlabPort`], borrowing inline bytes.
pub fn decode_raw_or_slab<'a>(slab: &dyn SlabPort, raw: &'a [u8]) -> Result<Cow<'a, [u8]>> {
    if raw.first().copied() == Some(ROW_TAG_SLAB) {
        let ptr = ExtentPtr::decode(&raw[1..])?;
        let bytes = slab.get_extent(&ptr)?;
        Ok(Cow::Owned(bytes.to_vec()))
    } else {
        Ok(Cow::Borrowed(raw))
    }
}

/// Decodes raw metadata or `ROW_TAG_SLAB`-spilled bytes from an active [`TableWriteTx`].
pub(crate) fn decode_raw_or_slab_tx<'a>(tx: &TableWriteTx, raw: &'a [u8]) -> Result<Cow<'a, [u8]>> {
    decode_raw_or_slab(tx.slab_port(), raw)
}
