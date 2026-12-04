//! Compact deterministic binary encodings for table rows, LSI entries, and chunked KV blobs.

mod meta;
pub mod tx_cdc;

use crate::{engine::write_tx::TableWriteTx, keys};
use contracts::table::{AttributeValue, Item, TableId, decode_attribute_value, encode_item_into};
pub use meta::{
    SpfreshMapEntry, SplitFenceState, TableCounters, VecIndexManifest, decode_spfresh_table_key,
    decode_vec_delta, decode_vec_delta_into, encode_spfresh_table_key, encode_vec_delta_live,
    encode_vec_delta_tombstone, pk_hash_u64,
};
use model::{Error, Result, binary::ByteCursor};
use std::borrow::Cow;
pub use tx_cdc::{
    PreparedTxRecord, decode_cdc_from_snapshot, decode_cdc_record, decode_lock_holder,
    encode_cdc_for_write_tx, encode_cdc_record, encode_lock_holder, hash_opt_item,
    key_scalar_from_attr, parse_pk_ord_from_row_key, to_vector_metric, to_vector_quantizer,
};
use volume::{Address, Snapshot};

/// Inline B+Tree payload ceiling before spilling large items (up to 400 KiB) via chunked KV blobs.
pub const INLINE_ROW_LIMIT: usize = 60 * 1024;

/// Chunk size (48 KiB) for storing overflow rows and CDC records as `\x82tbl/<tid>/blob/` KV entries.
const BLOB_CHUNK_BYTES: usize = 48 * 1024;

pub(super) const ROW_TAG_INLINE: u8 = 0x00;
pub(super) const ROW_TAG_OVERFLOW: u8 = 0x01;
pub(super) const ROW_TAG_CHUNKED: u8 = 0x02;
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

fn blob_chunk_key(table_id: TableId, key_hash: &[u8; 32], chunk_idx: u32) -> Result<Vec<u8>> {
    let mut out = keys::table_prefix(table_id)?;
    out.extend_from_slice(b"/blob/");
    out.extend_from_slice(key_hash);
    out.push(b'/');
    out.extend_from_slice(&chunk_idx.to_be_bytes());
    Ok(out)
}

fn parse_chunked_ptr(rest: &[u8]) -> Result<(TableId, usize, u32, [u8; 32])> {
    if rest.len() != 8 + 4 + 4 + 32 {
        return Err(Error::corruption("invalid chunked blob pointer length"));
    }
    let mut cur = ByteCursor::new(rest);
    let table_id = TableId(cur.read_u64_be()?);
    table_id.validate()?;
    let total_len = cur.read_u32_be()? as usize;
    let chunk_count = cur.read_u32_be()?;
    let key_hash = cur.read_bytes::<32>()?;
    Ok((table_id, total_len, chunk_count, key_hash))
}

/// Removes excess chunked blob entries if `old_raw` was a `ROW_TAG_CHUNKED` pointer.
pub fn cleanup_chunked_blob_tx(
    tx: &mut TableWriteTx,
    old_raw: Option<&[u8]>,
    keep_chunks: u32,
) -> Result<()> {
    let Some(raw) = old_raw else {
        return Ok(());
    };
    if raw.first().copied() != Some(ROW_TAG_CHUNKED) {
        return Ok(());
    }
    let (table_id, _total_len, old_chunks, key_hash) = parse_chunked_ptr(&raw[1..])?;
    for idx in keep_chunks..old_chunks {
        tx.delete(&blob_chunk_key(table_id, &key_hash, idx)?)?;
    }
    Ok(())
}

fn spill_chunked_payload_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    parent_key: &[u8],
    encoded: &[u8],
    old_raw: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let total_len = u32::try_from(encoded.len())
        .map_err(|_| Error::InvalidArgument("encoded payload exceeds u32 length".into()))?;
    let chunk_count = u32::try_from(encoded.chunks(BLOB_CHUNK_BYTES).len())
        .map_err(|_| Error::InvalidArgument("encoded payload chunk count exceeds u32".into()))?;
    let key_hash = *blake3::hash(parent_key).as_bytes();
    cleanup_chunked_blob_tx(tx, old_raw, chunk_count)?;
    for (idx, chunk) in encoded.chunks(BLOB_CHUNK_BYTES).enumerate() {
        tx.put(&blob_chunk_key(table_id, &key_hash, idx as u32)?, chunk)?;
    }
    let mut out = Vec::with_capacity(1 + 48);
    out.push(ROW_TAG_CHUNKED);
    out.extend_from_slice(&table_id.get().to_be_bytes());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&chunk_count.to_be_bytes());
    out.extend_from_slice(&key_hash);
    Ok(out)
}

pub(super) fn encode_inline_or_chunked_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    parent_key: &[u8],
    old_raw: Option<&[u8]>,
    write_payload: impl FnOnce(&mut Vec<u8>) -> Result<()>,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    out.push(ROW_TAG_INLINE);
    write_payload(&mut out)?;
    if out.len() - 1 <= INLINE_ROW_LIMIT {
        cleanup_chunked_blob_tx(tx, old_raw, 0)?;
        return Ok(out);
    }
    spill_chunked_payload_tx(tx, table_id, parent_key, &out[1..], old_raw)
}

pub(super) fn decode_chunked_payload(
    rest: &[u8],
    mut append_chunk: impl FnMut(&[u8], &mut Vec<u8>) -> Result<bool>,
) -> Result<Vec<u8>> {
    let (table_id, total_len, chunk_count, key_hash) = parse_chunked_ptr(rest)?;
    let mut buf = Vec::with_capacity(total_len);
    for idx in 0..chunk_count {
        let key = blob_chunk_key(table_id, &key_hash, idx)?;
        if !append_chunk(&key, &mut buf)? {
            return Err(Error::corruption("missing table blob chunk"));
        }
    }
    if buf.len() != total_len {
        return Err(Error::corruption("table chunked blob length mismatch"));
    }
    Ok(buf)
}

pub(super) fn append_chunk_from_snapshot(
    snap: &Snapshot,
    key: &[u8],
    buf: &mut Vec<u8>,
) -> Result<bool> {
    let Some(val) = snap.get(key)? else {
        return Ok(false);
    };
    buf.extend_from_slice(&val);
    Ok(true)
}

pub(super) fn append_chunk_from_write_tx(
    tx: &TableWriteTx,
    key: &[u8],
    buf: &mut Vec<u8>,
) -> Result<bool> {
    Ok(tx
        .with_value(key, |val| {
            buf.extend_from_slice(val);
            Ok(())
        })?
        .is_some())
}

/// Serializes an `Item` for B+Tree storage without double-copying, spilling payloads `> 60 KiB`.
pub fn encode_row_for_write_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    parent_key: &[u8],
    item: &Item,
    old_raw: Option<&[u8]>,
) -> Result<Vec<u8>> {
    encode_inline_or_chunked_tx(tx, table_id, parent_key, old_raw, |out| {
        encode_item_into(item, out)
    })
}

/// Reads and decodes a stored row value from a read-only `volume::Snapshot`.
pub fn decode_row_from_snapshot(snap: &Snapshot, raw: &[u8]) -> Result<Item> {
    decode_row_with(
        raw,
        |addr, buf| snap.read_bytes(addr, buf),
        |k, buf| append_chunk_from_snapshot(snap, k, buf),
    )
}

/// Reads and decodes a stored row value from an active `TableWriteTx`.
pub fn decode_row_from_write_tx(tx: &TableWriteTx, raw: &[u8]) -> Result<Item> {
    decode_row_with(
        raw,
        |addr, buf| tx.read_bytes(addr, buf),
        |k, buf| append_chunk_from_write_tx(tx, k, buf),
    )
}

fn decode_row_with(
    raw: &[u8],
    read_overflow: impl FnOnce(Address, &mut [u8]) -> Result<()>,
    append_chunk: impl FnMut(&[u8], &mut Vec<u8>) -> Result<bool>,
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
        ROW_TAG_CHUNKED => {
            let buf = decode_chunked_payload(rest, append_chunk)?;
            decode_item_bytes(&buf)
        }
        _ => Err(Error::corruption("unknown stored row tag")),
    }
}

/// Returns the logical item byte size from a stored row value without loading overflow payloads.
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
        ROW_TAG_CHUNKED => {
            let (_, len, _, _) = parse_chunked_ptr(rest)?;
            Ok(len)
        }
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

/// Stores raw SPFresh bytes (`GJSPFR01` / `GJSPCD01`) directly when `<= MAX_VALUE_BYTES`,
/// spilling via chunked `/blob/` pointer only when a payload exceeds `volume::tree::MAX_VALUE_BYTES`.
pub(crate) fn encode_raw_or_chunked_tx<'a>(
    tx: &mut TableWriteTx,
    table_id: TableId,
    parent_key: &[u8],
    bytes: &'a [u8],
    old_raw: Option<&[u8]>,
) -> Result<Cow<'a, [u8]>> {
    if bytes.len() <= volume::tree::MAX_VALUE_BYTES
        && bytes.first().copied() != Some(ROW_TAG_CHUNKED)
    {
        cleanup_chunked_blob_tx(tx, old_raw, 0)?;
        return Ok(Cow::Borrowed(bytes));
    }
    Ok(Cow::Owned(spill_chunked_payload_tx(
        tx, table_id, parent_key, bytes, old_raw,
    )?))
}

/// Owned variant of [`encode_raw_or_chunked_tx`] that moves `bytes` through without copying
/// when stored inline.
pub(crate) fn encode_raw_or_chunked_owned_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    parent_key: &[u8],
    bytes: Vec<u8>,
    old_raw: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if bytes.len() <= volume::tree::MAX_VALUE_BYTES
        && bytes.first().copied() != Some(ROW_TAG_CHUNKED)
    {
        cleanup_chunked_blob_tx(tx, old_raw, 0)?;
        return Ok(bytes);
    }
    spill_chunked_payload_tx(tx, table_id, parent_key, &bytes, old_raw)
}

/// Decodes raw SPFresh bytes stored via [`encode_raw_or_chunked_tx`] from a `volume::Snapshot`,
/// borrowing inline bytes without copying.
pub(crate) fn decode_raw_or_chunked_snap<'a>(
    snap: &Snapshot,
    raw: &'a [u8],
) -> Result<Cow<'a, [u8]>> {
    if raw.first().copied() == Some(ROW_TAG_CHUNKED) {
        Ok(Cow::Owned(decode_chunked_payload(&raw[1..], |k, buf| {
            append_chunk_from_snapshot(snap, k, buf)
        })?))
    } else {
        Ok(Cow::Borrowed(raw))
    }
}

/// Decodes raw chunked or inline bytes from an active [`TableWriteTx`] without copying inline bytes.
pub(crate) fn decode_raw_or_chunked_tx<'a>(
    tx: &TableWriteTx,
    raw: &'a [u8],
) -> Result<Cow<'a, [u8]>> {
    if raw.first().copied() == Some(ROW_TAG_CHUNKED) {
        Ok(Cow::Owned(decode_chunked_payload(&raw[1..], |k, buf| {
            append_chunk_from_write_tx(tx, k, buf)
        })?))
    } else {
        Ok(Cow::Borrowed(raw))
    }
}
