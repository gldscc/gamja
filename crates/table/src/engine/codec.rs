//! Compact deterministic binary encodings for table rows, indexes, manifests, CDC, and 2PC.

pub use super::codec_tx_cdc::{
    PreparedTxRecord, decode_cdc_from_snapshot, decode_cdc_record, encode_cdc_for_write_tx,
    encode_cdc_record, hash_opt_item, key_scalar_from_attr, parse_pk_ord_from_row_key,
    to_vector_metric, to_vector_quantizer,
};
use crate::{engine::write_tx::TableWriteTx, keys};
use contracts::table::{
    AttributeValue, Item, TableId, TableKey, decode_attribute_value, encode_item_into,
};
use model::{Error, Result};
use volume::{Address, Snapshot};

/// Inline B+Tree payload ceiling before spilling large items (up to 400 KiB) via chunked KV blobs.
pub const INLINE_ROW_LIMIT: usize = 60 * 1024;

/// Chunk size (48 KiB) for storing overflow rows and CDC records as `\x82tbl/<tid>/blob/` KV entries.
const BLOB_CHUNK_BYTES: usize = 48 * 1024;

/// Chunk size (32 KiB, 8x 4 KiB pages) for storing `GJVEC001` segments inside `volume::Store`.
pub const VEC_SEG_CHUNK_BYTES: usize = 32 * 1024;

/// Chunk size (48 KiB) for storing `SegmentKeyDir` metadata inside `volume::Store`.
pub const VEC_KEYDIR_CHUNK_BYTES: usize = 48 * 1024;

pub(super) const ROW_TAG_INLINE: u8 = 0x00;
pub(super) const ROW_TAG_OVERFLOW: u8 = 0x01;
pub(super) const ROW_TAG_CHUNKED: u8 = 0x02;
const LSI_TAG_INLINE: u8 = 0x00;
const LSI_TAG_BASE_PTR: u8 = 0x02;
const VEC_DELTA_TOMBSTONE: u8 = 0x00;
const VEC_DELTA_LIVE: u8 = 0x01;

const MANIFEST_MAGIC: &[u8; 6] = b"GJVM01";
const KEYDIR_MAGIC: &[u8; 6] = b"GJVK01";
const SPLIT_MAGIC: &[u8; 6] = b"GJSP01";
const COUNTERS_MAGIC: &[u8; 6] = b"GJCT01";

pub fn corrupt(msg: &str) -> Error {
    Error::Corruption(msg.to_owned())
}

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
        _ => Err(corrupt("expected map attribute for encoded table item")),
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
        return Err(corrupt("invalid chunked blob pointer length"));
    }
    let table_id = TableId(u64::from_be_bytes(rest[0..8].try_into().unwrap()));
    table_id.validate()?;
    let total_len = u32::from_be_bytes(rest[8..12].try_into().unwrap()) as usize;
    let chunk_count = u32::from_be_bytes(rest[12..16].try_into().unwrap());
    let key_hash: [u8; 32] = rest[16..48].try_into().unwrap();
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
        .map_err(|_| Error::InvalidArgument("encoded payload exceeds u32 length"))?;
    let chunk_count = u32::try_from(encoded.chunks(BLOB_CHUNK_BYTES).len())
        .map_err(|_| Error::InvalidArgument("encoded payload chunk count exceeds u32"))?;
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
    mut read_key: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>>,
) -> Result<Vec<u8>> {
    let (table_id, total_len, chunk_count, key_hash) = parse_chunked_ptr(rest)?;
    let mut buf = Vec::with_capacity(total_len);
    for idx in 0..chunk_count {
        let key = blob_chunk_key(table_id, &key_hash, idx)?;
        let chunk = read_key(&key)?.ok_or_else(|| corrupt("missing table blob chunk"))?;
        buf.extend_from_slice(&chunk);
    }
    if buf.len() != total_len {
        return Err(corrupt("table chunked blob length mismatch"));
    }
    Ok(buf)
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
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| corrupt("empty stored row value"))?;
    match tag {
        ROW_TAG_INLINE => decode_item_bytes(rest),
        ROW_TAG_OVERFLOW => {
            let (addr, len) = parse_overflow_ptr(rest)?;
            let mut buf = vec![0u8; len];
            snap.read_bytes(addr, &mut buf)?;
            decode_item_bytes(&buf)
        }
        ROW_TAG_CHUNKED => {
            let buf = decode_chunked_payload(rest, |k| Ok(snap.get(k)?.map(|v| v.to_vec())))?;
            decode_item_bytes(&buf)
        }
        _ => Err(corrupt("unknown stored row tag")),
    }
}

/// Reads and decodes a stored row value from an active `TableWriteTx`.
pub fn decode_row_from_write_tx(tx: &TableWriteTx, raw: &[u8]) -> Result<Item> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| corrupt("empty stored row value"))?;
    match tag {
        ROW_TAG_INLINE => decode_item_bytes(rest),
        ROW_TAG_OVERFLOW => {
            let (addr, len) = parse_overflow_ptr(rest)?;
            let mut buf = vec![0u8; len];
            tx.read_bytes(addr, &mut buf)?;
            decode_item_bytes(&buf)
        }
        ROW_TAG_CHUNKED => {
            let buf = decode_chunked_payload(rest, |k| tx.get(k))?;
            decode_item_bytes(&buf)
        }
        _ => Err(corrupt("unknown stored row tag")),
    }
}

/// Returns the logical item byte size from a stored row value without loading overflow payloads.
pub fn stored_row_logical_bytes(raw: &[u8]) -> Result<usize> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| corrupt("empty stored row value"))?;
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
        _ => Err(corrupt("unknown stored row tag")),
    }
}

pub(super) fn parse_overflow_ptr(rest: &[u8]) -> Result<(Address, usize)> {
    if rest.len() != Address::ENCODED_BYTES + 4 {
        return Err(corrupt("invalid overflow row pointer length"));
    }
    let addr = Address::decode(&rest[..Address::ENCODED_BYTES])?;
    let len = u32::from_be_bytes(rest[Address::ENCODED_BYTES..].try_into().unwrap()) as usize;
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
        .ok_or_else(|| corrupt("empty LSI entry value"))?;
    match tag {
        LSI_TAG_INLINE => Ok(Some(decode_item_bytes(rest)?)),
        LSI_TAG_BASE_PTR if rest.is_empty() => Ok(None),
        _ => Err(corrupt("unknown LSI entry value tag")),
    }
}

/// Encodes a live `vec_delta` vector entry (`0x01 || dim_u32_be || f32_le...`).
pub fn encode_vec_delta_live(vec: &[f32]) -> Result<Vec<u8>> {
    let dim = u32::try_from(vec.len())
        .map_err(|_| Error::InvalidArgument("vector dimension exceeds u32"))?;
    let mut out = Vec::with_capacity(5 + vec.len() * 4);
    out.push(VEC_DELTA_LIVE);
    out.extend_from_slice(&dim.to_be_bytes());
    for &x in vec {
        if !x.is_finite() {
            return Err(Error::InvalidArgument("non-finite f32 in vector delta"));
        }
        out.extend_from_slice(&x.to_le_bytes());
    }
    Ok(out)
}

/// Encodes a tombstone `vec_delta` marker (`0x00`).
pub fn encode_vec_delta_tombstone() -> Vec<u8> {
    vec![VEC_DELTA_TOMBSTONE]
}

/// Decodes a `vec_delta` value into `out`, returning `Ok(false)` for tombstone or `Ok(true)` for live.
pub fn decode_vec_delta_into(raw: &[u8], expected_dim: usize, out: &mut Vec<f32>) -> Result<bool> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| corrupt("empty vec_delta entry"))?;
    match tag {
        VEC_DELTA_TOMBSTONE if rest.is_empty() => Ok(false),
        VEC_DELTA_LIVE => {
            if rest.len() < 4 {
                return Err(corrupt("truncated vec_delta dimension"));
            }
            let dim = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            if dim != expected_dim || rest.len() != 4 + dim * 4 {
                return Err(corrupt("vec_delta dimension or payload length mismatch"));
            }
            out.clear();
            out.reserve(dim.saturating_sub(out.capacity()));
            let (chunks, _) = rest[4..].as_chunks::<4>();
            for c in chunks {
                let v = f32::from_le_bytes(*c);
                if !v.is_finite() {
                    return Err(corrupt("non-finite f32 in vec_delta"));
                }
                out.push(v);
            }
            Ok(true)
        }
        _ => Err(corrupt("unknown vec_delta tag")),
    }
}

/// Decodes a `vec_delta` value into `None` (tombstone) or `Some(Vec<f32>)` (live vector).
pub fn decode_vec_delta(raw: &[u8], expected_dim: usize) -> Result<Option<Vec<f32>>> {
    let mut vec = Vec::new();
    if decode_vec_delta_into(raw, expected_dim, &mut vec)? {
        Ok(Some(vec))
    } else {
        Ok(None)
    }
}

/// Persisted active sealed segment manifest for one vector index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VecIndexManifest {
    pub active_seg_id: Option<u64>,
    pub next_seg_id: u64,
    pub vector_count: u64,
    pub total_bytes: u64,
    pub chunk_size: u32,
    pub key_dir_chunks: u32,
}

impl Default for VecIndexManifest {
    fn default() -> Self {
        Self {
            active_seg_id: None,
            next_seg_id: 1,
            vector_count: 0,
            total_bytes: 0,
            chunk_size: VEC_SEG_CHUNK_BYTES as u32,
            key_dir_chunks: 0,
        }
    }
}

impl VecIndexManifest {
    pub fn meta_key(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
        keys::meta_key(table_id, format!("vec_manifest/{vidx_id:08x}").as_bytes())
    }

    pub fn keydir_chunk_key(
        table_id: TableId,
        vidx_id: u32,
        seg_id: u64,
        chunk_idx: u32,
    ) -> Result<Vec<u8>> {
        keys::meta_key(
            table_id,
            format!("vec_keydir/{vidx_id:08x}/{seg_id:016x}/{chunk_idx:08x}").as_bytes(),
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + 1 + 8 + 8 + 8 + 8 + 4 + 4);
        out.extend_from_slice(MANIFEST_MAGIC);
        match self.active_seg_id {
            None => out.push(0),
            Some(id) => {
                out.push(1);
                out.extend_from_slice(&id.to_be_bytes());
            }
        }
        out.extend_from_slice(&self.next_seg_id.to_be_bytes());
        out.extend_from_slice(&self.vector_count.to_be_bytes());
        out.extend_from_slice(&self.total_bytes.to_be_bytes());
        out.extend_from_slice(&self.chunk_size.to_be_bytes());
        out.extend_from_slice(&self.key_dir_chunks.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 7 || &bytes[..6] != MANIFEST_MAGIC {
            return Err(corrupt("invalid vec_manifest header"));
        }
        let mut pos = 6usize;
        let has_seg = bytes[pos];
        pos += 1;
        let active_seg_id = match has_seg {
            0 => None,
            1 => {
                if bytes.len() < pos + 8 {
                    return Err(corrupt("truncated vec_manifest seg_id"));
                }
                let id = u64::from_be_bytes(bytes[pos..pos + 8].try_into().unwrap());
                pos += 8;
                Some(id)
            }
            _ => return Err(corrupt("invalid vec_manifest active flag")),
        };
        if bytes.len() != pos + 32 {
            return Err(corrupt("invalid vec_manifest payload length"));
        }
        let next_seg_id = u64::from_be_bytes(bytes[pos..pos + 8].try_into().unwrap());
        let vector_count = u64::from_be_bytes(bytes[pos + 8..pos + 16].try_into().unwrap());
        let total_bytes = u64::from_be_bytes(bytes[pos + 16..pos + 24].try_into().unwrap());
        let chunk_size = u32::from_be_bytes(bytes[pos + 24..pos + 28].try_into().unwrap());
        let key_dir_chunks = u32::from_be_bytes(bytes[pos + 28..pos + 32].try_into().unwrap());
        Ok(Self {
            active_seg_id,
            next_seg_id,
            vector_count,
            total_bytes,
            chunk_size,
            key_dir_chunks,
        })
    }
}

/// Entry mapping a dense `GJVEC001` vector ID (`0..N`) to its `TableKey` and posting list index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentKeyDirEntry {
    pub key: TableKey,
    pub list_idx: u32,
}

/// Directory mapping dense `GJVEC001` vector IDs back to `TableKey` + posting list index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SegmentKeyDir {
    pub entries: Vec<SegmentKeyDirEntry>,
}

impl SegmentKeyDir {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(10 + self.entries.len() * 32);
        out.extend_from_slice(KEYDIR_MAGIC);
        let count = u32::try_from(self.entries.len())
            .map_err(|_| Error::InvalidArgument("segment key directory exceeds u32"))?;
        out.extend_from_slice(&count.to_be_bytes());
        for entry in &self.entries {
            let pk_bytes = entry.key.pk.encode_order_key()?;
            let pk_len = u16::try_from(pk_bytes.len())
                .map_err(|_| Error::InvalidArgument("encoded pk exceeds u16"))?;
            out.extend_from_slice(&entry.list_idx.to_be_bytes());
            out.extend_from_slice(&pk_len.to_be_bytes());
            out.extend_from_slice(&pk_bytes);
            match &entry.key.sk {
                None => out.push(0),
                Some(sk) => {
                    out.push(1);
                    let sk_bytes = sk.encode_order_key()?;
                    let sk_len = u16::try_from(sk_bytes.len())
                        .map_err(|_| Error::InvalidArgument("encoded sk exceeds u16"))?;
                    out.extend_from_slice(&sk_len.to_be_bytes());
                    out.extend_from_slice(&sk_bytes);
                }
            }
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 10 || &bytes[..6] != KEYDIR_MAGIC {
            return Err(corrupt("invalid SegmentKeyDir magic"));
        }
        let count = u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize;
        let mut pos = 10usize;
        let mut entries = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            if pos + 6 > bytes.len() {
                return Err(corrupt("truncated SegmentKeyDir entry header"));
            }
            let list_idx = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap());
            let pk_len = u16::from_be_bytes(bytes[pos + 4..pos + 6].try_into().unwrap()) as usize;
            pos += 6;
            if pos + pk_len + 1 > bytes.len() {
                return Err(corrupt("truncated SegmentKeyDir pk"));
            }
            let (pk, rem) = keys::decode_order_key(&bytes[pos..pos + pk_len])?;
            if !rem.is_empty() {
                return Err(corrupt("trailing bytes in SegmentKeyDir pk"));
            }
            pos += pk_len;
            let has_sk = bytes[pos];
            pos += 1;
            let sk = match has_sk {
                0 => None,
                1 => {
                    if pos + 2 > bytes.len() {
                        return Err(corrupt("truncated SegmentKeyDir sk length"));
                    }
                    let sk_len =
                        u16::from_be_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
                    pos += 2;
                    if pos + sk_len > bytes.len() {
                        return Err(corrupt("truncated SegmentKeyDir sk"));
                    }
                    let (sk_val, rem) = keys::decode_order_key(&bytes[pos..pos + sk_len])?;
                    if !rem.is_empty() {
                        return Err(corrupt("trailing bytes in SegmentKeyDir sk"));
                    }
                    pos += sk_len;
                    Some(sk_val)
                }
                _ => return Err(corrupt("invalid SegmentKeyDir sk flag")),
            };
            entries.push(SegmentKeyDirEntry {
                key: TableKey { pk, sk },
                list_idx,
            });
        }
        if pos != bytes.len() {
            return Err(corrupt("trailing bytes in SegmentKeyDir"));
        }
        Ok(Self { entries })
    }
}

/// Partition split epoch & active key-range fence persisted per table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitFenceState {
    pub epoch: u64,
    pub start_pk: Vec<u8>,
    pub end_pk: Option<Vec<u8>>,
    pub sealed: bool,
}

impl Default for SplitFenceState {
    fn default() -> Self {
        Self {
            epoch: 1,
            start_pk: Vec::new(),
            end_pk: None,
            sealed: false,
        }
    }
}

impl SplitFenceState {
    pub fn contains(&self, pk_ord: &[u8]) -> bool {
        pk_ord >= self.start_pk.as_slice()
            && self
                .end_pk
                .as_ref()
                .is_none_or(|end| pk_ord < end.as_slice())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let start_len = u16::try_from(self.start_pk.len())
            .map_err(|_| Error::InvalidArgument("split start_pk exceeds u16"))?;
        let mut out = Vec::with_capacity(6 + 8 + 1 + 2 + self.start_pk.len() + 3);
        out.extend_from_slice(SPLIT_MAGIC);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.push(u8::from(self.sealed));
        out.extend_from_slice(&start_len.to_be_bytes());
        out.extend_from_slice(&self.start_pk);
        match &self.end_pk {
            None => out.push(0),
            Some(end) => {
                out.push(1);
                let end_len = u16::try_from(end.len())
                    .map_err(|_| Error::InvalidArgument("split end_pk exceeds u16"))?;
                out.extend_from_slice(&end_len.to_be_bytes());
                out.extend_from_slice(end);
            }
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 18 || &bytes[..6] != SPLIT_MAGIC {
            return Err(corrupt("invalid SplitFenceState header"));
        }
        let epoch = u64::from_be_bytes(bytes[6..14].try_into().unwrap());
        let sealed = match bytes[14] {
            0 => false,
            1 => true,
            _ => return Err(corrupt("invalid SplitFenceState sealed flag")),
        };
        let start_len = u16::from_be_bytes(bytes[15..17].try_into().unwrap()) as usize;
        let mut pos = 17usize;
        if pos + start_len + 1 > bytes.len() {
            return Err(corrupt("truncated SplitFenceState start_pk"));
        }
        let start_pk = bytes[pos..pos + start_len].to_vec();
        pos += start_len;
        let has_end = bytes[pos];
        pos += 1;
        let end_pk = match has_end {
            0 => None,
            1 => {
                if pos + 2 > bytes.len() {
                    return Err(corrupt("truncated SplitFenceState end_pk len"));
                }
                let end_len = u16::from_be_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
                pos += 2;
                if pos + end_len > bytes.len() {
                    return Err(corrupt("truncated SplitFenceState end_pk"));
                }
                let end = bytes[pos..pos + end_len].to_vec();
                pos += end_len;
                Some(end)
            }
            _ => return Err(corrupt("invalid SplitFenceState end flag")),
        };
        if pos != bytes.len() {
            return Err(corrupt("trailing bytes in SplitFenceState"));
        }
        Ok(Self {
            epoch,
            start_pk,
            end_pk,
            sealed,
        })
    }
}

/// Persisted logical table size and CDC backlog counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TableCounters {
    pub item_count: u64,
    pub total_bytes: u64,
    pub cdc_events_pending: u64,
}

impl TableCounters {
    pub fn encode(&self) -> [u8; 30] {
        let mut out = [0u8; 30];
        out[..6].copy_from_slice(COUNTERS_MAGIC);
        out[6..14].copy_from_slice(&self.item_count.to_be_bytes());
        out[14..22].copy_from_slice(&self.total_bytes.to_be_bytes());
        out[22..30].copy_from_slice(&self.cdc_events_pending.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 30 || &bytes[..6] != COUNTERS_MAGIC {
            return Err(corrupt("invalid TableCounters record"));
        }
        Ok(Self {
            item_count: u64::from_be_bytes(bytes[6..14].try_into().unwrap()),
            total_bytes: u64::from_be_bytes(bytes[14..22].try_into().unwrap()),
            cdc_events_pending: u64::from_be_bytes(bytes[22..30].try_into().unwrap()),
        })
    }
}
