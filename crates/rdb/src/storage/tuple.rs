//! Compact schema-positional binary tuple codec (`GJRDT1`) with automatic `>= 4 KiB`
//! `SlabFabric` TOAST offloading (`ExtentPtr`) and zero column-name strings per row.

use contracts::{
    rdb::{RdbColumnType, RdbValue},
    slab::{ExtentPtr, MAX_CHUNK_BYTES, SlabPort},
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
};

/// 6-byte magic header prefixing every encoded RDB row tuple (`GJRDT1`).
pub const RDB_TUPLE_MAGIC: &[u8; 6] = &Magic::RdbTupleV1.as_6();
const RDB_TUPLE_VERSION: u16 = 1;

/// Threshold at which large columns (`TEXT`, `BYTEA`, `JSONB`, `vector`) automatically TOAST
/// into `SlabFabric` (`>= 4 KiB`).
pub const TOAST_THRESHOLD_BYTES: usize = 4096;

/// Maximum inline tuple bytes before rejecting corruption (`16 MiB`).
const MAX_TUPLE_BYTES: usize = 16 * 1024 * 1024;

const FIELD_INLINE: u8 = 0;
const FIELD_TOAST_MULTI: u8 = 1;

/// Encoded tuple paired with newly-allocated `SlabFabric` `ExtentPtr`s (for rollback cleanup).
#[derive(Clone, Debug)]
pub struct EncodedTuple {
    pub bytes: Vec<u8>,
    pub allocated_toast_ptrs: Vec<ExtentPtr>,
}

/// Encode positional row `values` according to `col_types` (`0` column-name strings per row),
/// automatically TOASTing any column `>= 4 KiB` into `slab`.
pub fn encode_tuple(
    schema_version: u64,
    col_types: &[RdbColumnType],
    values: &[RdbValue],
    slab: &dyn SlabPort,
) -> Result<EncodedTuple> {
    if col_types.len() != values.len() {
        return Err(Error::InvalidArgument(
            "tuple value count does not match table schema column count".into(),
        ));
    }
    let mut allocated = Vec::new();
    let encoded_res = seal_versioned_frame(
        RDB_TUPLE_MAGIC,
        RDB_TUPLE_VERSION,
        Endian::Big,
        64 + values.len() * 16,
        |w| {
            w.write_u64_be(schema_version);
            w.write_u16_be(values.len() as u16);
            // Positional NULL bitmap (1 bit per column, LSB-first).
            let bitmap_len = values.len().div_ceil(8);
            let mut bitmap = vec![0u8; bitmap_len];
            for (idx, val) in values.iter().enumerate() {
                if val.is_null() {
                    bitmap[idx / 8] |= 1u8 << (idx % 8);
                }
            }
            w.write_bytes(&bitmap);
            for (col_ty, val) in col_types.iter().zip(values.iter()) {
                if val.is_null() {
                    continue;
                }
                write_typed_field(w, col_ty, val, slab, &mut allocated)?;
            }
            Ok(())
        },
    );
    match encoded_res {
        Ok(bytes) => Ok(EncodedTuple {
            bytes,
            allocated_toast_ptrs: allocated,
        }),
        Err(err) => {
            if !allocated.is_empty() {
                let _ = slab.release_batch(&allocated);
            }
            Err(err)
        }
    }
}

/// Decode a positional `GJRDT1` tuple, rehydrating any `SlabFabric` TOAST pointers via `slab`.
pub fn decode_tuple(
    bytes: &[u8],
    col_types: &[RdbColumnType],
    slab: &dyn SlabPort,
) -> Result<Vec<RdbValue>> {
    let mut r = open_sealed_frame(
        bytes,
        RDB_TUPLE_MAGIC,
        RDB_TUPLE_VERSION,
        Endian::Big,
        "rdb_tuple",
    )?;
    let _schema_version = r.read_u64_be()?;
    let stored_cols = r.read_u16_be()? as usize;
    if stored_cols > col_types.len() {
        return Err(Error::corruption(
            "rdb tuple column count exceeds table schema",
        ));
    }
    let bitmap_len = stored_cols.div_ceil(8);
    let bitmap = r.read_slice(bitmap_len)?.to_vec();
    let mut out = Vec::with_capacity(col_types.len());
    for (idx, col_ty) in col_types.iter().enumerate().take(stored_cols) {
        let is_null = (bitmap[idx / 8] & (1u8 << (idx % 8))) != 0;
        if is_null {
            out.push(RdbValue::Null);
        } else {
            out.push(read_typed_field(&mut r, col_ty, slab)?);
        }
    }
    // Support online ADD COLUMN by padding trailing schema columns with NULL.
    while out.len() < col_types.len() {
        out.push(RdbValue::Null);
    }
    r.finish()?;
    Ok(out)
}

/// Extract all `SlabFabric` TOAST [`ExtentPtr`]s referenced by an encoded `GJRDT1` tuple
/// without reading or decompressing any slab payload (for O(1) DELETE/UPDATE ref release).
pub fn collect_toast_ptrs(bytes: &[u8], col_types: &[RdbColumnType]) -> Result<Vec<ExtentPtr>> {
    let mut r = open_sealed_frame(
        bytes,
        RDB_TUPLE_MAGIC,
        RDB_TUPLE_VERSION,
        Endian::Big,
        "rdb_tuple",
    )?;
    let _schema_version = r.read_u64_be()?;
    let stored_cols = r.read_u16_be()? as usize;
    if stored_cols > col_types.len() {
        return Err(Error::corruption(
            "rdb tuple column count exceeds table schema",
        ));
    }
    let bitmap_len = stored_cols.div_ceil(8);
    let bitmap = r.read_slice(bitmap_len)?.to_vec();
    let mut ptrs = Vec::new();
    for (idx, col_ty) in col_types.iter().enumerate().take(stored_cols) {
        let is_null = (bitmap[idx / 8] & (1u8 << (idx % 8))) != 0;
        if !is_null {
            skip_and_collect_field(&mut r, col_ty, &mut ptrs)?;
        }
    }
    r.finish()?;
    Ok(ptrs)
}

fn write_maybe_toasted(
    w: &mut BinaryWriter,
    raw: &[u8],
    slab: &dyn SlabPort,
    allocated: &mut Vec<ExtentPtr>,
) -> Result<()> {
    if raw.len() < TOAST_THRESHOLD_BYTES {
        w.write_u8(FIELD_INLINE);
        return w.write_bytes_u32(raw, MAX_TUPLE_BYTES, "rdb_inline_col", Endian::Big);
    }
    let chunk_cap = MAX_CHUNK_BYTES as usize;
    let mut chunk_ptrs = Vec::with_capacity(raw.len().div_ceil(chunk_cap));
    for chunk in raw.chunks(chunk_cap) {
        let ptr = slab.put(chunk)?;
        allocated.push(ptr);
        chunk_ptrs.push(ptr);
    }
    w.write_u8(FIELD_TOAST_MULTI);
    w.write_u32_be(raw.len() as u32);
    w.write_u32_be(chunk_ptrs.len() as u32);
    for ptr in &chunk_ptrs {
        let encoded = ptr.encode()?;
        w.write_bytes_u16(&encoded, 256, "rdb_toast_ptr", Endian::Big)?;
    }
    Ok(())
}

fn read_maybe_toasted(r: &mut BinaryReader<'_>, slab: &dyn SlabPort) -> Result<Vec<u8>> {
    match r.read_u8()? {
        FIELD_INLINE => {
            let bytes = r.read_bytes_u32(MAX_TUPLE_BYTES, "rdb_inline_col", Endian::Big)?;
            Ok(bytes.to_vec())
        }
        FIELD_TOAST_MULTI => {
            let total_len = r.read_u32_be()? as usize;
            if total_len > MAX_TUPLE_BYTES {
                return Err(Error::corruption("toasted column exceeds max tuple bound"));
            }
            let count = r.read_u32_be()? as usize;
            if count == 0 || count > 256 {
                return Err(Error::corruption("invalid toast chunk pointer count"));
            }
            let mut ptrs = Vec::with_capacity(count);
            for _ in 0..count {
                let raw_ptr = r.read_bytes_u16(256, "rdb_toast_ptr", Endian::Big)?;
                ptrs.push(ExtentPtr::decode(raw_ptr)?);
            }
            let chunks = slab.get_batch(&ptrs)?;
            let mut assembled = Vec::with_capacity(total_len);
            for chunk in chunks {
                assembled.extend_from_slice(&chunk);
            }
            if assembled.len() != total_len {
                return Err(Error::corruption(
                    "toasted column assembled length mismatch",
                ));
            }
            Ok(assembled)
        }
        _ => Err(Error::corruption("unknown rdb field storage tag")),
    }
}

fn skip_maybe_toasted(r: &mut BinaryReader<'_>, ptrs: &mut Vec<ExtentPtr>) -> Result<()> {
    match r.read_u8()? {
        FIELD_INLINE => {
            let _ = r.read_bytes_u32(MAX_TUPLE_BYTES, "rdb_inline_col", Endian::Big)?;
            Ok(())
        }
        FIELD_TOAST_MULTI => {
            let _total_len = r.read_u32_be()?;
            let count = r.read_u32_be()? as usize;
            if count == 0 || count > 256 {
                return Err(Error::corruption("invalid toast chunk pointer count"));
            }
            for _ in 0..count {
                let raw_ptr = r.read_bytes_u16(256, "rdb_toast_ptr", Endian::Big)?;
                ptrs.push(ExtentPtr::decode(raw_ptr)?);
            }
            Ok(())
        }
        _ => Err(Error::corruption("unknown rdb field storage tag")),
    }
}

fn write_typed_field(
    w: &mut BinaryWriter,
    ty: &RdbColumnType,
    val: &RdbValue,
    slab: &dyn SlabPort,
    allocated: &mut Vec<ExtentPtr>,
) -> Result<()> {
    match (ty, val) {
        (RdbColumnType::Bool, RdbValue::Bool(b)) => w.write_u8(u8::from(*b)),
        (RdbColumnType::Int2, RdbValue::Int2(v)) => w.write_bytes(&v.to_be_bytes()),
        (RdbColumnType::Int4, RdbValue::Int4(v)) => w.write_bytes(&v.to_be_bytes()),
        (RdbColumnType::Int8, RdbValue::Int8(v)) => w.write_bytes(&v.to_be_bytes()),
        (RdbColumnType::Float4, RdbValue::Float4(v)) => w.write_bytes(&v.to_bits().to_be_bytes()),
        (RdbColumnType::Float8, RdbValue::Float8(v)) => w.write_bytes(&v.to_bits().to_be_bytes()),
        (RdbColumnType::Numeric, RdbValue::Numeric(s))
        | (RdbColumnType::Text, RdbValue::Text(s))
        | (RdbColumnType::Jsonb, RdbValue::Jsonb(s)) => {
            write_maybe_toasted(w, s.as_bytes(), slab, allocated)?;
        }
        (RdbColumnType::Bytea, RdbValue::Bytea(b)) => {
            write_maybe_toasted(w, b, slab, allocated)?;
        }
        (RdbColumnType::Uuid, RdbValue::Uuid(u)) => w.write_bytes(u),
        (RdbColumnType::Timestamp, RdbValue::Timestamp(us))
        | (RdbColumnType::Timestamptz, RdbValue::Timestamptz(us)) => {
            w.write_bytes(&us.to_be_bytes());
        }
        (RdbColumnType::Vector(_), RdbValue::Vector(vec)) => {
            let mut raw = Vec::with_capacity(4 + vec.len() * 4);
            raw.extend_from_slice(&(vec.len() as u32).to_be_bytes());
            for &x in vec {
                raw.extend_from_slice(&x.to_bits().to_be_bytes());
            }
            write_maybe_toasted(w, &raw, slab, allocated)?;
        }
        (RdbColumnType::Array(inner), RdbValue::Array(elems)) => {
            w.write_u32_be(elems.len() as u32);
            for elem in elems {
                if elem.is_null() {
                    w.write_u8(0);
                } else {
                    w.write_u8(1);
                    write_typed_field(w, inner, elem, slab, allocated)?;
                }
            }
        }
        _ => {
            return Err(Error::InvalidArgument(
                format!("tuple value {val:?} does not match column type {ty:?}").into(),
            ));
        }
    }
    Ok(())
}

fn read_typed_field(
    r: &mut BinaryReader<'_>,
    ty: &RdbColumnType,
    slab: &dyn SlabPort,
) -> Result<RdbValue> {
    match ty {
        RdbColumnType::Bool => Ok(RdbValue::Bool(r.read_u8()? != 0)),
        RdbColumnType::Int2 => Ok(RdbValue::Int2(i16::from_be_bytes(r.read_bytes::<2>()?))),
        RdbColumnType::Int4 => Ok(RdbValue::Int4(i32::from_be_bytes(r.read_bytes::<4>()?))),
        RdbColumnType::Int8 => Ok(RdbValue::Int8(i64::from_be_bytes(r.read_bytes::<8>()?))),
        RdbColumnType::Float4 => Ok(RdbValue::Float4(f32::from_bits(r.read_u32_be()?))),
        RdbColumnType::Float8 => Ok(RdbValue::Float8(f64::from_bits(r.read_u64_be()?))),
        RdbColumnType::Numeric => {
            let raw = read_maybe_toasted(r, slab)?;
            let s = String::from_utf8(raw)
                .map_err(|_| Error::corruption("invalid UTF-8 in numeric field"))?;
            Ok(RdbValue::Numeric(s))
        }
        RdbColumnType::Text => {
            let raw = read_maybe_toasted(r, slab)?;
            let s = String::from_utf8(raw)
                .map_err(|_| Error::corruption("invalid UTF-8 in text field"))?;
            Ok(RdbValue::Text(s))
        }
        RdbColumnType::Jsonb => {
            let raw = read_maybe_toasted(r, slab)?;
            let s = String::from_utf8(raw)
                .map_err(|_| Error::corruption("invalid UTF-8 in jsonb field"))?;
            Ok(RdbValue::Jsonb(s))
        }
        RdbColumnType::Bytea => Ok(RdbValue::Bytea(read_maybe_toasted(r, slab)?)),
        RdbColumnType::Uuid => Ok(RdbValue::Uuid(r.read_bytes::<16>()?)),
        RdbColumnType::Timestamp => Ok(RdbValue::Timestamp(i64::from_be_bytes(
            r.read_bytes::<8>()?,
        ))),
        RdbColumnType::Timestamptz => Ok(RdbValue::Timestamptz(i64::from_be_bytes(
            r.read_bytes::<8>()?,
        ))),
        RdbColumnType::Vector(_) => {
            let raw = read_maybe_toasted(r, slab)?;
            if raw.len() < 4 {
                return Err(Error::corruption("truncated vector field"));
            }
            let dim = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
            if raw.len() != 4 + dim.saturating_mul(4) {
                return Err(Error::corruption("vector field byte length mismatch"));
            }
            let mut vec = Vec::with_capacity(dim);
            for chunk in raw[4..].as_chunks::<4>().0 {
                vec.push(f32::from_bits(u32::from_be_bytes(*chunk)));
            }
            Ok(RdbValue::Vector(vec))
        }
        RdbColumnType::Array(inner) => {
            let len = r.read_u32_be()? as usize;
            if len > 65_536 {
                return Err(Error::corruption("array field exceeds element bound"));
            }
            let mut elems = Vec::with_capacity(len);
            for _ in 0..len {
                match r.read_u8()? {
                    0 => elems.push(RdbValue::Null),
                    1 => elems.push(read_typed_field(r, inner, slab)?),
                    _ => return Err(Error::corruption("invalid array null tag")),
                }
            }
            Ok(RdbValue::Array(elems))
        }
    }
}

fn skip_and_collect_field(
    r: &mut BinaryReader<'_>,
    ty: &RdbColumnType,
    ptrs: &mut Vec<ExtentPtr>,
) -> Result<()> {
    match ty {
        RdbColumnType::Bool => {
            let _ = r.read_u8()?;
        }
        RdbColumnType::Int2 => {
            let _ = r.read_bytes::<2>()?;
        }
        RdbColumnType::Int4 | RdbColumnType::Float4 => {
            let _ = r.read_bytes::<4>()?;
        }
        RdbColumnType::Int8
        | RdbColumnType::Float8
        | RdbColumnType::Timestamp
        | RdbColumnType::Timestamptz => {
            let _ = r.read_bytes::<8>()?;
        }
        RdbColumnType::Uuid => {
            let _ = r.read_bytes::<16>()?;
        }
        RdbColumnType::Numeric
        | RdbColumnType::Text
        | RdbColumnType::Jsonb
        | RdbColumnType::Bytea
        | RdbColumnType::Vector(_) => {
            skip_maybe_toasted(r, ptrs)?;
        }
        RdbColumnType::Array(inner) => {
            let len = r.read_u32_be()? as usize;
            if len > 65_536 {
                return Err(Error::corruption("array field exceeds element bound"));
            }
            for _ in 0..len {
                match r.read_u8()? {
                    0 => {}
                    1 => skip_and_collect_field(r, inner, ptrs)?,
                    _ => return Err(Error::corruption("invalid array null tag")),
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use contracts::slab::{Codec, CompactReport, ContentId, SlabId};
    use model::{
        binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract},
        cdc::Sketch,
    };
    use parking_lot::Mutex;
    use std::{collections::BTreeMap, io::Read};

    #[derive(Default)]
    struct MemSlab {
        chunks: Mutex<BTreeMap<u32, (Bytes, usize)>>,
        next_off: Mutex<u32>,
    }

    impl MemSlab {
        fn live_refs(&self) -> usize {
            self.chunks.lock().values().map(|(_, refs)| *refs).sum()
        }
    }

    impl SlabPort for MemSlab {
        fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
            let mut off_guard = self.next_off.lock();
            let off = *off_guard;
            *off_guard = off.saturating_add(raw.len() as u32 + 16);
            self.chunks
                .lock()
                .insert(off, (Bytes::copy_from_slice(raw), 1));
            Ok(ExtentPtr {
                content_id: ContentId::from_bytes(raw),
                slab_id: SlabId(1),
                byte_offset: off,
                stored_len: raw.len() as u32,
                raw_len: raw.len() as u32,
                codec: Codec::Raw,
                delta_base: None,
            })
        }
        fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
            chunks.iter().map(|(raw, _)| self.put(raw)).collect()
        }
        fn put_stream(&self, _input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
            Ok(Vec::new())
        }
        fn put_aligned(&self, raw: &[u8], _frame: usize) -> Result<Vec<ExtentPtr>> {
            Ok(vec![self.put(raw)?])
        }
        fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
            if let Some((_, refs)) = self.chunks.lock().get_mut(&ptr.byte_offset) {
                *refs += 1;
            }
            Ok(*ptr)
        }
        fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
            self.chunks
                .lock()
                .get(&ptr.byte_offset)
                .map(|(b, _)| b.clone())
                .ok_or(Error::NotFound)
        }
        fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
            ptrs.iter().map(|p| self.get(p)).collect()
        }
        fn release(&self, ptr: &ExtentPtr) -> Result<()> {
            let mut map = self.chunks.lock();
            if let Some((_, refs)) = map.get_mut(&ptr.byte_offset) {
                *refs = refs.saturating_sub(1);
                if *refs == 0 {
                    map.remove(&ptr.byte_offset);
                }
            }
            Ok(())
        }
        fn compact(&self) -> Result<CompactReport> {
            Ok(CompactReport::default())
        }
    }

    #[test]
    fn tuple_codec_sealed_contract_inline_and_toast_release() {
        let slab = MemSlab::default();
        let schema = vec![
            RdbColumnType::Int8,
            RdbColumnType::Text,
            RdbColumnType::Vector(Some(3)),
            RdbColumnType::Bytea,
        ];
        let small_row = vec![
            RdbValue::Int8(7),
            RdbValue::Text("hello".into()),
            RdbValue::Vector(vec![0.1, 0.2, 0.3]),
            RdbValue::Null,
        ];
        assert_sealed_codec_contract(
            &small_row,
            Magic::RdbTupleV1,
            |row| encode_tuple(1, &schema, row, &slab).map(|e| e.bytes),
            |bytes| decode_tuple(bytes, &schema, &slab),
        );
        assert_rejects_legacy_json(|bytes| decode_tuple(bytes, &schema, &slab));
        assert_eq!(slab.live_refs(), 0);

        // >= 4 KiB TEXT + BYTEA columns automatically TOAST into SlabPort.
        let big_text = "A".repeat(8192);
        let big_bytes = vec![0xABu8; 6144];
        let big_row = vec![
            RdbValue::Int8(99),
            RdbValue::Text(big_text.clone()),
            RdbValue::Vector(vec![1.0, 2.0, 3.0]),
            RdbValue::Bytea(big_bytes.clone()),
        ];
        let enc = encode_tuple(1, &schema, &big_row, &slab).unwrap();
        assert_eq!(enc.allocated_toast_ptrs.len(), 2);
        assert_eq!(slab.live_refs(), 2);
        // Encoded KV row stays tiny (no inline 14 KiB payload!).
        assert!(enc.bytes.len() < 512);

        let dec = decode_tuple(&enc.bytes, &schema, &slab).unwrap();
        assert_eq!(dec, big_row);

        let ptrs = collect_toast_ptrs(&enc.bytes, &schema).unwrap();
        assert_eq!(ptrs.len(), 2);
        slab.release_batch(&ptrs).unwrap();
        assert_eq!(slab.live_refs(), 0);
    }
}
