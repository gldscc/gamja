//! Order-preserving big-endian composite keys for `volume::Store` table storage.
//!
//! All keys share the `\x82tbl/` namespace prefix (disjoint from `\x80pool/`, `\x81pool/`,
//! `\x82pool/`, and `KV01` prefixes) and use prefix-free scalar encodings from
//! `contracts::table` so variable-length keys never collide on prefix boundaries.

use contracts::table::{
    KeyScalar, MAX_NUMBER_EXPONENT, MAX_NUMBER_STR_BYTES, TableId, TableKey,
    encode_canonical_number,
};
use model::{Error, Result};

pub use crate::keys_hybrid::*;

/// Reserved `volume::Store` keyspace prefix for all table engine records.
pub const TABLE_KEY_PREFIX: &[u8] = b"\x82tbl/";
/// Reserved `volume::Store` 1-hop physical extent prefix (`b"\x82ext/"`).
pub const EXTENT_REF_PREFIX: &[u8] = volume::extent::EXTENT_REF_PREFIX;

const META_TAG: &[u8] = b"/meta/";
const ROW_TAG: &[u8] = b"/row/";
const LSI_TAG: &[u8] = b"/lsi/";
const VEC_DELTA_TAG: &[u8] = b"/vec_delta/";
const EXTENT_VEC_TAG: &[u8] = b"vec/";
const EXTENT_VRAW_TAG: &[u8] = b"vraw/";
const TTL_TAG: &[u8] = b"/ttl/";
const CDC_TAG: &[u8] = b"/cdc/";

/// Derives a deterministic 32-bit index identifier from an index name.
pub fn deterministic_index_id(name: &str) -> u32 {
    let digest = blake3::hash(name.as_bytes());
    let bytes = digest.as_bytes();
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Computes the exclusive lexicographical upper bound for all keys starting with `prefix`.
pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    for idx in (0..end.len()).rev() {
        if end[idx] != u8::MAX {
            end[idx] += 1;
            end.truncate(idx + 1);
            return Some(end);
        }
    }
    None
}

fn check_key_len(key: Vec<u8>) -> Result<Vec<u8>> {
    if key.len() > volume::tree::MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "encoded table key exceeds volume max key bytes",
        ));
    }
    Ok(key)
}

fn append_table_header(buf: &mut Vec<u8>, table_id: TableId, tag: &[u8]) -> Result<()> {
    table_id.validate()?;
    buf.extend_from_slice(TABLE_KEY_PREFIX);
    buf.extend_from_slice(&table_id.get().to_be_bytes());
    buf.extend_from_slice(tag);
    Ok(())
}

/// Returns the table root prefix `\x82tbl/<table_id_be>`.
pub fn table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_id.validate()?;
    let mut out = Vec::with_capacity(TABLE_KEY_PREFIX.len() + 8);
    out.extend_from_slice(TABLE_KEY_PREFIX);
    out.extend_from_slice(&table_id.get().to_be_bytes());
    Ok(out)
}

/// Returns the global metadata prefix `\x82tbl/<0u64_be>/meta/` (reserved outside valid user `TableId`s).
pub fn global_meta_prefix() -> Vec<u8> {
    let mut out = Vec::with_capacity(TABLE_KEY_PREFIX.len() + 8 + META_TAG.len());
    out.extend_from_slice(TABLE_KEY_PREFIX);
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(META_TAG);
    out
}

/// Builds a global metadata key `\x82tbl/<0u64_be>/meta/<suffix>`.
pub fn global_meta_key(suffix: &[u8]) -> Result<Vec<u8>> {
    let mut out = global_meta_prefix();
    out.extend_from_slice(suffix);
    check_key_len(out)
}

/// Returns `\x82tbl/<table_id_be>/meta/`.
pub fn meta_prefix(table_id: TableId) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(TABLE_KEY_PREFIX.len() + 8 + META_TAG.len());
    append_table_header(&mut out, table_id, META_TAG)?;
    Ok(out)
}

/// Builds `\x82tbl/<table_id_be>/meta/<suffix>`.
pub fn meta_key(table_id: TableId, suffix: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(TABLE_KEY_PREFIX.len() + 8 + META_TAG.len() + suffix.len());
    append_table_header(&mut out, table_id, META_TAG)?;
    out.extend_from_slice(suffix);
    check_key_len(out)
}

/// Returns `\x82tbl/<table_id_be>/row/`.
pub fn row_prefix(table_id: TableId) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(TABLE_KEY_PREFIX.len() + 8 + ROW_TAG.len());
    append_table_header(&mut out, table_id, ROW_TAG)?;
    Ok(out)
}

/// Returns `\x82tbl/<table_id_be>/row/<pk_ord>/`.
pub fn row_pk_prefix(table_id: TableId, pk: &KeyScalar) -> Result<Vec<u8>> {
    let pk_ord = pk.encode_order_key()?;
    let mut out = Vec::with_capacity(TABLE_KEY_PREFIX.len() + 8 + ROW_TAG.len() + pk_ord.len() + 1);
    append_table_header(&mut out, table_id, ROW_TAG)?;
    out.extend_from_slice(&pk_ord);
    out.push(b'/');
    check_key_len(out)
}

/// Returns `\x82tbl/<table_id_be>/row/<pk_ord>/<sk_ord>`.
pub fn row_key(table_id: TableId, key: &TableKey) -> Result<Vec<u8>> {
    key.validate()?;
    let mut out = row_pk_prefix(table_id, &key.pk)?;
    if let Some(sk) = &key.sk {
        out.extend_from_slice(&sk.encode_order_key()?);
    }
    check_key_len(out)
}

/// Returns `\x82tbl/<table_id_be>/lsi/<lsi_id_be>/`.
pub fn lsi_index_prefix(table_id: TableId, lsi_id: u32) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(TABLE_KEY_PREFIX.len() + 8 + LSI_TAG.len() + 5);
    append_table_header(&mut out, table_id, LSI_TAG)?;
    out.extend_from_slice(&lsi_id.to_be_bytes());
    out.push(b'/');
    Ok(out)
}

/// Returns `\x82tbl/<table_id_be>/lsi/<lsi_id_be>/<pk_ord>/`.
pub fn lsi_pk_prefix(table_id: TableId, lsi_id: u32, pk: &KeyScalar) -> Result<Vec<u8>> {
    let pk_ord = pk.encode_order_key()?;
    let mut out = lsi_index_prefix(table_id, lsi_id)?;
    out.extend_from_slice(&pk_ord);
    out.push(b'/');
    check_key_len(out)
}

/// Returns `\x82tbl/<table_id_be>/lsi/<lsi_id_be>/<pk_ord>/<lsi_sk_ord>/<base_sk_ord>`.
pub fn lsi_key(
    table_id: TableId,
    lsi_id: u32,
    pk: &KeyScalar,
    lsi_sk: &KeyScalar,
    base_sk: &KeyScalar,
) -> Result<Vec<u8>> {
    let mut out = lsi_pk_prefix(table_id, lsi_id, pk)?;
    out.extend_from_slice(&lsi_sk.encode_order_key()?);
    out.push(b'/');
    out.extend_from_slice(&base_sk.encode_order_key()?);
    check_key_len(out)
}

/// Returns `\x82tbl/<table_id_be>/vec_delta/<vidx_id_be>/`.
pub fn vec_delta_index_prefix(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(TABLE_KEY_PREFIX.len() + 8 + VEC_DELTA_TAG.len() + 5);
    append_table_header(&mut out, table_id, VEC_DELTA_TAG)?;
    out.extend_from_slice(&vidx_id.to_be_bytes());
    out.push(b'/');
    Ok(out)
}

/// Returns `\x82tbl/<table_id_be>/vec_delta/<vidx_id_be>/<pk_ord>/`.
pub fn vec_delta_pk_prefix(table_id: TableId, vidx_id: u32, pk: &KeyScalar) -> Result<Vec<u8>> {
    let pk_ord = pk.encode_order_key()?;
    let mut out = vec_delta_index_prefix(table_id, vidx_id)?;
    out.extend_from_slice(&pk_ord);
    out.push(b'/');
    check_key_len(out)
}

/// Returns `\x82tbl/<table_id_be>/vec_delta/<vidx_id_be>/<pk_ord>/<sk_ord>`.
pub fn vec_delta_key(table_id: TableId, vidx_id: u32, key: &TableKey) -> Result<Vec<u8>> {
    key.validate()?;
    let mut out = vec_delta_pk_prefix(table_id, vidx_id, &key.pk)?;
    if let Some(sk) = &key.sk {
        out.extend_from_slice(&sk.encode_order_key()?);
    }
    check_key_len(out)
}

fn append_extent_table_header(buf: &mut Vec<u8>, tag: &[u8], table_id: TableId) -> Result<()> {
    table_id.validate()?;
    buf.extend_from_slice(EXTENT_REF_PREFIX);
    buf.extend_from_slice(tag);
    buf.extend_from_slice(&table_id.get().to_be_bytes());
    buf.push(b'/');
    Ok(())
}

/// Returns `\x82ext/vec/<table_id_be>/`.
pub fn vec_list_extent_table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(EXTENT_REF_PREFIX.len() + EXTENT_VEC_TAG.len() + 9);
    append_extent_table_header(&mut out, EXTENT_VEC_TAG, table_id)?;
    Ok(out)
}

/// Returns `\x82ext/vec/<table_id_be>/<vidx_id_be>/`.
pub fn vec_list_extent_index_prefix(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(EXTENT_REF_PREFIX.len() + EXTENT_VEC_TAG.len() + 14);
    append_extent_table_header(&mut out, EXTENT_VEC_TAG, table_id)?;
    out.extend_from_slice(&vidx_id.to_be_bytes());
    out.push(b'/');
    Ok(out)
}

/// Returns `\x82ext/vec/<table_id_be>/<vidx_id_be>/<list_id_be>`.
pub fn vec_list_extent_key(table_id: TableId, vidx_id: u32, list_id: u32) -> Result<Vec<u8>> {
    let mut out = vec_list_extent_index_prefix(table_id, vidx_id)?;
    out.extend_from_slice(&list_id.to_be_bytes());
    check_key_len(out)
}

/// Returns `\x82ext/vraw/<table_id_be>/`.
pub fn vec_raw_extent_table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(EXTENT_REF_PREFIX.len() + EXTENT_VRAW_TAG.len() + 9);
    append_extent_table_header(&mut out, EXTENT_VRAW_TAG, table_id)?;
    Ok(out)
}

/// Returns `\x82ext/vraw/<table_id_be>/<vidx_id_be>/`.
pub fn vec_raw_extent_index_prefix(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(EXTENT_REF_PREFIX.len() + EXTENT_VRAW_TAG.len() + 14);
    append_extent_table_header(&mut out, EXTENT_VRAW_TAG, table_id)?;
    out.extend_from_slice(&vidx_id.to_be_bytes());
    out.push(b'/');
    Ok(out)
}

/// Returns `\x82ext/vraw/<table_id_be>/<vidx_id_be>/<list_id_be>`.
pub fn vec_raw_extent_key(table_id: TableId, vidx_id: u32, list_id: u32) -> Result<Vec<u8>> {
    let mut out = vec_raw_extent_index_prefix(table_id, vidx_id)?;
    out.extend_from_slice(&list_id.to_be_bytes());
    check_key_len(out)
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_cold/<vidx_id_hex>`.
pub fn spfresh_cold_meta_key(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    meta_key(table_id, format!("spfresh_cold/{vidx_id:08x}").as_bytes())
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_dir/<vidx_id_be>`.
pub fn spfresh_dir_key(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(12 + 4);
    suffix.extend_from_slice(b"spfresh_dir/");
    suffix.extend_from_slice(&vidx_id.to_be_bytes());
    meta_key(table_id, &suffix)
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_map/<vidx_id_be>/`.
pub fn spfresh_map_prefix(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(12 + 5);
    suffix.extend_from_slice(b"spfresh_map/");
    suffix.extend_from_slice(&vidx_id.to_be_bytes());
    suffix.push(b'/');
    meta_key(table_id, &suffix)
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_map/<vidx_id_be>/<pk_ord>`.
pub fn spfresh_map_pk_prefix(table_id: TableId, vidx_id: u32, pk: &KeyScalar) -> Result<Vec<u8>> {
    let pk_ord = pk.encode_order_key()?;
    let mut out = spfresh_map_prefix(table_id, vidx_id)?;
    out.extend_from_slice(&pk_ord);
    check_key_len(out)
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_map/<vidx_id_be>/<comp_key>`.
pub fn spfresh_map_key(table_id: TableId, vidx_id: u32, comp_key: &[u8]) -> Result<Vec<u8>> {
    let mut out = spfresh_map_prefix(table_id, vidx_id)?;
    out.extend_from_slice(comp_key);
    check_key_len(out)
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_id/<vidx_id_be>/`.
pub fn spfresh_id_prefix(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(11 + 5);
    suffix.extend_from_slice(b"spfresh_id/");
    suffix.extend_from_slice(&vidx_id.to_be_bytes());
    suffix.push(b'/');
    meta_key(table_id, &suffix)
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_id/<vidx_id_be>/<id_be>`.
pub fn spfresh_id_key(table_id: TableId, vidx_id: u32, id: u64) -> Result<Vec<u8>> {
    let mut out = spfresh_id_prefix(table_id, vidx_id)?;
    out.extend_from_slice(&id.to_be_bytes());
    Ok(out)
}

/// Returns `\x82tbl/<table_id_be>/ttl/`.
pub fn ttl_prefix(table_id: TableId) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(TABLE_KEY_PREFIX.len() + 8 + TTL_TAG.len());
    append_table_header(&mut out, table_id, TTL_TAG)?;
    Ok(out)
}

/// Returns exclusive upper bound for TTL keys with `expire_ts <= now_secs`.
pub fn ttl_upper_bound(table_id: TableId, now_secs: u64) -> Result<Vec<u8>> {
    let mut prefix = ttl_prefix(table_id)?;
    prefix.extend_from_slice(&now_secs.to_be_bytes());
    prefix.push(b'/');
    prefix_end(&prefix).ok_or_else(|| Error::Corruption("ttl prefix overflow".into()))
}

/// Returns `\x82tbl/<table_id_be>/ttl/<expire_ts_be>/<pk_ord>/<sk_ord>`.
pub fn ttl_key(table_id: TableId, expire_ts_secs: u64, key: &TableKey) -> Result<Vec<u8>> {
    key.validate()?;
    let mut out = ttl_prefix(table_id)?;
    out.extend_from_slice(&expire_ts_secs.to_be_bytes());
    out.push(b'/');
    out.extend_from_slice(&key.pk.encode_order_key()?);
    out.push(b'/');
    if let Some(sk) = &key.sk {
        out.extend_from_slice(&sk.encode_order_key()?);
    }
    check_key_len(out)
}

/// Returns `\x82tbl/<table_id_be>/cdc/`.
pub fn cdc_prefix(table_id: TableId) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(TABLE_KEY_PREFIX.len() + 8 + CDC_TAG.len());
    append_table_header(&mut out, table_id, CDC_TAG)?;
    Ok(out)
}

/// Returns `\x82tbl/<table_id_be>/cdc/<seq_be>`.
pub fn cdc_key(table_id: TableId, seq: u64) -> Result<Vec<u8>> {
    let mut out = cdc_prefix(table_id)?;
    out.extend_from_slice(&seq.to_be_bytes());
    Ok(out)
}

/// Encodes a `String` or `Binary` `KeyScalar` without its trailing terminator for `begins_with` scans.
pub fn encode_scalar_prefix(scalar: &KeyScalar) -> Result<Vec<u8>> {
    scalar.validate()?;
    let mut encoded = scalar.encode_order_key()?;
    match scalar {
        KeyScalar::String(_) | KeyScalar::Binary(_) => {
            if encoded.len() < 3 || !encoded.ends_with(&[0x00, 0x00]) {
                return Err(Error::Corruption(
                    "unexpected escaped scalar terminator".into(),
                ));
            }
            encoded.truncate(encoded.len() - 2);
            Ok(encoded)
        }
        KeyScalar::Number(_) => Err(Error::InvalidArgument(
            "begins_with prefix is only supported for String and Binary keys",
        )),
    }
}

/// Decodes one order-encoded `KeyScalar` from `input`, returning `(scalar, remaining_bytes)`.
pub fn decode_order_key(input: &[u8]) -> Result<(KeyScalar, &[u8])> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| Error::Corruption("empty order-encoded key scalar".into()))?;
    match tag {
        0x10 => {
            let (raw, rem) = decode_escaped_bytes(rest)?;
            let s = String::from_utf8(raw)
                .map_err(|_| Error::Corruption("invalid UTF-8 in encoded string key".into()))?;
            Ok((KeyScalar::String(s), rem))
        }
        0x20 => {
            let (num, rem) = decode_order_number(rest)?;
            Ok((KeyScalar::Number(num), rem))
        }
        0x30 => {
            let (raw, rem) = decode_escaped_bytes(rest)?;
            Ok((KeyScalar::Binary(raw), rem))
        }
        _ => Err(Error::Corruption(format!(
            "unknown key scalar tag {tag:#x}"
        ))),
    }
}

/// Decodes `\x82tbl/<table_id_be>/row/<pk_ord>/<sk_ord>` into `TableKey`.
pub fn decode_row_key(table_id: TableId, raw: &[u8]) -> Result<TableKey> {
    let prefix = row_prefix(table_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("row key prefix mismatch".into()))?;
    decode_pk_slash_sk(rest)
}

/// Decodes `\x82tbl/<table_id_be>/lsi/<lsi_id_be>/<pk_ord>/<lsi_sk_ord>/<base_sk_ord>`.
pub fn decode_lsi_key(
    table_id: TableId,
    lsi_id: u32,
    raw: &[u8],
) -> Result<(KeyScalar, KeyScalar, KeyScalar)> {
    let prefix = lsi_index_prefix(table_id, lsi_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("lsi key prefix mismatch".into()))?;
    let (pk, rest) = decode_order_key(rest)?;
    let rest = rest
        .strip_prefix(b"/")
        .ok_or_else(|| Error::Corruption("lsi key missing pk separator".into()))?;
    let (lsi_sk, rest) = decode_order_key(rest)?;
    let rest = rest
        .strip_prefix(b"/")
        .ok_or_else(|| Error::Corruption("lsi key missing lsi_sk separator".into()))?;
    let (base_sk, rem) = decode_order_key(rest)?;
    if !rem.is_empty() {
        return Err(Error::Corruption("trailing bytes in lsi key".into()));
    }
    Ok((pk, lsi_sk, base_sk))
}

/// Decodes `\x82tbl/<table_id_be>/vec_delta/<vidx_id_be>/<pk_ord>/<sk_ord>`.
pub fn decode_vec_delta_key(table_id: TableId, vidx_id: u32, raw: &[u8]) -> Result<TableKey> {
    let prefix = vec_delta_index_prefix(table_id, vidx_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("vec_delta key prefix mismatch".into()))?;
    decode_pk_slash_sk(rest)
}

/// Decodes a prefix-free composite `TableKey` (`pk_ord || [sk_ord]`).
pub fn decode_composite_table_key(rest: &[u8]) -> Result<TableKey> {
    let (pk, rem) = decode_order_key(rest)?;
    let sk = if rem.is_empty() {
        None
    } else {
        let (sk_val, tail) = decode_order_key(rem)?;
        if !tail.is_empty() {
            return Err(Error::Corruption(
                "trailing bytes after sort key in composite table key".into(),
            ));
        }
        Some(sk_val)
    };
    let key = TableKey { pk, sk };
    key.validate()?;
    Ok(key)
}

/// Decodes `\x82tbl/<table_id_be>/meta/spfresh_map/<vidx_id_be>/<comp_key>` into `TableKey`.
pub fn decode_spfresh_map_key(table_id: TableId, vidx_id: u32, raw: &[u8]) -> Result<TableKey> {
    let prefix = spfresh_map_prefix(table_id, vidx_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("spfresh_map key prefix mismatch".into()))?;
    decode_composite_table_key(rest)
}

/// Decodes `\x82tbl/<table_id_be>/ttl/<expire_ts_be>/<pk_ord>/<sk_ord>`.
pub fn decode_ttl_key(table_id: TableId, raw: &[u8]) -> Result<(u64, TableKey)> {
    let prefix = ttl_prefix(table_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("ttl key prefix mismatch".into()))?;
    if rest.len() < 9 || rest[8] != b'/' {
        return Err(Error::Corruption("truncated ttl key timestamp".into()));
    }
    let ts = model::binary::read_u64_be(&rest[..8])?;
    let key = decode_pk_slash_sk(&rest[9..])?;
    Ok((ts, key))
}

/// Decodes `\x82tbl/<table_id_be>/cdc/<seq_be>`.
pub fn decode_cdc_key(table_id: TableId, raw: &[u8]) -> Result<u64> {
    let prefix = cdc_prefix(table_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("cdc key prefix mismatch".into()))?;
    if rest.len() != 8 {
        return Err(Error::Corruption("invalid cdc sequence key length".into()));
    }
    model::binary::read_u64_be(rest)
}

fn decode_pk_slash_sk(rest: &[u8]) -> Result<TableKey> {
    let (pk, rest) = decode_order_key(rest)?;
    let rest = rest
        .strip_prefix(b"/")
        .ok_or_else(|| Error::Corruption("key missing pk/sk separator".into()))?;
    let sk = if rest.is_empty() {
        None
    } else {
        let (sk_val, rem) = decode_order_key(rest)?;
        if !rem.is_empty() {
            return Err(Error::Corruption("trailing bytes after sort key".into()));
        }
        Some(sk_val)
    };
    let key = TableKey { pk, sk };
    key.validate()?;
    Ok(key)
}

fn decode_escaped_bytes(input: &[u8]) -> Result<(Vec<u8>, &[u8])> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < input.len() {
        let b = input[idx];
        if b == 0x00 {
            let next = *input
                .get(idx + 1)
                .ok_or_else(|| Error::Corruption("truncated escaped scalar terminator".into()))?;
            if next == 0x00 {
                return Ok((out, &input[idx + 2..]));
            } else if next == 0xFF {
                out.push(0x00);
                idx += 2;
            } else {
                return Err(Error::Corruption("invalid escaped zero sequence".into()));
            }
        } else {
            out.push(b);
            idx += 1;
        }
    }
    Err(Error::Corruption("unterminated escaped scalar".into()))
}

fn decode_order_number(input: &[u8]) -> Result<(String, &[u8])> {
    let (&sign_tag, rest) = input
        .split_first()
        .ok_or_else(|| Error::Corruption("truncated encoded number".into()))?;
    if sign_tag == 0x02 {
        return Ok(("0".to_owned(), rest));
    }
    let (negative, term, xor_mask) = match sign_tag {
        0x01 => (true, 0xFFu8, 0xFFu8),
        0x03 => (false, 0x00u8, 0x00u8),
        _ => return Err(Error::Corruption("invalid encoded number sign tag".into())),
    };
    if rest.len() < 6 {
        return Err(Error::Corruption("truncated encoded number payload".into()));
    }
    let exp_bytes = [
        rest[0] ^ xor_mask,
        rest[1] ^ xor_mask,
        rest[2] ^ xor_mask,
        rest[3] ^ xor_mask,
    ];
    let exp = (u32::from_be_bytes(exp_bytes) ^ 0x8000_0000) as i32;
    if !(-MAX_NUMBER_EXPONENT..=MAX_NUMBER_EXPONENT).contains(&exp) {
        return Err(Error::Corruption(
            "decoded number exponent out of bounds".into(),
        ));
    }
    let mut idx = 4usize;
    let mut digits = Vec::new();
    while idx < rest.len() {
        let b = rest[idx];
        if b == term {
            if digits.is_empty() {
                return Err(Error::Corruption("empty encoded number digits".into()));
            }
            let rendered = format_canonical_number(negative, exp, &digits)?;
            return Ok((rendered, &rest[idx + 1..]));
        }
        let d = b ^ xor_mask;
        if !d.is_ascii_digit() {
            return Err(Error::Corruption("invalid encoded number digit".into()));
        }
        digits.push(d);
        idx += 1;
    }
    Err(Error::Corruption("unterminated encoded number".into()))
}

fn format_canonical_number(negative: bool, exp: i32, digits: &[u8]) -> Result<String> {
    if digits.len() > MAX_NUMBER_STR_BYTES {
        return Err(Error::Corruption(
            "decoded number exceeds max length".into(),
        ));
    }
    let sign = if negative { "-" } else { "" };
    let digits_str = std::str::from_utf8(digits)
        .map_err(|_| Error::Corruption("non-UTF8 digits in number".into()))?;
    let mut out = if exp > 0 && (exp as usize) == digits.len() {
        format!("{sign}{digits_str}")
    } else if exp > 0 && (exp as usize) < digits.len() {
        let split = exp as usize;
        format!("{sign}{}.{}", &digits_str[..split], &digits_str[split..])
    } else if exp <= 0 && ((-exp) as usize) + digits.len() + 2 + sign.len() <= MAX_NUMBER_STR_BYTES
    {
        let zeros = "0".repeat((-exp) as usize);
        format!("{sign}0.{zeros}{digits_str}")
    } else if digits.len() == 1 {
        format!("{sign}{digits_str}e{}", exp - 1)
    } else {
        format!(
            "{sign}{}.{}e{}",
            &digits_str[..1],
            &digits_str[1..],
            exp - 1
        )
    };
    if out.len() > MAX_NUMBER_STR_BYTES {
        out = format!("{sign}0.{digits_str}e{exp}");
    }
    // Verify canonical roundtrip via contracts::table::encode_canonical_number.
    let mut check = Vec::new();
    encode_canonical_number(&out, &mut check)?;
    Ok(out)
}
