//! Row, LSI, TTL, CDC, and composite table key codecs.

use super::{
    TABLE_KEY_PREFIX, append_table_header, check_key_len, decode_order_key, decode_pk_slash_sk,
    prefix_end,
};
use contracts::table::{KeyScalar, TableId, TableKey};
use model::{Error, Result};

const ROW_TAG: &[u8] = b"/row/";
const LSI_TAG: &[u8] = b"/lsi/";
const TTL_TAG: &[u8] = b"/ttl/";
const CDC_TAG: &[u8] = b"/cdc/";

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
