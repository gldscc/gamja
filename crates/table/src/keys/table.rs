//! Row, LSI, GSI, TTL, CDC, and composite table key codecs.

use super::{
    check_key_len, decode_fixed_suffix, decode_order_key, decode_pk_slash_sk, indexed_header,
    indexed_pk_prefix, prefix_end, table_header,
};
use contracts::table::{KeyScalar, TableId, TableKey};
use model::{Error, Result, binary::read_u64_be};

const ROW_TAG: &[u8] = b"/row/";
const LSI_TAG: &[u8] = b"/lsi/";
const GSI_TAG: &[u8] = b"/gsi/";
const TTL_TAG: &[u8] = b"/ttl/";
const CDC_TAG: &[u8] = b"/cdc/";
const MIG_TAG: &[u8] = b"/mig/";
const MIG_REL_TAG: &[u8] = b"/mig_rel/";

/// Returns `\x82tbl/<table_id_be>/row/`.
pub fn row_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[ROW_TAG], 0)
}

/// Returns `\x82tbl/<table_id_be>/row/<pk_ord>/`.
pub fn row_pk_prefix(table_id: TableId, pk: &KeyScalar) -> Result<Vec<u8>> {
    let pk_ord = pk.encode_order_key()?;
    table_header(table_id, &[ROW_TAG, &pk_ord, b"/"], 0)
}

/// Returns `\x82tbl/<table_id_be>/row/<pk_ord>/<sk_ord>`.
pub fn row_key(table_id: TableId, key: &TableKey) -> Result<Vec<u8>> {
    key.validate()?;
    let mut out = row_pk_prefix(table_id, &key.pk)?;
    if let Some(sk) = &key.sk {
        out.extend_from_slice(&sk.encode_order_key()?);
    }
    check_key_len(out.len())?;
    Ok(out)
}

/// Returns `\x82tbl/<table_id_be>/lsi/`.
pub fn lsi_table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[LSI_TAG], 0)
}

/// Returns `\x82tbl/<table_id_be>/lsi/<lsi_id_be>/`.
pub fn lsi_index_prefix(table_id: TableId, lsi_id: u32) -> Result<Vec<u8>> {
    indexed_header(table_id, &[LSI_TAG], lsi_id, 0)
}

/// Returns `\x82tbl/<table_id_be>/lsi/<lsi_id_be>/<pk_ord>/`.
pub fn lsi_pk_prefix(table_id: TableId, lsi_id: u32, pk: &KeyScalar) -> Result<Vec<u8>> {
    indexed_pk_prefix(table_id, LSI_TAG, lsi_id, pk)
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
    check_key_len(out.len())?;
    Ok(out)
}

/// Returns `\x82tbl/<table_id_be>/gsi/`.
pub fn gsi_table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[GSI_TAG], 0)
}

/// Returns `\x82tbl/<table_id_be>/gsi/<gsi_id_be>/`.
pub fn gsi_index_prefix(table_id: TableId, gsi_id: u32) -> Result<Vec<u8>> {
    indexed_header(table_id, &[GSI_TAG], gsi_id, 0)
}

/// Returns `\x82tbl/<table_id_be>/gsi/<gsi_id_be>/<gsi_pk_ord>/`.
pub fn gsi_pk_prefix(table_id: TableId, gsi_id: u32, gsi_pk: &KeyScalar) -> Result<Vec<u8>> {
    indexed_pk_prefix(table_id, GSI_TAG, gsi_id, gsi_pk)
}

/// Returns `\x82tbl/<table_id_be>/gsi/<gsi_id_be>/<gsi_pk_ord>/<gsi_sk_ord>/<base_pk_ord>/<base_sk_ord>`.
///
/// When the GSI has no sort key, `<gsi_sk_ord>` is empty (separating `<gsi_pk_ord>` and
/// `<base_pk_ord>` with `//`). When the base table has no sort key, `<base_sk_ord>` is empty.
pub fn gsi_key(
    table_id: TableId,
    gsi_id: u32,
    gsi_pk: &KeyScalar,
    gsi_sk: Option<&KeyScalar>,
    base_key: &TableKey,
) -> Result<Vec<u8>> {
    base_key.validate()?;
    let mut out = gsi_pk_prefix(table_id, gsi_id, gsi_pk)?;
    if let Some(sk) = gsi_sk {
        out.extend_from_slice(&sk.encode_order_key()?);
    }
    out.push(b'/');
    out.extend_from_slice(&base_key.pk.encode_order_key()?);
    out.push(b'/');
    if let Some(base_sk) = &base_key.sk {
        out.extend_from_slice(&base_sk.encode_order_key()?);
    }
    check_key_len(out.len())?;
    Ok(out)
}

/// Returns `\x82tbl/<table_id_be>/ttl/`.
pub fn ttl_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[TTL_TAG], 0)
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
    check_key_len(out.len())?;
    Ok(out)
}

/// Returns `\x82tbl/<table_id_be>/cdc/`.
pub fn cdc_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[CDC_TAG], 0)
}

/// Returns `\x82tbl/<table_id_be>/cdc/<seq_be>`.
pub fn cdc_key(table_id: TableId, seq: u64) -> Result<Vec<u8>> {
    table_header(table_id, &[CDC_TAG, &seq.to_be_bytes()], 0)
}

/// Returns `\x82tbl/<table_id_be>/mig/`.
pub fn mig_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[MIG_TAG], 0)
}

/// Returns `\x82tbl/<table_id_be>/mig/<pk_ord>/<sk_ord>`.
pub fn mig_key(table_id: TableId, key: &TableKey) -> Result<Vec<u8>> {
    key.validate()?;
    let pk_ord = key.pk.encode_order_key()?;
    let mut out = table_header(table_id, &[MIG_TAG, &pk_ord, b"/"], 0)?;
    if let Some(sk) = &key.sk {
        out.extend_from_slice(&sk.encode_order_key()?);
    }
    check_key_len(out.len())?;
    Ok(out)
}

/// Decodes `\x82tbl/<table_id_be>/mig/<pk_ord>/<sk_ord>` into `TableKey`.
pub fn decode_mig_key(table_id: TableId, raw: &[u8]) -> Result<TableKey> {
    let prefix = mig_prefix(table_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("mig key prefix mismatch".into()))?;
    decode_pk_slash_sk(rest)
}

/// Returns `\x82tbl/<table_id_be>/mig_rel/`.
pub fn mig_release_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[MIG_REL_TAG], 0)
}

/// Returns `\x82tbl/<table_id_be>/mig_rel/<seq_be>`.
pub fn mig_release_key(table_id: TableId, seq: u64) -> Result<Vec<u8>> {
    table_header(table_id, &[MIG_REL_TAG, &seq.to_be_bytes()], 0)
}

/// Decodes `\x82tbl/<table_id_be>/mig_rel/<seq_be>` into its `u64` sequence number.
pub fn decode_mig_release_key(table_id: TableId, raw: &[u8]) -> Result<u64> {
    decode_fixed_suffix(
        raw,
        &mig_release_prefix(table_id)?,
        "mig_rel sequence key",
        read_u64_be,
    )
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

/// Decodes `\x82tbl/<table_id_be>/gsi/<gsi_id_be>/<gsi_pk_ord>/<gsi_sk_ord>/<base_pk_ord>/<base_sk_ord>`.
pub fn decode_gsi_key(
    table_id: TableId,
    gsi_id: u32,
    raw: &[u8],
) -> Result<(KeyScalar, Option<KeyScalar>, TableKey)> {
    let prefix = gsi_index_prefix(table_id, gsi_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("gsi key prefix mismatch".into()))?;
    let (gsi_pk, rest) = decode_order_key(rest)?;
    let rest = rest
        .strip_prefix(b"/")
        .ok_or_else(|| Error::Corruption("gsi key missing gsi_pk separator".into()))?;
    let (gsi_sk, rest) = if let Some(after_empty) = rest.strip_prefix(b"/") {
        (None, after_empty)
    } else {
        let (sk, rem) = decode_order_key(rest)?;
        let rem = rem
            .strip_prefix(b"/")
            .ok_or_else(|| Error::Corruption("gsi key missing gsi_sk separator".into()))?;
        (Some(sk), rem)
    };
    let base_key = decode_pk_slash_sk(rest)?;
    Ok((gsi_pk, gsi_sk, base_key))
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
    let ts = read_u64_be(&rest[..8])?;
    let key = decode_pk_slash_sk(&rest[9..])?;
    Ok((ts, key))
}

/// Decodes `\x82tbl/<table_id_be>/cdc/<seq_be>`.
pub fn decode_cdc_key(table_id: TableId, raw: &[u8]) -> Result<u64> {
    decode_fixed_suffix(raw, &cdc_prefix(table_id)?, "cdc sequence key", read_u64_be)
}
