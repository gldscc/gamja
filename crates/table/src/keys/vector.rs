//! Vector delta, SPFresh index, and vector extent key codecs.

use super::{
    EXTENT_REF_PREFIX, TABLE_KEY_PREFIX, append_extent_table_header, append_table_header,
    check_key_len, decode_composite_table_key, decode_pk_slash_sk, meta_key,
};
use contracts::table::{KeyScalar, TableId, TableKey};
use model::{Error, Result};

const VEC_DELTA_TAG: &[u8] = b"/vec_delta/";
const EXTENT_VEC_TAG: &[u8] = b"vec/";
const EXTENT_VRAW_TAG: &[u8] = b"vraw/";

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

/// Decodes `\x82tbl/<table_id_be>/vec_delta/<vidx_id_be>/<pk_ord>/<sk_ord>`.
pub fn decode_vec_delta_key(table_id: TableId, vidx_id: u32, raw: &[u8]) -> Result<TableKey> {
    let prefix = vec_delta_index_prefix(table_id, vidx_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("vec_delta key prefix mismatch".into()))?;
    decode_pk_slash_sk(rest)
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

/// Decodes `\x82tbl/<table_id_be>/meta/spfresh_map/<vidx_id_be>/<comp_key>` into `TableKey`.
pub fn decode_spfresh_map_key(table_id: TableId, vidx_id: u32, raw: &[u8]) -> Result<TableKey> {
    let prefix = spfresh_map_prefix(table_id, vidx_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("spfresh_map key prefix mismatch".into()))?;
    decode_composite_table_key(rest)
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
