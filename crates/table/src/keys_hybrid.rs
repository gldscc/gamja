//! Composite key helpers for hybrid sparse, payload, multi-vector, and doc-ID indexes.

use crate::keys::{EXTENT_REF_PREFIX, TABLE_KEY_PREFIX, meta_key};
use contracts::table::TableId;
use model::{Error, Result};

/// Fixed bucket count sharding sparse term posting lists into bounded 1-hop `\x82ext/svec/` extents.
pub const SPARSE_EXTENT_BUCKETS: u32 = 32;

const PAYLOAD_DOC_TAG: &[u8] = b"/payload_doc/";
const EXTENT_SPARSE_TAG: &[u8] = b"svec/";
const EXTENT_MV_TAG: &[u8] = b"mv/";

/// Maps a deterministic 32-bit `term_id` to its sharded sparse posting extent bucket.
#[inline]
pub const fn sparse_bucket_id(term_id: u32) -> u32 {
    term_id % SPARSE_EXTENT_BUCKETS
}

fn check_len(key: Vec<u8>) -> Result<Vec<u8>> {
    if key.len() > volume::tree::MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "encoded hybrid index key exceeds volume max key bytes",
        ));
    }
    Ok(key)
}

fn append_extent_header(buf: &mut Vec<u8>, tag: &[u8], table_id: TableId) -> Result<()> {
    table_id.validate()?;
    buf.extend_from_slice(EXTENT_REF_PREFIX);
    buf.extend_from_slice(tag);
    buf.extend_from_slice(&table_id.get().to_be_bytes());
    buf.push(b'/');
    Ok(())
}

/// Returns `\x82tbl/<table_id_be>/meta/doc_seq`.
pub fn doc_seq_key(table_id: TableId) -> Result<Vec<u8>> {
    meta_key(table_id, b"doc_seq")
}

/// Returns `\x82tbl/<table_id_be>/meta/doc_map/`.
pub fn doc_map_prefix(table_id: TableId) -> Result<Vec<u8>> {
    meta_key(table_id, b"doc_map/")
}

/// Returns `\x82tbl/<table_id_be>/meta/doc_map/<comp_key>`.
pub fn doc_map_key(table_id: TableId, comp_key: &[u8]) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(8 + comp_key.len());
    suffix.extend_from_slice(b"doc_map/");
    suffix.extend_from_slice(comp_key);
    meta_key(table_id, &suffix)
}

/// Returns `\x82tbl/<table_id_be>/meta/doc_key/`.
pub fn doc_key_prefix(table_id: TableId) -> Result<Vec<u8>> {
    meta_key(table_id, b"doc_key/")
}

/// Returns `\x82tbl/<table_id_be>/meta/doc_key/<doc_id_be>`.
pub fn doc_key_by_id(table_id: TableId, doc_id: u32) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(12);
    suffix.extend_from_slice(b"doc_key/");
    suffix.extend_from_slice(&doc_id.to_be_bytes());
    meta_key(table_id, &suffix)
}

/// Decodes `doc_id` from `\x82tbl/<table_id_be>/meta/doc_key/<doc_id_be>`.
pub fn decode_doc_key_id(table_id: TableId, raw: &[u8]) -> Result<u32> {
    let prefix = doc_key_prefix(table_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("doc_key prefix mismatch".into()))?;
    if rest.len() != 4 {
        return Err(Error::Corruption("invalid doc_key id length".into()));
    }
    Ok(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]))
}

/// Returns `\x82tbl/<table_id_be>/meta/sparse_meta/<sidx_id_be>`.
pub fn sparse_meta_key(table_id: TableId, sidx_id: u32) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(16);
    suffix.extend_from_slice(b"sparse_meta/");
    suffix.extend_from_slice(&sidx_id.to_be_bytes());
    meta_key(table_id, &suffix)
}

/// Returns `\x82tbl/<table_id_be>/meta/sparse_cold/<sidx_id_hex>`.
pub fn sparse_cold_meta_key(table_id: TableId, sidx_id: u32) -> Result<Vec<u8>> {
    meta_key(table_id, format!("sparse_cold/{sidx_id:08x}").as_bytes())
}

/// Returns `\x82tbl/<table_id_be>/meta/sparse_doc/<sidx_id_be>/`.
pub fn sparse_doc_prefix(table_id: TableId, sidx_id: u32) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(16);
    suffix.extend_from_slice(b"sparse_doc/");
    suffix.extend_from_slice(&sidx_id.to_be_bytes());
    suffix.push(b'/');
    meta_key(table_id, &suffix)
}

/// Returns `\x82tbl/<table_id_be>/meta/sparse_doc/<sidx_id_be>/<doc_id_be>`.
pub fn sparse_doc_key(table_id: TableId, sidx_id: u32, doc_id: u32) -> Result<Vec<u8>> {
    let mut out = sparse_doc_prefix(table_id, sidx_id)?;
    out.extend_from_slice(&doc_id.to_be_bytes());
    check_len(out)
}

/// Decodes `doc_id` from `\x82tbl/<table_id_be>/meta/sparse_doc/<sidx_id_be>/<doc_id_be>`.
pub fn decode_sparse_doc_id(table_id: TableId, sidx_id: u32, raw: &[u8]) -> Result<u32> {
    let prefix = sparse_doc_prefix(table_id, sidx_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("sparse_doc prefix mismatch".into()))?;
    if rest.len() != 4 {
        return Err(Error::Corruption("invalid sparse_doc id length".into()));
    }
    Ok(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]))
}

/// Returns `\x82ext/svec/<table_id_be>/`.
pub fn sparse_extent_table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(EXTENT_REF_PREFIX.len() + EXTENT_SPARSE_TAG.len() + 9);
    append_extent_header(&mut out, EXTENT_SPARSE_TAG, table_id)?;
    Ok(out)
}

/// Returns `\x82ext/svec/<table_id_be>/<sidx_id_be>/`.
pub fn sparse_extent_index_prefix(table_id: TableId, sidx_id: u32) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(EXTENT_REF_PREFIX.len() + EXTENT_SPARSE_TAG.len() + 14);
    append_extent_header(&mut out, EXTENT_SPARSE_TAG, table_id)?;
    out.extend_from_slice(&sidx_id.to_be_bytes());
    out.push(b'/');
    Ok(out)
}

/// Returns `\x82ext/svec/<table_id_be>/<sidx_id_be>/<bucket_id_be>`.
pub fn sparse_extent_key(table_id: TableId, sidx_id: u32, bucket_id: u32) -> Result<Vec<u8>> {
    let mut out = sparse_extent_index_prefix(table_id, sidx_id)?;
    out.extend_from_slice(&bucket_id.to_be_bytes());
    check_len(out)
}

/// Decodes `bucket_id` from `\x82ext/svec/<table_id_be>/<sidx_id_be>/<bucket_id_be>`.
pub fn decode_sparse_extent_bucket_id(table_id: TableId, sidx_id: u32, raw: &[u8]) -> Result<u32> {
    let prefix = sparse_extent_index_prefix(table_id, sidx_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("sparse extent prefix mismatch".into()))?;
    if rest.len() != 4 {
        return Err(Error::Corruption(
            "invalid sparse extent bucket length".into(),
        ));
    }
    Ok(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]))
}

/// Returns `\x82tbl/<table_id_be>/meta/payload_ver`.
pub fn payload_ver_key(table_id: TableId) -> Result<Vec<u8>> {
    meta_key(table_id, b"payload_ver")
}

/// Returns `\x82tbl/<table_id_be>/payload_doc/`.
pub fn payload_doc_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_id.validate()?;
    let mut out = Vec::with_capacity(TABLE_KEY_PREFIX.len() + 8 + PAYLOAD_DOC_TAG.len());
    out.extend_from_slice(TABLE_KEY_PREFIX);
    out.extend_from_slice(&table_id.get().to_be_bytes());
    out.extend_from_slice(PAYLOAD_DOC_TAG);
    Ok(out)
}

/// Returns `\x82tbl/<table_id_be>/payload_doc/<doc_id_be>`.
pub fn payload_doc_key(table_id: TableId, doc_id: u32) -> Result<Vec<u8>> {
    let mut out = payload_doc_prefix(table_id)?;
    out.extend_from_slice(&doc_id.to_be_bytes());
    check_len(out)
}

/// Decodes `doc_id` from `\x82tbl/<table_id_be>/payload_doc/<doc_id_be>`.
pub fn decode_payload_doc_id(table_id: TableId, raw: &[u8]) -> Result<u32> {
    let prefix = payload_doc_prefix(table_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("payload_doc prefix mismatch".into()))?;
    if rest.len() != 4 {
        return Err(Error::Corruption("invalid payload_doc id length".into()));
    }
    Ok(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]))
}

/// Returns `\x82tbl/<table_id_be>/meta/mv_ver/<mv_id_be>`.
pub fn mv_ver_key(table_id: TableId, mv_id: u32) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(11);
    suffix.extend_from_slice(b"mv_ver/");
    suffix.extend_from_slice(&mv_id.to_be_bytes());
    meta_key(table_id, &suffix)
}

/// Returns `\x82ext/mv/<table_id_be>/`.
pub fn mv_extent_table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(EXTENT_REF_PREFIX.len() + EXTENT_MV_TAG.len() + 9);
    append_extent_header(&mut out, EXTENT_MV_TAG, table_id)?;
    Ok(out)
}

/// Returns `\x82ext/mv/<table_id_be>/<mv_id_be>/`.
pub fn mv_extent_index_prefix(table_id: TableId, mv_id: u32) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(EXTENT_REF_PREFIX.len() + EXTENT_MV_TAG.len() + 14);
    append_extent_header(&mut out, EXTENT_MV_TAG, table_id)?;
    out.extend_from_slice(&mv_id.to_be_bytes());
    out.push(b'/');
    Ok(out)
}

/// Returns `\x82ext/mv/<table_id_be>/<mv_id_be>/<doc_id_be>`.
pub fn mv_extent_key(table_id: TableId, mv_id: u32, doc_id: u32) -> Result<Vec<u8>> {
    let mut out = mv_extent_index_prefix(table_id, mv_id)?;
    out.extend_from_slice(&doc_id.to_be_bytes());
    check_len(out)
}

/// Decodes `doc_id` from `\x82ext/mv/<table_id_be>/<mv_id_be>/<doc_id_be>`.
pub fn decode_mv_extent_doc_id(table_id: TableId, mv_id: u32, raw: &[u8]) -> Result<u32> {
    let prefix = mv_extent_index_prefix(table_id, mv_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("mv extent prefix mismatch".into()))?;
    if rest.len() != 4 {
        return Err(Error::Corruption("invalid mv extent doc_id length".into()));
    }
    Ok(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]))
}
