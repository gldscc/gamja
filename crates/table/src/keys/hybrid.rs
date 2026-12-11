//! Composite key helpers for hybrid sparse, payload, multi-vector, and doc-ID indexes.

use super::{
    META_TAG, decode_fixed_suffix, indexed_header, indexed_u32_key, meta_key, table_header,
};
use contracts::table::TableId;
use model::{Result, binary::read_u32_be};

/// Fixed bucket count sharding sparse term posting lists into bounded `SlabPort`-backed `/svec/` records.
pub const SPARSE_EXTENT_BUCKETS: u32 = 32;

const PAYLOAD_DOC_TAG: &[u8] = b"/payload_doc/";
const SPARSE_TAG: &[u8] = b"/svec/";
const MV_TAG: &[u8] = b"/mv/";
const DOC_MAP_TAG: &[u8] = b"doc_map/";
const DOC_KEY_TAG: &[u8] = b"doc_key/";
const SPARSE_DOC_TAG: &[u8] = b"sparse_doc/";

/// Maps a deterministic 32-bit `term_id` to its sharded sparse posting extent bucket.
#[inline]
pub const fn sparse_bucket_id(term_id: u32) -> u32 {
    term_id % SPARSE_EXTENT_BUCKETS
}

/// Returns `\x82tbl/<table_id_be>/meta/doc_seq`.
pub fn doc_seq_key(table_id: TableId) -> Result<Vec<u8>> {
    meta_key(table_id, b"doc_seq")
}

/// Returns `\x82tbl/<table_id_be>/meta/doc_map/`.
pub fn doc_map_prefix(table_id: TableId) -> Result<Vec<u8>> {
    meta_key(table_id, DOC_MAP_TAG)
}

/// Returns `\x82tbl/<table_id_be>/meta/doc_map/<comp_key>`.
pub fn doc_map_key(table_id: TableId, comp_key: &[u8]) -> Result<Vec<u8>> {
    table_header(table_id, &[META_TAG, DOC_MAP_TAG, comp_key], 0)
}

/// Returns `\x82tbl/<table_id_be>/meta/doc_key/`.
pub fn doc_key_prefix(table_id: TableId) -> Result<Vec<u8>> {
    meta_key(table_id, DOC_KEY_TAG)
}

/// Returns `\x82tbl/<table_id_be>/meta/doc_key/<doc_id_be>`.
pub fn doc_key_by_id(table_id: TableId, doc_id: u32) -> Result<Vec<u8>> {
    table_header(table_id, &[META_TAG, DOC_KEY_TAG, &doc_id.to_be_bytes()], 0)
}

/// Decodes `doc_id` from `\x82tbl/<table_id_be>/meta/doc_key/<doc_id_be>`.
pub fn decode_doc_key_id(table_id: TableId, raw: &[u8]) -> Result<u32> {
    decode_fixed_suffix(raw, &doc_key_prefix(table_id)?, "doc_key id", read_u32_be)
}

/// Returns `\x82tbl/<table_id_be>/meta/sparse_meta/<sidx_id_be>`.
pub fn sparse_meta_key(table_id: TableId, sidx_id: u32) -> Result<Vec<u8>> {
    table_header(
        table_id,
        &[META_TAG, b"sparse_meta/", &sidx_id.to_be_bytes()],
        0,
    )
}

/// Returns `\x82tbl/<table_id_be>/meta/sparse_cold/<sidx_id_hex>`.
pub fn sparse_cold_meta_key(table_id: TableId, sidx_id: u32) -> Result<Vec<u8>> {
    meta_key(table_id, format!("sparse_cold/{sidx_id:08x}").as_bytes())
}

/// Returns `\x82tbl/<table_id_be>/meta/sparse_doc/<sidx_id_be>/`.
pub fn sparse_doc_prefix(table_id: TableId, sidx_id: u32) -> Result<Vec<u8>> {
    indexed_header(table_id, &[META_TAG, SPARSE_DOC_TAG], sidx_id, 0)
}

/// Returns `\x82tbl/<table_id_be>/meta/sparse_doc/<sidx_id_be>/<doc_id_be>`.
pub fn sparse_doc_key(table_id: TableId, sidx_id: u32, doc_id: u32) -> Result<Vec<u8>> {
    indexed_u32_key(table_id, &[META_TAG, SPARSE_DOC_TAG], sidx_id, doc_id)
}

/// Decodes `doc_id` from `\x82tbl/<table_id_be>/meta/sparse_doc/<sidx_id_be>/<doc_id_be>`.
pub fn decode_sparse_doc_id(table_id: TableId, sidx_id: u32, raw: &[u8]) -> Result<u32> {
    decode_fixed_suffix(
        raw,
        &sparse_doc_prefix(table_id, sidx_id)?,
        "sparse_doc id",
        read_u32_be,
    )
}

/// Returns `\x82tbl/<table_id_be>/svec/`.
pub fn sparse_extent_table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[SPARSE_TAG], 0)
}

/// Returns `\x82tbl/<table_id_be>/svec/<sidx_id_be>/`.
pub fn sparse_extent_index_prefix(table_id: TableId, sidx_id: u32) -> Result<Vec<u8>> {
    indexed_header(table_id, &[SPARSE_TAG], sidx_id, 0)
}

/// Returns `\x82tbl/<table_id_be>/svec/<sidx_id_be>/<bucket_id_be>`.
pub fn sparse_extent_key(table_id: TableId, sidx_id: u32, bucket_id: u32) -> Result<Vec<u8>> {
    indexed_u32_key(table_id, &[SPARSE_TAG], sidx_id, bucket_id)
}

/// Decodes `bucket_id` from `\x82tbl/<table_id_be>/svec/<sidx_id_be>/<bucket_id_be>`.
pub fn decode_sparse_extent_bucket_id(table_id: TableId, sidx_id: u32, raw: &[u8]) -> Result<u32> {
    decode_fixed_suffix(
        raw,
        &sparse_extent_index_prefix(table_id, sidx_id)?,
        "sparse extent bucket",
        read_u32_be,
    )
}

/// Returns `\x82tbl/<table_id_be>/meta/payload_ver`.
pub fn payload_ver_key(table_id: TableId) -> Result<Vec<u8>> {
    meta_key(table_id, b"payload_ver")
}

/// Returns `\x82tbl/<table_id_be>/payload_doc/`.
pub fn payload_doc_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[PAYLOAD_DOC_TAG], 0)
}

/// Returns `\x82tbl/<table_id_be>/payload_doc/<doc_id_be>`.
pub fn payload_doc_key(table_id: TableId, doc_id: u32) -> Result<Vec<u8>> {
    table_header(table_id, &[PAYLOAD_DOC_TAG, &doc_id.to_be_bytes()], 0)
}

/// Decodes `doc_id` from `\x82tbl/<table_id_be>/payload_doc/<doc_id_be>`.
pub fn decode_payload_doc_id(table_id: TableId, raw: &[u8]) -> Result<u32> {
    decode_fixed_suffix(
        raw,
        &payload_doc_prefix(table_id)?,
        "payload_doc id",
        read_u32_be,
    )
}

/// Returns `\x82tbl/<table_id_be>/meta/mv_ver/<mv_id_be>`.
pub fn mv_ver_key(table_id: TableId, mv_id: u32) -> Result<Vec<u8>> {
    table_header(table_id, &[META_TAG, b"mv_ver/", &mv_id.to_be_bytes()], 0)
}

/// Returns `\x82tbl/<table_id_be>/mv/`.
pub fn mv_extent_table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[MV_TAG], 0)
}

/// Returns `\x82tbl/<table_id_be>/mv/<mv_id_be>/`.
pub fn mv_extent_index_prefix(table_id: TableId, mv_id: u32) -> Result<Vec<u8>> {
    indexed_header(table_id, &[MV_TAG], mv_id, 0)
}

/// Returns `\x82tbl/<table_id_be>/mv/<mv_id_be>/<doc_id_be>`.
pub fn mv_extent_key(table_id: TableId, mv_id: u32, doc_id: u32) -> Result<Vec<u8>> {
    indexed_u32_key(table_id, &[MV_TAG], mv_id, doc_id)
}

/// Decodes `doc_id` from `\x82tbl/<table_id_be>/mv/<mv_id_be>/<doc_id_be>`.
pub fn decode_mv_extent_doc_id(table_id: TableId, mv_id: u32, raw: &[u8]) -> Result<u32> {
    decode_fixed_suffix(
        raw,
        &mv_extent_index_prefix(table_id, mv_id)?,
        "mv extent doc_id",
        read_u32_be,
    )
}
