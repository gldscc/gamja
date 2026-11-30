//! CDC blob/chunk metadata schema and storage key builders.

use crate::wire;
use serde::{Deserialize, Serialize};

pub(super) const INLINE_CHUNK_LIMIT: usize = 256;
pub(super) const STATE_BATCH_LIMIT: usize = contracts::state::MAX_STATE_MUTATIONS;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CdcChunkSpan {
    pub offset: u64,
    pub length: u64,
    pub chunk_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CdcBlobRecord {
    pub(super) digest: String,
    pub(super) total_bytes: u64,
    #[serde(default)]
    pub(super) chunks: Vec<CdcChunkSpan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) overflow_key: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CdcChunkMeta {
    pub(super) key: String,
    pub(super) size: u64,
}

pub(crate) fn chunk_object_key(chunk_hex: &str) -> String {
    format!("cdc/chunks/{chunk_hex}")
}

pub(super) fn chunk_meta_key(chunk_hex: &str) -> String {
    format!("cdc-chunk/{chunk_hex}")
}

pub(super) fn chunk_use_key(chunk_hex: &str, repo: &str, digest: &str) -> String {
    format!(
        "cdc-use/{chunk_hex}/{}/{}",
        hex::encode(repo),
        wire::digest_hex(digest)
    )
}

pub(super) fn chunk_use_prefix(chunk_hex: &str) -> String {
    format!("cdc-use/{chunk_hex}/")
}

pub(super) fn blob_meta_key(repo: &str, digest: &str) -> String {
    format!(
        "cdc-blob/{}/{}",
        hex::encode(repo),
        wire::digest_hex(digest)
    )
}

pub(super) fn overflow_manifest_key(repo: &str, digest: &str) -> String {
    format!(
        "cdc/manifests/{}/{}",
        hex::encode(repo),
        wire::digest_hex(digest)
    )
}
