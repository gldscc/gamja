#![forbid(unsafe_code)]
//! Storage-Native Auto-RAG domain contracts, SSRF-validated embed endpoint config,
//! policy bounds, incremental chunk tracking, and DLQ records.

pub use crate::auto_rag_ssrf::validate_embed_endpoint_url;
use crate::{
    events::{CloudEvent, mask_secret},
    table::{MAX_VECTOR_DIMENSION, TableName},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Maximum byte length of an Auto-RAG policy or DLQ entry identifier.
pub const MAX_AUTO_RAG_ID_BYTES: usize = 128;

/// Minimum allowed target chunk size in approximate tokens.
pub const MIN_AUTO_RAG_CHUNK_TOKENS: usize = 16;

/// Maximum allowed target chunk size in approximate tokens.
pub const MAX_AUTO_RAG_CHUNK_TOKENS: usize = 4096;

/// Default target chunk size in approximate tokens.
pub const DEFAULT_AUTO_RAG_CHUNK_TOKENS: usize = 512;

/// Default overlap between adjacent text chunks in approximate tokens.
pub const DEFAULT_AUTO_RAG_CHUNK_OVERLAP: usize = 64;

/// Maximum object payload byte size accepted by an Auto-RAG policy (`256 MiB`).
pub const MAX_AUTO_RAG_OBJECT_BYTES: u64 = 256 * 1024 * 1024;

/// Default object payload cap (`16 MiB`).
pub const DEFAULT_AUTO_RAG_MAX_OBJECT_BYTES: u64 = 16 * 1024 * 1024;

/// Default sparse BM25 index name for Auto-RAG target tables.
pub const DEFAULT_AUTO_RAG_SPARSE_INDEX: &str = "rag_bm25_idx";

/// Default dense vector index name for Auto-RAG target tables.
pub const DEFAULT_AUTO_RAG_VECTOR_INDEX: &str = "rag_dense_idx";

/// Reserved `volume::Store` keyspace prefix for Auto-RAG dead-letter queue entries.
pub const AUTO_RAG_DLQ_PREFIX: &[u8] = b"\x82rag_dlq/";

const fn default_true() -> bool {
    true
}

const fn default_chunk_tokens() -> usize {
    DEFAULT_AUTO_RAG_CHUNK_TOKENS
}

const fn default_chunk_overlap() -> usize {
    DEFAULT_AUTO_RAG_CHUNK_OVERLAP
}

const fn default_max_object_bytes() -> u64 {
    DEFAULT_AUTO_RAG_MAX_OBJECT_BYTES
}

fn zeroize_string(secret: &mut String) {
    let mut bytes = std::mem::take(secret).into_bytes();
    let cap = bytes.capacity();
    if cap == 0 {
        return;
    }
    bytes.resize(cap, 0);
    bytes.fill(0);
    std::hint::black_box(bytes.as_slice());
}

fn validate_rag_id(id: &str, err: &'static str) -> Result<()> {
    if id.is_empty()
        || id.len() > MAX_AUTO_RAG_ID_BYTES
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

fn validate_bucket_name(bucket: &str) -> Result<()> {
    if bucket.is_empty()
        || bucket.len() > 256
        || bucket.contains('/')
        || bucket.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument("invalid Auto-RAG source_bucket"));
    }
    Ok(())
}

fn validate_object_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > 4096 || key.chars().any(char::is_control) {
        return Err(Error::InvalidArgument("invalid Auto-RAG object_key"));
    }
    Ok(())
}

/// Optional external HTTP embedding service configuration with SSRF validation and zeroized secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbedEndpointConfig {
    pub endpoint_url: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    pub dimensions: usize,
    #[serde(default)]
    pub allow_local_loopback: bool,
}

impl EmbedEndpointConfig {
    /// Validate endpoint URL (SSRF), model name, vector dimensionality, and optional API key.
    pub fn validate(&self) -> Result<()> {
        validate_embed_endpoint_url(&self.endpoint_url, self.allow_local_loopback)?;
        if self.model.is_empty()
            || self.model.len() > 256
            || self.model.chars().any(char::is_control)
        {
            return Err(Error::InvalidArgument("invalid embed model name"));
        }
        if self.dimensions == 0 || self.dimensions > MAX_VECTOR_DIMENSION as usize {
            return Err(Error::InvalidArgument(
                "embed dimensions must be within 1..=16384",
            ));
        }
        if let Some(key) = &self.api_key
            && (key.is_empty() || key.len() > 4096 || key.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument(
                "embed api_key must be 1..=4096 non-control bytes",
            ));
        }
        Ok(())
    }

    /// Return a copy suitable for status/UI responses with `api_key` masked.
    pub fn masked(&self) -> Self {
        Self {
            endpoint_url: self.endpoint_url.clone(),
            model: self.model.clone(),
            api_key: self.api_key.as_deref().map(mask_secret),
            dimensions: self.dimensions,
            allow_local_loopback: self.allow_local_loopback,
        }
    }
}

impl fmt::Debug for EmbedEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbedEndpointConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("dimensions", &self.dimensions)
            .field("allow_local_loopback", &self.allow_local_loopback)
            .finish()
    }
}

impl Drop for EmbedEndpointConfig {
    fn drop(&mut self) {
        if let Some(key) = self.api_key.as_mut() {
            zeroize_string(key);
        }
    }
}

/// Bucket-to-Table Storage-Native Auto-RAG indexing policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRagPolicy {
    pub policy_id: String,
    pub source_bucket: String,
    #[serde(default)]
    pub prefix_filter: String,
    pub target_table: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_index_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sparse_index_name: Option<String>,
    pub chunk_tokens: usize,
    pub chunk_overlap: usize,
    pub sparse_bm25: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dense_embed: Option<EmbedEndpointConfig>,
    pub max_object_bytes: u64,
    pub enabled: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl AutoRagPolicy {
    /// Validate policy bounds, target identifiers, chunk overlap, and embedder SSRF safety.
    pub fn validate(&self) -> Result<()> {
        validate_rag_id(&self.policy_id, "invalid Auto-RAG policy_id")?;
        validate_bucket_name(&self.source_bucket)?;
        if self.prefix_filter.len() > 4096 || self.prefix_filter.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("invalid Auto-RAG prefix_filter"));
        }
        TableName::validate_str(&self.target_table)?;
        if let Some(vidx) = &self.vector_index_name {
            TableName::validate_str(vidx).map_err(|_| {
                Error::InvalidArgument("vector_index_name must be 3..=255 ASCII [a-zA-Z0-9_.-]")
            })?;
        }
        if let Some(sidx) = &self.sparse_index_name {
            TableName::validate_str(sidx).map_err(|_| {
                Error::InvalidArgument("sparse_index_name must be 3..=255 ASCII [a-zA-Z0-9_.-]")
            })?;
        }
        if !(MIN_AUTO_RAG_CHUNK_TOKENS..=MAX_AUTO_RAG_CHUNK_TOKENS).contains(&self.chunk_tokens) {
            return Err(Error::InvalidArgument(
                "chunk_tokens must be within 16..=4096",
            ));
        }
        if self.chunk_overlap >= self.chunk_tokens {
            return Err(Error::InvalidArgument(
                "chunk_overlap must be strictly less than chunk_tokens",
            ));
        }
        if self.max_object_bytes == 0 || self.max_object_bytes > MAX_AUTO_RAG_OBJECT_BYTES {
            return Err(Error::InvalidArgument(
                "max_object_bytes must be within 1..=268435456 (256 MiB)",
            ));
        }
        if !self.sparse_bm25 && self.dense_embed.is_none() {
            return Err(Error::InvalidArgument(
                "Auto-RAG policy must enable sparse_bm25 or dense_embed",
            ));
        }
        if let Some(dense) = &self.dense_embed {
            dense.validate()?;
        }
        Ok(())
    }

    /// Return the configured sparse index name or [`DEFAULT_AUTO_RAG_SPARSE_INDEX`].
    pub fn effective_sparse_index_name(&self) -> &str {
        self.sparse_index_name
            .as_deref()
            .unwrap_or(DEFAULT_AUTO_RAG_SPARSE_INDEX)
    }

    /// Return the configured vector index name or [`DEFAULT_AUTO_RAG_VECTOR_INDEX`].
    pub fn effective_vector_index_name(&self) -> &str {
        self.vector_index_name
            .as_deref()
            .unwrap_or(DEFAULT_AUTO_RAG_VECTOR_INDEX)
    }

    /// Return true when `(bucket, object_key)` matches an enabled policy's bucket and prefix.
    pub fn matches_object(&self, bucket: &str, object_key: &str) -> bool {
        self.enabled && self.source_bucket == bucket && object_key.starts_with(&self.prefix_filter)
    }

    /// Return a copy with any dense embedding `api_key` masked for UI/API responses.
    pub fn masked(&self) -> Self {
        let mut copy = self.clone();
        copy.dense_embed = self.dense_embed.as_ref().map(EmbedEndpointConfig::masked);
        copy
    }
}

/// Cumulative indexing, incremental skip, deletion, and DLQ statistics for a policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRagStats {
    pub policy_id: String,
    pub indexed_objects: u64,
    pub indexed_chunks: u64,
    pub skipped_unchanged_chunks: u64,
    pub deleted_objects: u64,
    pub failed_events: u64,
    pub dlq_count: u64,
    pub last_sync_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Persisted source-chunk digest mapping for incremental FastCDC/BLAKE3 diff & atomic delete.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocChunkIndexRecord {
    pub policy_id: String,
    pub bucket: String,
    pub object_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_etag: Option<String>,
    #[serde(default)]
    pub source_chunk_hashes: Vec<String>,
    #[serde(default)]
    pub chunk_item_keys: Vec<(String, String)>,
    pub updated_at_ms: u64,
}

impl DocChunkIndexRecord {
    /// Validate record identifiers and bounded key/hash lists.
    pub fn validate(&self) -> Result<()> {
        validate_rag_id(&self.policy_id, "invalid DocChunkIndexRecord policy_id")?;
        validate_bucket_name(&self.bucket)?;
        validate_object_key(&self.object_key)?;
        Ok(())
    }
}

/// Dead-letter queue entry persisted under `\x82rag_dlq/` when async indexing/deletion fails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRagDlqEntry {
    pub entry_id: String,
    pub policy_id: String,
    pub event_type: String,
    pub bucket: String,
    pub object_key: String,
    pub error: String,
    pub retry_count: u32,
    pub failed_at_ms: u64,
}

/// Create/register request for an Auto-RAG bucket-to-table policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateAutoRagPolicyReq {
    pub policy_id: String,
    pub source_bucket: String,
    #[serde(default)]
    pub prefix_filter: String,
    pub target_table: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_index_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sparse_index_name: Option<String>,
    #[serde(default = "default_chunk_tokens")]
    pub chunk_tokens: usize,
    #[serde(default = "default_chunk_overlap")]
    pub chunk_overlap: usize,
    #[serde(default = "default_true")]
    pub sparse_bm25: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dense_embed: Option<EmbedEndpointConfig>,
    #[serde(default = "default_max_object_bytes")]
    pub max_object_bytes: u64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl CreateAutoRagPolicyReq {
    /// Validate and materialize a timestamped [`AutoRagPolicy`].
    pub fn into_policy(self, now_ms: u64) -> Result<AutoRagPolicy> {
        let sparse_index_name = if self.sparse_bm25 && self.sparse_index_name.is_none() {
            Some(DEFAULT_AUTO_RAG_SPARSE_INDEX.to_owned())
        } else {
            self.sparse_index_name
        };
        let vector_index_name = if self.dense_embed.is_some() && self.vector_index_name.is_none() {
            Some(DEFAULT_AUTO_RAG_VECTOR_INDEX.to_owned())
        } else {
            self.vector_index_name
        };
        let policy = AutoRagPolicy {
            policy_id: self.policy_id,
            source_bucket: self.source_bucket,
            prefix_filter: self.prefix_filter,
            target_table: self.target_table,
            vector_index_name,
            sparse_index_name,
            chunk_tokens: self.chunk_tokens,
            chunk_overlap: self.chunk_overlap,
            sparse_bm25: self.sparse_bm25,
            dense_embed: self.dense_embed,
            max_object_bytes: self.max_object_bytes,
            enabled: self.enabled,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validate request fields before materialization.
    pub fn validate(&self) -> Result<()> {
        self.clone().into_policy(0).map(|_| ())
    }
}

/// Combined policy, stats, and pending DLQ entries returned by Auto-RAG status queries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRagStatusReply {
    pub policy: AutoRagPolicy,
    pub stats: AutoRagStats,
    #[serde(default)]
    pub dlq_entries: Vec<AutoRagDlqEntry>,
}

/// Object mutation kind consumed by the async Auto-RAG outbox worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoRagEventKind {
    Put,
    Delete,
}

impl AutoRagEventKind {
    /// Parse canonical S3/CloudEvent `type` strings (`object.put`, `object.delete`, etc.).
    pub fn from_event_type(event_type: &str) -> Result<Self> {
        let norm = event_type.trim().to_ascii_lowercase();
        if norm == "object.put"
            || norm == "object.created"
            || norm.ends_with(".object.put")
            || norm.ends_with(".object.created")
        {
            return Ok(Self::Put);
        }
        if norm == "object.delete"
            || norm == "object.deleted"
            || norm.ends_with(".object.delete")
            || norm.ends_with(".object.deleted")
        {
            return Ok(Self::Delete);
        }
        Err(Error::InvalidArgument("unsupported Auto-RAG event_type"))
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Put => "object.put",
            Self::Delete => "object.delete",
        }
    }
}

/// S3 object change event processed asynchronously off the hot `PutObject`/`DeleteObject` path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRagObjectEvent {
    pub event_id: String,
    pub kind: AutoRagEventKind,
    pub bucket: String,
    pub object_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_chunks: Option<Vec<Vec<u8>>>,
}

impl AutoRagObjectEvent {
    /// Decode an [`AutoRagObjectEvent`] from a canonical [`CloudEvent`] and optional object bytes.
    pub fn from_cloud_event(event: &CloudEvent, payload: Option<Vec<u8>>) -> Result<Self> {
        event.validate()?;
        let kind = AutoRagEventKind::from_event_type(&event.event_type)?;
        let bucket = event
            .data
            .get("bucket")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| event.subject.split_once('/').map(|(b, _)| b.to_owned()))
            .ok_or(Error::InvalidArgument("CloudEvent missing bucket"))?;
        let object_key = event
            .data
            .get("key")
            .or_else(|| event.data.get("object_key"))
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| event.subject.split_once('/').map(|(_, k)| k.to_owned()))
            .ok_or(Error::InvalidArgument("CloudEvent missing object_key"))?;
        let etag = event
            .data
            .get("etag")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let content_type = event
            .data
            .get("content_type")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let out = Self {
            event_id: event.id.clone(),
            kind,
            bucket,
            object_key,
            etag,
            content_type,
            timestamp_ms: event.time_ms,
            payload,
            source_chunks: None,
        };
        out.validate()?;
        Ok(out)
    }

    /// Validate event fields.
    pub fn validate(&self) -> Result<()> {
        validate_rag_id(&self.event_id, "invalid Auto-RAG event_id")?;
        validate_bucket_name(&self.bucket)?;
        validate_object_key(&self.object_key)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::EventSeverity;
    use serde_json::json;

    #[test]
    fn embed_endpoint_ssrf_and_secret_redaction() -> Result<()> {
        let valid_https = EmbedEndpointConfig {
            endpoint_url: "https://api.example.com/v1/embeddings".into(),
            model: "text-embedding-3-small".into(),
            api_key: Some("sk-super-secret-123456".into()),
            dimensions: 1536,
            allow_local_loopback: false,
        };
        valid_https.validate()?;
        let dbg = format!("{valid_https:?}");
        assert!(!dbg.contains("sk-super-secret-123456"));
        assert!(dbg.contains("[REDACTED]"));

        // Masked copy preserves only suffix.
        let masked = valid_https.masked();
        assert_eq!(masked.api_key.as_deref(), Some("****3456"));

        // Reject metadata IP, private RFC1918, embedded credentials, IPv6 ULA/link-local, 0.0.0.0.
        for bad_url in [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1:8080/embed",
            "https://10.0.0.1/embed",
            "https://172.16.5.4/embed",
            "https://192.168.1.10/embed",
            "https://user:pass@api.example.com/embed",
            "https://0.0.0.0/embed",
            "https://[fc00::1]/embed",
            "https://[fe80::1]/embed",
            "https://[::ffff:169.254.169.254]/embed",
            "http://api.example.com/embed",
            "ftp://api.example.com/embed",
            "https://metadata.google.internal/embed",
            "https://2130706433/embed",
        ] {
            let cfg = EmbedEndpointConfig {
                endpoint_url: bad_url.into(),
                model: "m".into(),
                api_key: None,
                dimensions: 4,
                allow_local_loopback: true,
            };
            assert!(cfg.validate().is_err(), "expected rejection for {bad_url}");
        }

        // Loopback rejected unless opted in.
        for local_url in [
            "http://127.0.0.1:11434/api/embeddings",
            "http://[::1]:11434/api/embeddings",
            "http://localhost:8080/embed",
        ] {
            let denied = EmbedEndpointConfig {
                endpoint_url: local_url.into(),
                model: "nomic-embed-text".into(),
                api_key: None,
                dimensions: 768,
                allow_local_loopback: false,
            };
            assert!(
                denied.validate().is_err(),
                "expected denial for {local_url}"
            );

            let mut allowed = denied.clone();
            allowed.allow_local_loopback = true;
            allowed.validate()?;
        }
        Ok(())
    }

    #[test]
    fn policy_validation_and_cloudevent_parse() -> Result<()> {
        let req = CreateAutoRagPolicyReq {
            policy_id: "docs-bm25".into(),
            source_bucket: "knowledge-base".into(),
            prefix_filter: "docs/".into(),
            target_table: "rag_chunks".into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 256,
            chunk_overlap: 32,
            sparse_bm25: true,
            dense_embed: None,
            max_object_bytes: 4 * 1024 * 1024,
            enabled: true,
        };
        let policy = req.clone().into_policy(1_700_000_000_000)?;
        assert_eq!(policy.effective_sparse_index_name(), "rag_bm25_idx");
        assert!(policy.matches_object("knowledge-base", "docs/readme.md"));
        assert!(!policy.matches_object("knowledge-base", "images/a.png"));

        let mut bad_tokens = policy.clone();
        bad_tokens.chunk_tokens = 8;
        assert!(bad_tokens.validate().is_err());

        let mut bad_overlap = policy.clone();
        bad_overlap.chunk_overlap = bad_overlap.chunk_tokens;
        assert!(bad_overlap.validate().is_err());

        let mut bad_size = policy.clone();
        bad_size.max_object_bytes = MAX_AUTO_RAG_OBJECT_BYTES + 1;
        assert!(bad_size.validate().is_err());

        let mut neither_mode = policy;
        neither_mode.sparse_bm25 = false;
        assert!(neither_mode.validate().is_err());

        let ce = CloudEvent::new(
            "evt-100",
            "gamja/s3",
            "object.put",
            1_700_000_001_000,
            "knowledge-base/docs/guide.md",
            EventSeverity::Info,
            json!({
                "bucket": "knowledge-base",
                "key": "docs/guide.md",
                "etag": "etag-1",
                "content_type": "text/markdown"
            }),
        );
        let obj_evt = AutoRagObjectEvent::from_cloud_event(&ce, Some(b"# Hello".to_vec()))?;
        assert_eq!(obj_evt.kind, AutoRagEventKind::Put);
        assert_eq!(obj_evt.bucket, "knowledge-base");
        assert_eq!(obj_evt.object_key, "docs/guide.md");
        Ok(())
    }
}
