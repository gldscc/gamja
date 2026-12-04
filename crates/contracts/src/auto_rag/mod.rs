#![forbid(unsafe_code)]
//! Storage-Native Auto-RAG domain contracts, SSRF-validated embed endpoint config,
//! policy bounds, incremental chunk tracking, and DLQ records.

pub mod codec;

#[cfg(feature = "control")]
use crate::events::CloudEvent;
pub use crate::ssrf::validate_external_url as validate_embed_url;
use crate::{
    secret::{SecretString, mask_secret},
    serde_defaults::default_true,
    table::{MAX_VECTOR_DIMENSION, TableName},
    validation::{
        MAX_OBJECT_KEY_BYTES, non_empty_text, validate_bucket_name, validate_identifier,
        validate_no_control_chars, validate_object_key,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// State namespace registered on `gamja-agent` exposing the live Auto-RAG runtime (`:7000`).
pub const AUTO_RAG_STATE_NS: &str = "__gamja_auto_rag";

/// State key literals and prefixes used over [`AUTO_RAG_STATE_NS`].
pub const AUTO_RAG_KEY_LIST_POLICIES: &str = "list_policies";
pub const AUTO_RAG_KEY_STATUS_PREFIX: &str = "status/";
pub const AUTO_RAG_KEY_LIST_DLQ: &str = "list_dlq";
pub const AUTO_RAG_KEY_LIST_DLQ_PREFIX: &str = "list_dlq/";
pub const AUTO_RAG_KEY_QUEUE_STATS: &str = "queue_stats";
pub const AUTO_RAG_KEY_EVENT_PREFIX: &str = "event/";
pub const AUTO_RAG_KEY_UPSERT_POLICY: &str = "upsert_policy";
pub const AUTO_RAG_KEY_UPSERT_POLICY_WITH_TABLE: &str = "upsert_policy_with_table";
pub const AUTO_RAG_KEY_REPLAY_DLQ: &str = "replay_dlq";
pub const AUTO_RAG_KEY_REPLAY_DLQ_PREFIX: &str = "replay_dlq/";
pub const AUTO_RAG_KEY_DRAIN_NOW: &str = "drain_now";
pub const AUTO_RAG_KEY_POLICY_PREFIX: &str = "policy/";

/// Maximum byte length of an Auto-RAG policy or DLQ entry identifier.
pub const MAX_AUTO_RAG_ID_BYTES: usize = 128;

/// Minimum allowed target chunk size in approximate tokens.
pub const MIN_AUTO_RAG_CHUNK_TOKENS: usize = 16;

/// Maximum allowed target chunk size in approximate tokens.
pub const MAX_AUTO_RAG_CHUNK_TOKENS: usize = 4096;

/// Default target chunk size in approximate tokens.
pub const DEFAULT_CHUNK_TOKENS: usize = 512;

/// Default overlap between adjacent text chunks in approximate tokens.
pub const DEFAULT_OVERLAP: usize = 64;

/// Maximum object payload byte size accepted by an Auto-RAG policy (`256 MiB`).
pub const MAX_AUTO_RAG_OBJECT_BYTES: u64 = 256 * 1024 * 1024;

/// Default object payload cap (`16 MiB`).
pub const DEFAULT_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Default sparse BM25 index name for Auto-RAG target tables.
pub const DEFAULT_SPARSE_IDX: &str = "rag_bm25_idx";

/// Default dense vector index name for Auto-RAG target tables.
pub const DEFAULT_VECTOR_IDX: &str = "rag_dense_idx";

/// Reserved `volume::Store` keyspace prefix for Auto-RAG policy records.
pub const AUTO_RAG_POLICY_PREFIX: &[u8] = b"\x82rag_policy/";

/// Reserved `volume::Store` keyspace prefix for Auto-RAG policy statistics.
pub const AUTO_RAG_STATS_PREFIX: &[u8] = b"\x82rag_stats/";

/// Reserved `volume::Store` keyspace prefix for Auto-RAG document chunk index records.
pub const AUTO_RAG_IDX_PREFIX: &[u8] = b"\x82rag_idx/";

/// Reserved `volume::Store` keyspace prefix for Auto-RAG dead-letter queue entries.
pub const AUTO_RAG_DLQ_PREFIX: &[u8] = b"\x82rag_dlq/";

const fn default_chunk_tokens() -> usize {
    DEFAULT_CHUNK_TOKENS
}

const fn default_chunk_overlap() -> usize {
    DEFAULT_OVERLAP
}

const fn default_max_object_bytes() -> u64 {
    DEFAULT_MAX_BYTES
}

/// Validate an Auto-RAG policy identifier (`1..=128` ASCII `[A-Za-z0-9._-]`, excluding `.` and `..`).
pub fn validate_policy_id(policy_id: &str) -> Result<()> {
    validate_identifier(
        policy_id,
        MAX_AUTO_RAG_ID_BYTES,
        "invalid Auto-RAG policy_id",
    )
}

fn validate_rag_id(id: &str, err: &'static str) -> Result<()> {
    validate_identifier(id, MAX_AUTO_RAG_ID_BYTES, err)
}

/// Optional external HTTP embedding service configuration with SSRF validation and zeroized secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbedEndpointConfig {
    pub endpoint_url: String,
    pub model: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_option_exposed"
    )]
    pub api_key: Option<SecretString>,
    pub dimensions: usize,
    #[serde(default)]
    pub allow_local_loopback: bool,
}

impl EmbedEndpointConfig {
    /// Validate endpoint URL (SSRF), model name, vector dimensionality, and optional API key.
    pub fn validate(&self) -> Result<()> {
        validate_embed_url(&self.endpoint_url, self.allow_local_loopback)?;
        non_empty_text(&self.model, 256, "invalid embed model name")?;
        if self.dimensions == 0 || self.dimensions > MAX_VECTOR_DIMENSION as usize {
            return Err(Error::InvalidArgument(
                "embed dimensions must be within 1..=16384".into(),
            ));
        }
        if let Some(key) = &self.api_key {
            non_empty_text(
                key.expose_secret(),
                MAX_OBJECT_KEY_BYTES,
                "embed api_key must be 1..=4096 non-control bytes",
            )?;
        }
        Ok(())
    }

    /// Return a copy suitable for status/UI responses with `api_key` masked.
    pub fn masked(&self) -> Self {
        Self {
            endpoint_url: self.endpoint_url.clone(),
            model: self.model.clone(),
            api_key: self
                .api_key
                .as_ref()
                .map(|k| SecretString::new(mask_secret(k.expose_secret()))),
            dimensions: self.dimensions,
            allow_local_loopback: self.allow_local_loopback,
        }
    }

    /// Preserve `prev.api_key` when updating the same endpoint and the incoming request
    /// either omits `api_key` or echoes the previously masked placeholder.
    pub fn preserve_secret_from(&mut self, prev: &Self) {
        if self.endpoint_url != prev.endpoint_url {
            return;
        }
        let masked_prev = prev.masked().api_key;
        let keep_secret =
            self.api_key.is_none() || (self.api_key.is_some() && self.api_key == masked_prev);
        if keep_secret {
            self.api_key = prev.api_key.clone();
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
        validate_policy_id(&self.policy_id)?;
        validate_bucket_name(&self.source_bucket)?;
        validate_no_control_chars(
            &self.prefix_filter,
            MAX_OBJECT_KEY_BYTES,
            "invalid Auto-RAG prefix_filter",
        )?;
        TableName::validate_str(&self.target_table)?;
        if let Some(vidx) = &self.vector_index_name {
            TableName::validate_str(vidx).map_err(|_| {
                Error::InvalidArgument(
                    "vector_index_name must be 3..=255 ASCII [a-zA-Z0-9_.-]".into(),
                )
            })?;
        }
        if let Some(sidx) = &self.sparse_index_name {
            TableName::validate_str(sidx).map_err(|_| {
                Error::InvalidArgument(
                    "sparse_index_name must be 3..=255 ASCII [a-zA-Z0-9_.-]".into(),
                )
            })?;
        }
        if !(MIN_AUTO_RAG_CHUNK_TOKENS..=MAX_AUTO_RAG_CHUNK_TOKENS).contains(&self.chunk_tokens) {
            return Err(Error::InvalidArgument(
                "chunk_tokens must be within 16..=4096".into(),
            ));
        }
        if self.chunk_overlap >= self.chunk_tokens {
            return Err(Error::InvalidArgument(
                "chunk_overlap must be strictly less than chunk_tokens".into(),
            ));
        }
        if self.max_object_bytes == 0 || self.max_object_bytes > MAX_AUTO_RAG_OBJECT_BYTES {
            return Err(Error::InvalidArgument(
                "max_object_bytes must be within 1..=268435456 (256 MiB)".into(),
            ));
        }
        if !self.sparse_bm25 && self.dense_embed.is_none() {
            return Err(Error::InvalidArgument(
                "Auto-RAG policy must enable sparse_bm25 or dense_embed".into(),
            ));
        }
        if let Some(dense) = &self.dense_embed {
            dense.validate()?;
        }
        Ok(())
    }

    /// Preserve `prev`'s embedded API secret when updating the same endpoint without a new secret.
    pub fn preserve_secrets_from(&mut self, prev: &Self) {
        if let (Some(next_dense), Some(prev_dense)) =
            (self.dense_embed.as_mut(), prev.dense_embed.as_ref())
        {
            next_dense.preserve_secret_from(prev_dense);
        }
    }

    /// Return the configured sparse index name or [`DEFAULT_SPARSE_IDX`].
    pub fn effective_sparse_index_name(&self) -> &str {
        self.sparse_index_name
            .as_deref()
            .unwrap_or(DEFAULT_SPARSE_IDX)
    }

    /// Return the configured vector index name or [`DEFAULT_VECTOR_IDX`].
    pub fn effective_vector_index_name(&self) -> &str {
        self.vector_index_name
            .as_deref()
            .unwrap_or(DEFAULT_VECTOR_IDX)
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
            Some(DEFAULT_SPARSE_IDX.to_owned())
        } else {
            self.sparse_index_name
        };
        let vector_index_name = if self.dense_embed.is_some() && self.vector_index_name.is_none() {
            Some(DEFAULT_VECTOR_IDX.to_owned())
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
        Err(Error::InvalidArgument(
            "unsupported Auto-RAG event_type".into(),
        ))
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
    #[cfg(feature = "control")]
    pub fn from_cloud_event(event: &CloudEvent, payload: Option<Vec<u8>>) -> Result<Self> {
        event.validate()?;
        let kind = AutoRagEventKind::from_event_type(&event.event_type)?;
        let bucket = event
            .data
            .get("bucket")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| event.subject.split_once('/').map(|(b, _)| b.to_owned()))
            .ok_or(Error::InvalidArgument("CloudEvent missing bucket".into()))?;
        let object_key = event
            .data
            .get("key")
            .or_else(|| event.data.get("object_key"))
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| event.subject.split_once('/').map(|(_, k)| k.to_owned()))
            .ok_or(Error::InvalidArgument(
                "CloudEvent missing object_key".into(),
            ))?;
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

    #[test]
    fn embed_endpoint_ssrf_redaction_and_policy_validation() -> Result<()> {
        let valid = EmbedEndpointConfig {
            endpoint_url: "https://api.example.com/v1/embeddings".into(),
            model: "text-embedding-3-small".into(),
            api_key: Some("sk-super-secret-123456".into()),
            dimensions: 1536,
            allow_local_loopback: false,
        };
        valid.validate()?;
        let dbg = format!("{valid:?}");
        assert!(!dbg.contains("sk-super-secret-123456") && dbg.contains("[REDACTED]"));
        assert_eq!(
            valid
                .masked()
                .api_key
                .as_ref()
                .map(SecretString::expose_secret),
            Some("****3456")
        );

        // Secret preservation SSOT: omit or echo masked -> preserve on same endpoint, never leak on new endpoint.
        let mut omitted = EmbedEndpointConfig {
            api_key: None,
            ..valid.clone()
        };
        omitted.preserve_secret_from(&valid);
        assert_eq!(omitted.api_key, valid.api_key);

        let mut echoed = valid.masked();
        echoed.preserve_secret_from(&valid);
        assert_eq!(echoed.api_key, valid.api_key);

        let mut rotated = EmbedEndpointConfig {
            api_key: Some("sk-rotated-key-9999".into()),
            ..valid.clone()
        };
        rotated.preserve_secret_from(&valid);
        assert_eq!(
            rotated.api_key.as_ref().map(SecretString::expose_secret),
            Some("sk-rotated-key-9999")
        );

        let mut moved = EmbedEndpointConfig {
            endpoint_url: "https://other.example.com/v1/embeddings".into(),
            api_key: None,
            ..valid.clone()
        };
        moved.preserve_secret_from(&valid);
        assert!(moved.api_key.is_none());

        for bad in [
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
                endpoint_url: bad.into(),
                model: "m".into(),
                api_key: None,
                dimensions: 4,
                allow_local_loopback: true,
            };
            assert!(cfg.validate().is_err(), "{bad}");
        }
        for local in [
            "http://127.0.0.1:11434/api/embeddings",
            "http://[::1]:11434/api/embeddings",
            "http://localhost:8080/embed",
        ] {
            let mut cfg = EmbedEndpointConfig {
                endpoint_url: local.into(),
                model: "m".into(),
                api_key: None,
                dimensions: 768,
                allow_local_loopback: false,
            };
            assert!(cfg.validate().is_err());
            cfg.allow_local_loopback = true;
            cfg.validate()?;
        }

        let policy = CreateAutoRagPolicyReq {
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
        }
        .into_policy(1_700_000_000_000)?;
        assert_eq!(policy.effective_sparse_index_name(), "rag_bm25_idx");
        assert!(
            policy.matches_object("knowledge-base", "docs/readme.md")
                && !policy.matches_object("knowledge-base", "images/a.png")
        );

        for mutate in [
            (|p: &mut AutoRagPolicy| p.chunk_tokens = 8) as fn(&mut AutoRagPolicy),
            |p| p.chunk_overlap = p.chunk_tokens,
            |p| p.max_object_bytes = MAX_AUTO_RAG_OBJECT_BYTES + 1,
            |p| p.sparse_bm25 = false,
        ] {
            let mut bad = policy.clone();
            mutate(&mut bad);
            assert!(bad.validate().is_err());
        }

        #[cfg(feature = "control")]
        {
            let ce = CloudEvent::new(
                "evt-100",
                "gamja/s3",
                "object.put",
                1_700_000_001_000,
                "knowledge-base/docs/guide.md",
                crate::events::EventSeverity::Info,
                serde_json::json!({"bucket": "knowledge-base", "key": "docs/guide.md", "etag": "etag-1", "content_type": "text/markdown"}),
            );
            let obj = AutoRagObjectEvent::from_cloud_event(&ce, Some(b"# Hello".to_vec()))?;
            assert_eq!(
                (obj.kind, obj.bucket.as_str(), obj.object_key.as_str()),
                (AutoRagEventKind::Put, "knowledge-base", "docs/guide.md")
            );
        }
        Ok(())
    }
}
