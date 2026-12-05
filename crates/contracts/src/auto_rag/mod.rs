#![forbid(unsafe_code)]
//! Storage-Native Auto-RAG domain contracts, SSRF-validated embed endpoint config,
//! policy bounds, incremental chunk tracking, and DLQ records.

pub mod codec;
mod policy;
mod status;

pub use crate::ssrf::validate_external_url as validate_embed_url;
pub use policy::{AutoRagPolicy, CreateAutoRagPolicyReq, EmbedEndpointConfig, validate_policy_id};
pub use status::{
    AutoRagDlqEntry, AutoRagEventKind, AutoRagObjectEvent, AutoRagStats, AutoRagStatusReply,
    DocChunkIndexRecord,
};

use crate::validation::validate_identifier;
use model::Result;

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

fn validate_rag_id(id: &str, err: &'static str) -> Result<()> {
    validate_identifier(id, MAX_AUTO_RAG_ID_BYTES, err)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "control")]
    use crate::events::CloudEvent;
    use crate::secret::SecretString;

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
