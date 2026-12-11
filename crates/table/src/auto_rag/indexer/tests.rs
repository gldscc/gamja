use super::*;
use crate::{auto_rag::store::idx_key, engine::TableEngine};
use contracts::{
    auto_rag::{AUTO_RAG_IDX_PREFIX, CreateAutoRagPolicyReq},
    table::TableId,
};
use model::{Result, cdc::FastCdcParams};
use std::sync::Arc;
use volume::{Limits, Store, device::Group};

#[test]
fn source_identity_keys_preserve_golden_digests() {
    for (object_key, digest) in [
        (
            "guides/intro.md",
            "614b39a7f0e3c671ff4ae491888cca0474b1b9bcdf60f534df51a62cb0ddf1f9",
        ),
        (
            "guides/한글📚.md",
            "6b36edebf8835c4327527b97bfcc720b1add2ffcd5e2045ba60b5b6852527c8c",
        ),
    ] {
        assert_eq!(
            idx_key("policy", "docs", object_key),
            [AUTO_RAG_IDX_PREFIX, b"policy/", digest.as_bytes()].concat()
        );
        assert_eq!(
            object_partition_key("docs", object_key),
            format!("rag#docs#{object_key}")
        );
    }
}

#[test]
fn oversized_partition_keys_share_metadata_digest_at_byte_boundary() {
    let below_limit = MAX_PARTITION_KEY_BYTES - "rag#docs#".len() - 1;
    // Both keys are one byte below the limit, although the Unicode key has fewer characters.
    let unicode_key = format!(
        "{}{}",
        "é".repeat(below_limit / 2),
        "a".repeat(below_limit % 2)
    );
    for (mut key, digest) in [
        (
            "a".repeat(below_limit),
            "c0583ce788188032852848788758a409603c852b772fb0a879d2297849442464",
        ),
        (
            unicode_key,
            "904f1ad2d05463ee614d4ed71a57998c65008de3c206c8e5edd126fb3f32a054",
        ),
    ] {
        for expected_len in [MAX_PARTITION_KEY_BYTES - 1, MAX_PARTITION_KEY_BYTES] {
            let candidate = format!("rag#docs#{key}");
            assert_eq!(candidate.len(), expected_len);
            assert_eq!(object_partition_key("docs", &key), candidate);
            key.push('x');
        }
        assert_eq!(format!("rag#docs#{key}").len(), MAX_PARTITION_KEY_BYTES + 1);
        assert_eq!(
            object_partition_key("docs", &key),
            format!("rag#docs#h#{digest}")
        );
        assert_eq!(
            idx_key("policy", "docs", &key),
            [AUTO_RAG_IDX_PREFIX, b"policy/", digest.as_bytes()].concat()
        );
    }
}

#[test]
fn index_object_request_indexes_and_skips_unchanged_payload() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let group = Group::create_image(dir.path().join("idx-req.img"), 16 << 20)?;
    let store = Arc::new(Store::new(group, Limits::default())?);
    let engine = TableEngine::new_for_test(store);
    let policy = CreateAutoRagPolicyReq {
        policy_id: "idx-req-policy".into(),
        source_bucket: "docs".into(),
        prefix_filter: "guides/".into(),
        target_table: "rag_idx_req_tbl".into(),
        vector_index_name: None,
        sparse_index_name: Some("rag_bm25".into()),
        chunk_tokens: 64,
        chunk_overlap: 8,
        sparse_bm25: true,
        dense_embed: None,
        max_object_bytes: 1024 * 1024,
        enabled: true,
    }
    .into_policy(1_700_000_000_000)?;
    ensure_rag_table(&engine, TableId(910), &policy)?;

    let indexer = AutoRagIndexer::new(&engine, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));
    let payload = b"# Title\n\nFirst paragraph.\n\nSecond paragraph.";

    let first = indexer.index_object(IndexObjectRequest {
        policy: &policy,
        bucket: "docs",
        object_key: "guides/intro.md",
        etag: Some("etag-1"),
        content_type: Some("TEXT/MARKDOWN"),
        payload,
        exact_source_chunks: None,
        prev_record: None,
        now_ms: 1_700_000_001_000,
    })?;
    assert!(first.indexed_chunks > 0);
    assert_eq!(first.skipped_unchanged_chunks, 0);
    assert_eq!(first.record.source_etag.as_deref(), Some("etag-1"));

    let second = indexer.index_object(IndexObjectRequest {
        policy: &policy,
        bucket: "docs",
        object_key: "guides/intro.md",
        etag: Some("etag-1"),
        content_type: Some("TEXT/MARKDOWN"),
        payload,
        exact_source_chunks: None,
        prev_record: Some(&first.record),
        now_ms: 1_700_000_002_000,
    })?;
    assert_eq!(second.indexed_chunks, 0);
    assert_eq!(second.skipped_unchanged_chunks, first.indexed_chunks);
    Ok(())
}
