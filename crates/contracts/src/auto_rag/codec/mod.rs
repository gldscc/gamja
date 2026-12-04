#![forbid(unsafe_code)]
//! Single-authority compact BLAKE3-sealed binary codecs for persisted Auto-RAG
//! records (`\x82rag_policy/`, `\x82rag_stats/`, `\x82rag_idx/`, `\x82rag_dlq/`).
//!
//! Shared across `crates/table` and `apps/cli` without violating MSA crate DAG
//! isolation. No legacy JSON fallback decoders are permitted.

mod dlq;
mod index;
mod policy;
mod stats;

pub use dlq::{
    AUTO_RAG_DLQ_ENTRY_MAGIC, AUTO_RAG_DLQ_RECORD_MAGIC, AutoRagDlqRecord, decode_dlq_entry,
    decode_dlq_record, encode_dlq_entry, encode_dlq_record,
};
pub use index::{AUTO_RAG_IDX_MAGIC, decode_chunk_index, encode_chunk_index};
pub use policy::{AUTO_RAG_POLICY_MAGIC, decode_policy, encode_policy};
pub use stats::{AUTO_RAG_STATS_MAGIC, decode_stats, encode_stats};

use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian},
};

const CODEC_VERSION: u16 = 1;
const ENDIAN: Endian = Endian::Big;

const MAX_BUCKET_BYTES: usize = 256;
const MAX_TABLE_OR_INDEX_BYTES: usize = 256;
const MAX_MODEL_OR_TYPE_BYTES: usize = 512;
const MAX_ETAG_BYTES: usize = 1024;
const MAX_ERROR_BYTES: usize = 64 * 1024;
const MAX_PREALLOC: usize = 4096;

fn read_usize_u32(reader: &mut BinaryReader<'_>, field: &'static str) -> Result<usize> {
    let raw = reader.read_u32(ENDIAN)?;
    usize::try_from(raw).map_err(|_| {
        Error::Corruption(format!("corrupt auto_rag {field}: u32 exceeds usize").into())
    })
}

fn write_opt_str_u32(
    writer: &mut BinaryWriter,
    value: Option<&str>,
    max_len: usize,
    field: &'static str,
) -> Result<()> {
    match value {
        None => {
            writer.write_u8(0);
            Ok(())
        }
        Some(text) => {
            writer.write_u8(1);
            writer.write_str_u32(text, max_len, field, ENDIAN)
        }
    }
}

fn read_opt_str_u32(
    reader: &mut BinaryReader<'_>,
    max_len: usize,
    field: &'static str,
) -> Result<Option<String>> {
    match reader.read_u8()? {
        0 => Ok(None),
        1 => reader
            .read_str_u32(max_len, field, ENDIAN)
            .map(|s| Some(s.to_owned())),
        other => Err(Error::Corruption(
            format!("corrupt auto_rag {field}: invalid optional tag {other}").into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto_rag::{
        AutoRagDlqEntry, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, AutoRagStats,
        CreateAutoRagPolicyReq, DocChunkIndexRecord, EmbedEndpointConfig,
    };

    fn sample_policy(dense: Option<EmbedEndpointConfig>) -> AutoRagPolicy {
        CreateAutoRagPolicyReq {
            policy_id: "docs-hybrid".into(),
            source_bucket: "knowledge-base".into(),
            prefix_filter: "guides/".into(),
            target_table: "rag_chunks".into(),
            vector_index_name: dense.as_ref().map(|_| "rag_dense".into()),
            sparse_index_name: Some("rag_bm25".into()),
            chunk_tokens: 256,
            chunk_overlap: 32,
            sparse_bm25: true,
            dense_embed: dense,
            max_object_bytes: 8 * 1024 * 1024,
            enabled: true,
        }
        .into_policy(1_700_000_000_000)
        .unwrap()
    }

    fn assert_corrupt_variants<T: std::fmt::Debug>(
        valid: &[u8],
        legacy_json: &[u8],
        decode: fn(&[u8]) -> Result<T>,
    ) {
        // Legacy JSON must be rejected fail-closed.
        assert!(matches!(decode(legacy_json), Err(Error::Corruption(_))));

        // Bad magic must fail closed.
        let mut bad_magic = valid.to_vec();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(decode(&bad_magic), Err(Error::Corruption(_))));

        // Wrong version (with recomputed trailer) must fail closed.
        let mut wrong_ver_body = valid[8..valid.len() - 32].to_vec();
        wrong_ver_body[0..2].copy_from_slice(&2u16.to_be_bytes());
        let wrong_ver = model::binary::seal_blake3_frame(&valid[..8], &wrong_ver_body);
        assert!(matches!(decode(&wrong_ver), Err(Error::Corruption(_))));

        // Body corruption & trailer corruption must fail closed.
        for flip_at in [10, valid.len() - 1] {
            let mut corrupted = valid.to_vec();
            corrupted[flip_at] ^= 0x40;
            assert!(matches!(decode(&corrupted), Err(Error::Corruption(_))));
        }

        // Truncated frame must fail closed.
        assert!(matches!(
            decode(&valid[..valid.len() - 1]),
            Err(Error::Corruption(_))
        ));

        // Trailing bytes (even with valid BLAKE3) must fail closed.
        let mut trailing_body = valid[8..valid.len() - 32].to_vec();
        trailing_body.push(0xAA);
        let trailing = model::binary::seal_blake3_frame(&valid[..8], &trailing_body);
        assert!(matches!(decode(&trailing), Err(Error::Corruption(_))));
    }

    #[test]
    fn policy_stats_index_and_dlq_binary_codecs_roundtrip_and_reject_corruption() -> Result<()> {
        let pol_bm25 = sample_policy(None);
        let enc_bm25 = encode_policy(&pol_bm25)?;
        assert_eq!(&enc_bm25[..8], AUTO_RAG_POLICY_MAGIC);
        assert_eq!(decode_policy(&enc_bm25)?, pol_bm25);

        let pol_dense = sample_policy(Some(EmbedEndpointConfig {
            endpoint_url: "https://api.example.com/v1/embeddings".into(),
            model: "bge-m3".into(),
            api_key: Some("sk-secret-1234".into()),
            dimensions: 1024,
            allow_local_loopback: false,
        }));
        let enc_dense = encode_policy(&pol_dense)?;
        assert_eq!(decode_policy(&enc_dense)?, pol_dense);
        let legacy_pol = serde_json::to_vec(&pol_dense).unwrap();
        assert_corrupt_variants(&enc_dense, &legacy_pol, decode_policy);

        let stats = AutoRagStats {
            policy_id: "docs-hybrid".into(),
            indexed_objects: 12,
            indexed_chunks: 98,
            skipped_unchanged_chunks: 41,
            deleted_objects: 3,
            failed_events: 2,
            dlq_count: 1,
            last_sync_ms: 1_700_000_005_000,
            last_error: Some("upstream 503".into()),
        };
        let enc_stats = encode_stats(&stats)?;
        assert_eq!(&enc_stats[..8], AUTO_RAG_STATS_MAGIC);
        assert_eq!(decode_stats(&enc_stats)?, stats);
        let legacy_stats = serde_json::to_vec(&stats).unwrap();
        assert_corrupt_variants(&enc_stats, &legacy_stats, decode_stats);

        let idx = DocChunkIndexRecord {
            policy_id: "docs-hybrid".into(),
            bucket: "knowledge-base".into(),
            object_key: "guides/intro.md".into(),
            source_etag: Some("etag-99".into()),
            source_chunk_hashes: vec!["h1".into(), "h2".into()],
            chunk_item_keys: vec![
                ("rag#knowledge-base#guides/intro.md".into(), "000000".into()),
                ("rag#knowledge-base#guides/intro.md".into(), "000001".into()),
            ],
            updated_at_ms: 1_700_000_006_000,
        };
        let enc_idx = encode_chunk_index(&idx)?;
        assert_eq!(&enc_idx[..8], AUTO_RAG_IDX_MAGIC);
        assert_eq!(decode_chunk_index(&enc_idx)?, idx);
        let legacy_idx = serde_json::to_vec(&idx).unwrap();
        assert_corrupt_variants(&enc_idx, &legacy_idx, decode_chunk_index);

        let dlq_entry = AutoRagDlqEntry {
            entry_id: "dlq-1700000007000-000001".into(),
            policy_id: "docs-hybrid".into(),
            event_type: "object.put".into(),
            bucket: "knowledge-base".into(),
            object_key: "guides/intro.md".into(),
            error: "503 Service Unavailable".into(),
            retry_count: 2,
            failed_at_ms: 1_700_000_007_000,
        };
        let enc_entry = encode_dlq_entry(&dlq_entry)?;
        assert_eq!(&enc_entry[..8], AUTO_RAG_DLQ_ENTRY_MAGIC);
        assert_eq!(decode_dlq_entry(&enc_entry)?, dlq_entry);
        let legacy_entry = serde_json::to_vec(&dlq_entry).unwrap();
        assert_corrupt_variants(&enc_entry, &legacy_entry, decode_dlq_entry);

        let dlq_record = AutoRagDlqRecord {
            entry: dlq_entry.clone(),
            event: AutoRagObjectEvent {
                event_id: "evt-1".into(),
                kind: AutoRagEventKind::Put,
                bucket: "knowledge-base".into(),
                object_key: "guides/intro.md".into(),
                etag: Some("etag-99".into()),
                content_type: Some("text/markdown".into()),
                timestamp_ms: 1_700_000_007_000,
                payload: Some(b"# Hello Gamja".to_vec()),
                source_chunks: Some(vec![b"# Hello ".to_vec(), b"Gamja".to_vec()]),
            },
        };
        let enc_rec = encode_dlq_record(&dlq_record)?;
        assert_eq!(&enc_rec[..8], AUTO_RAG_DLQ_RECORD_MAGIC);
        assert_eq!(decode_dlq_record(&enc_rec)?, dlq_record);
        let legacy_rec = serde_json::json!({
            "entry": dlq_record.entry,
            "event": dlq_record.event,
        })
        .to_string()
        .into_bytes();
        assert_corrupt_variants(&enc_rec, &legacy_rec, decode_dlq_record);

        let delete_rec = AutoRagDlqRecord {
            entry: dlq_entry,
            event: AutoRagObjectEvent {
                event_id: "evt-2".into(),
                kind: AutoRagEventKind::Delete,
                bucket: "knowledge-base".into(),
                object_key: "guides/intro.md".into(),
                etag: None,
                content_type: None,
                timestamp_ms: 1_700_000_008_000,
                payload: None,
                source_chunks: None,
            },
        };
        assert_eq!(
            decode_dlq_record(&encode_dlq_record(&delete_rec)?)?,
            delete_rec
        );
        Ok(())
    }
}
