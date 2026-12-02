#![forbid(unsafe_code)]
//! Single-authority compact BLAKE3-sealed binary codecs for persisted Auto-RAG
//! records (`\x82rag_policy/`, `\x82rag_stats/`, `\x82rag_idx/`, `\x82rag_dlq/`).
//!
//! Shared across `crates/table` and `apps/cli` without violating MSA crate DAG
//! isolation. No legacy JSON fallback decoders are permitted.

use super::{
    AutoRagDlqEntry, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, AutoRagStats,
    DocChunkIndexRecord, EmbedEndpointConfig, MAX_AUTO_RAG_ID_BYTES, MAX_AUTO_RAG_OBJECT_BYTES,
};
use crate::validation::MAX_OBJECT_KEY_BYTES;
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Endian, checked_u32_len, open_sealed_frame,
        seal_versioned_frame,
    },
};

/// Sealed frame magic for [`AutoRagPolicy`] records under `\x82rag_policy/`.
pub const AUTO_RAG_POLICY_MAGIC: &[u8; 8] = b"GJRAGP01";
/// Sealed frame magic for [`AutoRagStats`] records under `\x82rag_stats/`.
pub const AUTO_RAG_STATS_MAGIC: &[u8; 8] = b"GJRAGS01";
/// Sealed frame magic for [`DocChunkIndexRecord`] records under `\x82rag_idx/`.
pub const AUTO_RAG_IDX_MAGIC: &[u8; 8] = b"GJRAGI01";
/// Sealed frame magic for standalone [`AutoRagDlqEntry`] records.
pub const AUTO_RAG_DLQ_ENTRY_MAGIC: &[u8; 8] = b"GJRAGD01";
/// Sealed frame magic for [`AutoRagDlqRecord`] entries persisted under `\x82rag_dlq/`.
pub const AUTO_RAG_DLQ_RECORD_MAGIC: &[u8; 8] = b"GJRAGR01";

const CODEC_VERSION: u16 = 1;
const ENDIAN: Endian = Endian::Big;

const MAX_BUCKET_BYTES: usize = 256;
const MAX_TABLE_OR_INDEX_BYTES: usize = 256;
const MAX_MODEL_OR_TYPE_BYTES: usize = 512;
const MAX_ETAG_BYTES: usize = 1024;
const MAX_ERROR_BYTES: usize = 64 * 1024;
const MAX_CHUNK_HASH_COUNT: usize = 1_000_000;
const MAX_CHUNK_ITEM_COUNT: usize = 1_000_000;
const MAX_SOURCE_CHUNKS: usize = 1_000_000;
const MAX_PREALLOC: usize = 4096;

/// Combined dead-letter queue record persisted under `\x82rag_dlq/`, pairing the
/// operator-visible [`AutoRagDlqEntry`] with the replayable [`AutoRagObjectEvent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoRagDlqRecord {
    pub entry: AutoRagDlqEntry,
    pub event: AutoRagObjectEvent,
}

fn read_usize_u32(reader: &mut BinaryReader<'_>, field: &'static str) -> Result<usize> {
    let raw = reader.read_u32(ENDIAN)?;
    usize::try_from(raw)
        .map_err(|_| Error::Corruption(format!("corrupt auto_rag {field}: u32 exceeds usize")))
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
        other => Err(Error::Corruption(format!(
            "corrupt auto_rag {field}: invalid optional tag {other}"
        ))),
    }
}

fn write_embed_config(writer: &mut BinaryWriter, cfg: &EmbedEndpointConfig) -> Result<()> {
    writer.write_str_u16(
        &cfg.endpoint_url,
        MAX_OBJECT_KEY_BYTES,
        "embed_endpoint_url",
        ENDIAN,
    )?;
    writer.write_str_u16(&cfg.model, MAX_MODEL_OR_TYPE_BYTES, "embed_model", ENDIAN)?;
    writer.write_opt_str_u16(
        cfg.api_key.as_deref(),
        MAX_OBJECT_KEY_BYTES,
        "embed_api_key",
        ENDIAN,
    )?;
    let dims = checked_u32_len(cfg.dimensions, "embed_dimensions")?;
    writer.write_u32(dims, ENDIAN);
    writer.write_bool(cfg.allow_local_loopback);
    Ok(())
}

fn read_embed_config(reader: &mut BinaryReader<'_>) -> Result<EmbedEndpointConfig> {
    let endpoint_url = reader
        .read_str_u16(MAX_OBJECT_KEY_BYTES, "embed_endpoint_url", ENDIAN)?
        .to_owned();
    let model = reader
        .read_str_u16(MAX_MODEL_OR_TYPE_BYTES, "embed_model", ENDIAN)?
        .to_owned();
    let api_key = reader
        .read_opt_str_u16(MAX_OBJECT_KEY_BYTES, "embed_api_key", ENDIAN)?
        .map(str::to_owned);
    let dimensions = read_usize_u32(reader, "embed_dimensions")?;
    let allow_local_loopback = reader.read_bool()?;
    Ok(EmbedEndpointConfig {
        endpoint_url,
        model,
        api_key,
        dimensions,
        allow_local_loopback,
    })
}

fn write_dlq_entry_body(writer: &mut BinaryWriter, entry: &AutoRagDlqEntry) -> Result<()> {
    writer.write_str_u16(&entry.entry_id, MAX_AUTO_RAG_ID_BYTES, "entry_id", ENDIAN)?;
    writer.write_str_u16(&entry.policy_id, MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?;
    writer.write_str_u16(
        &entry.event_type,
        MAX_MODEL_OR_TYPE_BYTES,
        "event_type",
        ENDIAN,
    )?;
    writer.write_str_u16(&entry.bucket, MAX_BUCKET_BYTES, "bucket", ENDIAN)?;
    writer.write_str_u16(
        &entry.object_key,
        MAX_OBJECT_KEY_BYTES,
        "object_key",
        ENDIAN,
    )?;
    writer.write_str_u32(&entry.error, MAX_ERROR_BYTES, "error", ENDIAN)?;
    writer.write_u32(entry.retry_count, ENDIAN);
    writer.write_u64(entry.failed_at_ms, ENDIAN);
    Ok(())
}

fn read_dlq_entry_body(reader: &mut BinaryReader<'_>) -> Result<AutoRagDlqEntry> {
    let entry_id = reader
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "entry_id", ENDIAN)?
        .to_owned();
    let policy_id = reader
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?
        .to_owned();
    let event_type = reader
        .read_str_u16(MAX_MODEL_OR_TYPE_BYTES, "event_type", ENDIAN)?
        .to_owned();
    let bucket = reader
        .read_str_u16(MAX_BUCKET_BYTES, "bucket", ENDIAN)?
        .to_owned();
    let object_key = reader
        .read_str_u16(MAX_OBJECT_KEY_BYTES, "object_key", ENDIAN)?
        .to_owned();
    let error = reader
        .read_str_u32(MAX_ERROR_BYTES, "error", ENDIAN)?
        .to_owned();
    let retry_count = reader.read_u32(ENDIAN)?;
    let failed_at_ms = reader.read_u64(ENDIAN)?;
    Ok(AutoRagDlqEntry {
        entry_id,
        policy_id,
        event_type,
        bucket,
        object_key,
        error,
        retry_count,
        failed_at_ms,
    })
}

fn write_object_event_body(writer: &mut BinaryWriter, event: &AutoRagObjectEvent) -> Result<()> {
    writer.write_str_u16(&event.event_id, MAX_AUTO_RAG_ID_BYTES, "event_id", ENDIAN)?;
    writer.write_u8(match event.kind {
        AutoRagEventKind::Put => 0,
        AutoRagEventKind::Delete => 1,
    });
    writer.write_str_u16(&event.bucket, MAX_BUCKET_BYTES, "bucket", ENDIAN)?;
    writer.write_str_u16(
        &event.object_key,
        MAX_OBJECT_KEY_BYTES,
        "object_key",
        ENDIAN,
    )?;
    writer.write_opt_str_u16(event.etag.as_deref(), MAX_ETAG_BYTES, "etag", ENDIAN)?;
    writer.write_opt_str_u16(
        event.content_type.as_deref(),
        MAX_MODEL_OR_TYPE_BYTES,
        "content_type",
        ENDIAN,
    )?;
    writer.write_u64(event.timestamp_ms, ENDIAN);

    let max_payload = MAX_AUTO_RAG_OBJECT_BYTES as usize;
    match &event.payload {
        None => writer.write_u8(0),
        Some(bytes) => {
            writer.write_u8(1);
            writer.write_bytes_u32(bytes, max_payload, "event_payload", ENDIAN)?;
        }
    }
    match &event.source_chunks {
        None => writer.write_u8(0),
        Some(chunks) => {
            writer.write_u8(1);
            writer.write_len_u32(chunks.len(), MAX_SOURCE_CHUNKS, "source_chunks", ENDIAN)?;
            for chunk in chunks {
                writer.write_bytes_u32(chunk, max_payload, "source_chunk", ENDIAN)?;
            }
        }
    }
    Ok(())
}

fn read_object_event_body(reader: &mut BinaryReader<'_>) -> Result<AutoRagObjectEvent> {
    let event_id = reader
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "event_id", ENDIAN)?
        .to_owned();
    let kind = match reader.read_u8()? {
        0 => AutoRagEventKind::Put,
        1 => AutoRagEventKind::Delete,
        other => {
            return Err(Error::Corruption(format!(
                "corrupt auto_rag event kind tag {other}"
            )));
        }
    };
    let bucket = reader
        .read_str_u16(MAX_BUCKET_BYTES, "bucket", ENDIAN)?
        .to_owned();
    let object_key = reader
        .read_str_u16(MAX_OBJECT_KEY_BYTES, "object_key", ENDIAN)?
        .to_owned();
    let etag = reader
        .read_opt_str_u16(MAX_ETAG_BYTES, "etag", ENDIAN)?
        .map(str::to_owned);
    let content_type = reader
        .read_opt_str_u16(MAX_MODEL_OR_TYPE_BYTES, "content_type", ENDIAN)?
        .map(str::to_owned);
    let timestamp_ms = reader.read_u64(ENDIAN)?;

    let max_payload = MAX_AUTO_RAG_OBJECT_BYTES as usize;
    let payload = match reader.read_u8()? {
        0 => None,
        1 => Some(
            reader
                .read_bytes_u32(max_payload, "event_payload", ENDIAN)?
                .to_vec(),
        ),
        other => {
            return Err(Error::Corruption(format!(
                "corrupt auto_rag event_payload tag {other}"
            )));
        }
    };
    let source_chunks = match reader.read_u8()? {
        0 => None,
        1 => {
            let count = reader.read_len_u32(MAX_SOURCE_CHUNKS, "source_chunks", ENDIAN)?;
            let mut chunks = Vec::with_capacity(count.min(MAX_PREALLOC));
            for _ in 0..count {
                chunks.push(
                    reader
                        .read_bytes_u32(max_payload, "source_chunk", ENDIAN)?
                        .to_vec(),
                );
            }
            Some(chunks)
        }
        other => {
            return Err(Error::Corruption(format!(
                "corrupt auto_rag source_chunks tag {other}"
            )));
        }
    };
    Ok(AutoRagObjectEvent {
        event_id,
        kind,
        bucket,
        object_key,
        etag,
        content_type,
        timestamp_ms,
        payload,
        source_chunks,
    })
}

/// Encode [`AutoRagPolicy`] into a compact BLAKE3-sealed binary frame.
pub fn encode_policy(policy: &AutoRagPolicy) -> Result<Vec<u8>> {
    seal_versioned_frame(AUTO_RAG_POLICY_MAGIC, CODEC_VERSION, ENDIAN, 256, |w| {
        w.write_str_u16(
            &policy.policy_id,
            MAX_AUTO_RAG_ID_BYTES,
            "policy_id",
            ENDIAN,
        )?;
        w.write_str_u16(
            &policy.source_bucket,
            MAX_BUCKET_BYTES,
            "source_bucket",
            ENDIAN,
        )?;
        w.write_str_u16(
            &policy.prefix_filter,
            MAX_OBJECT_KEY_BYTES,
            "prefix_filter",
            ENDIAN,
        )?;
        w.write_str_u16(
            &policy.target_table,
            MAX_TABLE_OR_INDEX_BYTES,
            "target_table",
            ENDIAN,
        )?;
        w.write_opt_str_u16(
            policy.vector_index_name.as_deref(),
            MAX_TABLE_OR_INDEX_BYTES,
            "vector_index_name",
            ENDIAN,
        )?;
        w.write_opt_str_u16(
            policy.sparse_index_name.as_deref(),
            MAX_TABLE_OR_INDEX_BYTES,
            "sparse_index_name",
            ENDIAN,
        )?;
        w.write_u32(
            checked_u32_len(policy.chunk_tokens, "chunk_tokens")?,
            ENDIAN,
        );
        w.write_u32(
            checked_u32_len(policy.chunk_overlap, "chunk_overlap")?,
            ENDIAN,
        );
        w.write_bool(policy.sparse_bm25);
        match &policy.dense_embed {
            None => w.write_u8(0),
            Some(cfg) => {
                w.write_u8(1);
                write_embed_config(w, cfg)?;
            }
        }
        w.write_u64(policy.max_object_bytes, ENDIAN);
        w.write_bool(policy.enabled);
        w.write_u64(policy.created_at_ms, ENDIAN);
        w.write_u64(policy.updated_at_ms, ENDIAN);
        Ok(())
    })
}

/// Decode a BLAKE3-sealed binary [`AutoRagPolicy`] frame. Rejects legacy JSON fail-closed.
pub fn decode_policy(bytes: &[u8]) -> Result<AutoRagPolicy> {
    let mut r = open_sealed_frame(
        bytes,
        AUTO_RAG_POLICY_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "auto_rag policy",
    )?;
    let policy_id = r
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?
        .to_owned();
    let source_bucket = r
        .read_str_u16(MAX_BUCKET_BYTES, "source_bucket", ENDIAN)?
        .to_owned();
    let prefix_filter = r
        .read_str_u16(MAX_OBJECT_KEY_BYTES, "prefix_filter", ENDIAN)?
        .to_owned();
    let target_table = r
        .read_str_u16(MAX_TABLE_OR_INDEX_BYTES, "target_table", ENDIAN)?
        .to_owned();
    let vector_index_name = r
        .read_opt_str_u16(MAX_TABLE_OR_INDEX_BYTES, "vector_index_name", ENDIAN)?
        .map(str::to_owned);
    let sparse_index_name = r
        .read_opt_str_u16(MAX_TABLE_OR_INDEX_BYTES, "sparse_index_name", ENDIAN)?
        .map(str::to_owned);
    let chunk_tokens = read_usize_u32(&mut r, "chunk_tokens")?;
    let chunk_overlap = read_usize_u32(&mut r, "chunk_overlap")?;
    let sparse_bm25 = r.read_bool()?;
    let dense_embed = match r.read_u8()? {
        0 => None,
        1 => Some(read_embed_config(&mut r)?),
        other => {
            return Err(Error::Corruption(format!(
                "corrupt auto_rag policy: invalid dense_embed tag {other}"
            )));
        }
    };
    let max_object_bytes = r.read_u64(ENDIAN)?;
    let enabled = r.read_bool()?;
    let created_at_ms = r.read_u64(ENDIAN)?;
    let updated_at_ms = r.read_u64(ENDIAN)?;
    r.finish()?;
    Ok(AutoRagPolicy {
        policy_id,
        source_bucket,
        prefix_filter,
        target_table,
        vector_index_name,
        sparse_index_name,
        chunk_tokens,
        chunk_overlap,
        sparse_bm25,
        dense_embed,
        max_object_bytes,
        enabled,
        created_at_ms,
        updated_at_ms,
    })
}

/// Encode [`AutoRagStats`] into a compact BLAKE3-sealed binary frame.
pub fn encode_stats(stats: &AutoRagStats) -> Result<Vec<u8>> {
    seal_versioned_frame(AUTO_RAG_STATS_MAGIC, CODEC_VERSION, ENDIAN, 128, |w| {
        w.write_str_u16(&stats.policy_id, MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?;
        w.write_u64(stats.indexed_objects, ENDIAN);
        w.write_u64(stats.indexed_chunks, ENDIAN);
        w.write_u64(stats.skipped_unchanged_chunks, ENDIAN);
        w.write_u64(stats.deleted_objects, ENDIAN);
        w.write_u64(stats.failed_events, ENDIAN);
        w.write_u64(stats.dlq_count, ENDIAN);
        w.write_u64(stats.last_sync_ms, ENDIAN);
        write_opt_str_u32(
            w,
            stats.last_error.as_deref(),
            MAX_ERROR_BYTES,
            "last_error",
        )
    })
}

/// Decode a BLAKE3-sealed binary [`AutoRagStats`] frame. Rejects legacy JSON fail-closed.
pub fn decode_stats(bytes: &[u8]) -> Result<AutoRagStats> {
    let mut r = open_sealed_frame(
        bytes,
        AUTO_RAG_STATS_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "auto_rag stats",
    )?;
    let policy_id = r
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?
        .to_owned();
    let indexed_objects = r.read_u64(ENDIAN)?;
    let indexed_chunks = r.read_u64(ENDIAN)?;
    let skipped_unchanged_chunks = r.read_u64(ENDIAN)?;
    let deleted_objects = r.read_u64(ENDIAN)?;
    let failed_events = r.read_u64(ENDIAN)?;
    let dlq_count = r.read_u64(ENDIAN)?;
    let last_sync_ms = r.read_u64(ENDIAN)?;
    let last_error = read_opt_str_u32(&mut r, MAX_ERROR_BYTES, "last_error")?;
    r.finish()?;
    Ok(AutoRagStats {
        policy_id,
        indexed_objects,
        indexed_chunks,
        skipped_unchanged_chunks,
        deleted_objects,
        failed_events,
        dlq_count,
        last_sync_ms,
        last_error,
    })
}

/// Encode [`DocChunkIndexRecord`] into a compact BLAKE3-sealed binary frame.
pub fn encode_chunk_index(record: &DocChunkIndexRecord) -> Result<Vec<u8>> {
    let hint = 128
        + record.source_chunk_hashes.len().saturating_mul(66)
        + record.chunk_item_keys.len().saturating_mul(64);
    seal_versioned_frame(AUTO_RAG_IDX_MAGIC, CODEC_VERSION, ENDIAN, hint, |w| {
        w.write_str_u16(
            &record.policy_id,
            MAX_AUTO_RAG_ID_BYTES,
            "policy_id",
            ENDIAN,
        )?;
        w.write_str_u16(&record.bucket, MAX_BUCKET_BYTES, "bucket", ENDIAN)?;
        w.write_str_u16(
            &record.object_key,
            MAX_OBJECT_KEY_BYTES,
            "object_key",
            ENDIAN,
        )?;
        w.write_opt_str_u16(
            record.source_etag.as_deref(),
            MAX_ETAG_BYTES,
            "source_etag",
            ENDIAN,
        )?;
        w.write_len_u32(
            record.source_chunk_hashes.len(),
            MAX_CHUNK_HASH_COUNT,
            "source_chunk_hashes",
            ENDIAN,
        )?;
        for hash in &record.source_chunk_hashes {
            w.write_str_u16(hash, MAX_MODEL_OR_TYPE_BYTES, "source_chunk_hash", ENDIAN)?;
        }
        w.write_len_u32(
            record.chunk_item_keys.len(),
            MAX_CHUNK_ITEM_COUNT,
            "chunk_item_keys",
            ENDIAN,
        )?;
        for (pk, sk) in &record.chunk_item_keys {
            w.write_str_u16(pk, MAX_OBJECT_KEY_BYTES, "chunk_item_pk", ENDIAN)?;
            w.write_str_u16(sk, MAX_OBJECT_KEY_BYTES, "chunk_item_sk", ENDIAN)?;
        }
        w.write_u64(record.updated_at_ms, ENDIAN);
        Ok(())
    })
}

/// Decode a BLAKE3-sealed binary [`DocChunkIndexRecord`] frame. Rejects legacy JSON fail-closed.
pub fn decode_chunk_index(bytes: &[u8]) -> Result<DocChunkIndexRecord> {
    let mut r = open_sealed_frame(
        bytes,
        AUTO_RAG_IDX_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "auto_rag chunk index",
    )?;
    let policy_id = r
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?
        .to_owned();
    let bucket = r
        .read_str_u16(MAX_BUCKET_BYTES, "bucket", ENDIAN)?
        .to_owned();
    let object_key = r
        .read_str_u16(MAX_OBJECT_KEY_BYTES, "object_key", ENDIAN)?
        .to_owned();
    let source_etag = r
        .read_opt_str_u16(MAX_ETAG_BYTES, "source_etag", ENDIAN)?
        .map(str::to_owned);
    let hash_count = r.read_len_u32(MAX_CHUNK_HASH_COUNT, "source_chunk_hashes", ENDIAN)?;
    let mut source_chunk_hashes = Vec::with_capacity(hash_count.min(MAX_PREALLOC));
    for _ in 0..hash_count {
        source_chunk_hashes.push(
            r.read_str_u16(MAX_MODEL_OR_TYPE_BYTES, "source_chunk_hash", ENDIAN)?
                .to_owned(),
        );
    }
    let key_count = r.read_len_u32(MAX_CHUNK_ITEM_COUNT, "chunk_item_keys", ENDIAN)?;
    let mut chunk_item_keys = Vec::with_capacity(key_count.min(MAX_PREALLOC));
    for _ in 0..key_count {
        let pk = r
            .read_str_u16(MAX_OBJECT_KEY_BYTES, "chunk_item_pk", ENDIAN)?
            .to_owned();
        let sk = r
            .read_str_u16(MAX_OBJECT_KEY_BYTES, "chunk_item_sk", ENDIAN)?
            .to_owned();
        chunk_item_keys.push((pk, sk));
    }
    let updated_at_ms = r.read_u64(ENDIAN)?;
    r.finish()?;
    Ok(DocChunkIndexRecord {
        policy_id,
        bucket,
        object_key,
        source_etag,
        source_chunk_hashes,
        chunk_item_keys,
        updated_at_ms,
    })
}

/// Encode a standalone [`AutoRagDlqEntry`] into a compact BLAKE3-sealed binary frame.
pub fn encode_dlq_entry(entry: &AutoRagDlqEntry) -> Result<Vec<u8>> {
    seal_versioned_frame(AUTO_RAG_DLQ_ENTRY_MAGIC, CODEC_VERSION, ENDIAN, 256, |w| {
        write_dlq_entry_body(w, entry)
    })
}

/// Decode a BLAKE3-sealed binary [`AutoRagDlqEntry`] frame. Rejects legacy JSON fail-closed.
pub fn decode_dlq_entry(bytes: &[u8]) -> Result<AutoRagDlqEntry> {
    let mut r = open_sealed_frame(
        bytes,
        AUTO_RAG_DLQ_ENTRY_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "auto_rag dlq entry",
    )?;
    let entry = read_dlq_entry_body(&mut r)?;
    r.finish()?;
    Ok(entry)
}

/// Encode a persisted [`AutoRagDlqRecord`] into a compact BLAKE3-sealed binary frame.
pub fn encode_dlq_record(record: &AutoRagDlqRecord) -> Result<Vec<u8>> {
    let payload_hint = record
        .event
        .payload
        .as_ref()
        .map_or(0, Vec::len)
        .saturating_add(
            record
                .event
                .source_chunks
                .as_ref()
                .map_or(0, |chunks| chunks.iter().map(Vec::len).sum()),
        );
    seal_versioned_frame(
        AUTO_RAG_DLQ_RECORD_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        512usize.saturating_add(payload_hint),
        |w| {
            write_dlq_entry_body(w, &record.entry)?;
            write_object_event_body(w, &record.event)
        },
    )
}

/// Decode a BLAKE3-sealed binary [`AutoRagDlqRecord`] frame. Rejects legacy JSON fail-closed.
pub fn decode_dlq_record(bytes: &[u8]) -> Result<AutoRagDlqRecord> {
    let mut r = open_sealed_frame(
        bytes,
        AUTO_RAG_DLQ_RECORD_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "auto_rag dlq record",
    )?;
    let entry = read_dlq_entry_body(&mut r)?;
    let event = read_object_event_body(&mut r)?;
    r.finish()?;
    Ok(AutoRagDlqRecord { entry, event })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto_rag::CreateAutoRagPolicyReq;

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
