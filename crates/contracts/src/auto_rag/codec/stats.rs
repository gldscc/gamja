#![forbid(unsafe_code)]

use super::{CODEC_VERSION, ENDIAN, MAX_ERROR_BYTES, read_opt_str_u32, write_opt_str_u32};
use crate::auto_rag::{AutoRagStats, MAX_AUTO_RAG_ID_BYTES};
use model::{
    Result,
    binary::{Magic, open_sealed_frame, seal_versioned_frame},
};

/// Sealed frame magic for [`AutoRagStats`] records under `\x82rag_stats/`.
pub const AUTO_RAG_STATS_MAGIC: &[u8; 8] = &Magic::AutoRagStats.as_8();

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
