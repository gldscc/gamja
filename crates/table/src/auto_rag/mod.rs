#![forbid(unsafe_code)]
//! Storage-Native Auto-RAG core: format-aware UTF-8 chunker, FastCDC/BLAKE3 incremental
//! chunk diffing, 2-mode Table+Vector indexer, and async P2 outbox worker with `\x82rag_dlq/`.

pub mod chunker;
pub mod diff;
pub mod indexer;
mod schema;
mod store;
pub mod worker;

pub use chunker::{
    ContentFormat, TextChunk, approx_token_count, chunk_bytes, chunk_text, is_likely_binary,
    stream_chunk_reader,
};
pub use diff::{
    FASTCDC_MAX_BYTES, FASTCDC_MIN_BYTES, FASTCDC_TARGET_BYTES, FastCdcParams, SourceChunk,
    SourceChunkDiff, blake3_hex, diff_source_chunks, from_exact_source_chunks,
    split_fastcdc_source_chunks,
};
pub use indexer::{
    AutoRagIndexer, ChunkEmbedder, DEFAULT_EMBED_BATCH_SIZE, IndexObjectRequest,
    IndexedObjectOutcome, NoopEmbedder, chunk_sort_key, default_rag_table_schema, ensure_rag_table,
    object_partition_key,
};
pub use worker::{AutoRagProcessOutcome, AutoRagWorker, ReplayDlqReport};
