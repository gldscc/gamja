#![forbid(unsafe_code)]
//! Streaming FastCDC chunking and bounded Zstd/RAW chunk compression codec.

pub mod chunking;
pub mod compression;

pub const RECORD_BYTES: usize = model::cdc::MAX_BYTES;
