//! Streaming CDC, independent compression, disk-resident exact deduplication, and durable manifests.
//! Service boundaries expose logical receipts; physical locations remain private.

pub mod chunking;
pub mod compression;
mod format;
pub mod gc;
mod index;
mod manifest;
mod pack;
mod recovery;
mod service;

pub use gc::{BlobStats, GcStats};
pub use service::BlobStore;
pub const RECORD_BYTES: usize = chunking::MAX_BYTES;

#[cfg(test)]
mod tests;
