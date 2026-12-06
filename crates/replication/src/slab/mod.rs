//! Clean-slate universal KV-separated content-addressed `SlabFabric` engine:
//!
//! - Stage A (`slicer`): Single-pass `FastCDC` (`16/64/256 KiB`) + `[u64; 3]` `SuperFeatureSketch`
//!   and aligned `4 KiB / 64 KiB` frame slicing.
//! - Stage B (`cas`): Epoch-pinned pre-compression `BLAKE3-256` CAS dedup index (`Live -> Draining`).
//! - Stage C (`codec`): `ZERO_EXTENT` gate, `< 50 ns` entropy gate, sharded `ZstdCodecPool`,
//!   and `Depth-1` Super-Feature `Zstd` dictionary delta compression.
//! - Stage D (`packer`, `topology`, `stripe_writer`): Byte-exact log-structured `64 KiB` stripe
//!   packer and adaptive `1x / RS / LRC` `q = k + f` writer with Primary `Shard-0` affinity.
//! - Read Path (`cache`, `reader`): Bounded `S3-FIFO` (`volume::Store` budget) + `1-hop` direct
//!   systematic read + hedged `crates/erasure` reconstruction.
#![forbid(unsafe_code)]

mod batch;
pub mod cache;
pub mod cas;
pub mod codec;
mod compaction;
mod degrade;
pub mod format;
mod meta_log;
pub mod packer;
pub mod reader;
mod reader_repair;
pub mod slicer;
pub mod store;
mod store_port;
pub mod stripe_writer;
pub mod topology;
pub mod transport;

#[cfg(test)]
mod tests;

pub use cache::{SlabCacheStats, SlabS3FifoCache};
pub use cas::{CasIndex, CasState};
pub use codec::{
    ZstdCodecPool, compress_with_dictionary, decode_chunk_bytes, decompress_with_dictionary,
    encode_chunk, global_codec_pool, is_all_zero, should_try_compress,
};
pub use format::{
    SLAB_SEGMENT_MAX_BYTES, SLAB_SHARD_ALIGN_BYTES, SLAB_STRIPE_ALIGN_BYTES, SlabDescribePayload,
    SlabErasureProfile, SlabSegmentHeader, SlabShardStripeFrame, SlabShardStripeLocation,
    SlabStripeHeader,
};
pub use packer::{PackedStripe, StagedChunk, StripePacker};
pub use reader::{SlabReadOptions, SlabReadStats, SlabReader};
pub use slicer::{ALIGNED_FRAME_4K, ALIGNED_FRAME_64K, slice_aligned_frames};
pub use store::{SlabFabric, SlabFabricConfig, SlabFabricStats};
pub use stripe_writer::{SlabDirectory, SlabStripeRecord, write_packed_stripe};
pub use topology::{SlabPlacementPlan, plan_slab_placement, select_erasure_profile};
pub use transport::{LocalSlabTransport, SlabShardTransport};
