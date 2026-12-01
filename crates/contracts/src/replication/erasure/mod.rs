//! Tier 2 Erasure Coding contracts for immutable sealed 64 MiB segments.

mod manifest;
mod policy;
mod scheme;
mod shard;

pub use manifest::{ShardPlacement, StripeManifest, StripeState};
pub use policy::{AutoSchemeResolution, ErasurePolicy, resolve_auto_erasure_scheme};
pub use scheme::ErasureScheme;
pub use shard::{ShardDigest, ShardKey, ShardMeta, ShardStore};
