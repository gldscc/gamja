//! Zero-`unsafe`, zero-external-dependency bounded CLOCK (Second-Chance) caches.
//!
//! - [`ClockCache`] & [`ShardedClockCache`]: entry-count-bounded CLOCK caches with
//!   `&self` atomic reference-bit tracking (plus optional [`crate::time::Clock`] TTL on
//!   [`ShardedClockCache`]).
//! - [`WeightedClockCache`] & [`ShardedWeightedClockCache`]: byte-budget-bounded CLOCK
//!   caches with O(1) amortized eviction and oversized-entry rejection.
//! - [`TtlClockCache`] & [`ShardedTtlClockCache`]: entry-count-bounded monotonic
//!   [`std::time::Instant`] TTL CLOCK caches with lazy expiry and `purge_expired()`.

mod clock;
mod ttl;
mod weighted;

pub use clock::{ClockCache, DEFAULT_SHARDED_CACHE_SHARDS, ShardedClockCache};
pub use ttl::{ShardedTtlClockCache, TtlClockCache};
pub use weighted::{ShardedWeightedClockCache, WeightedClockCache};

#[inline]
pub(super) fn shard_index<Q: std::hash::Hash + ?Sized>(key: &Q, shard_mask: usize) -> usize {
    use std::hash::Hasher as _;
    if shard_mask == 0 {
        return 0;
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hasher);
    let h = hasher.finish();
    ((h ^ (h >> 32)) as usize) & shard_mask
}
