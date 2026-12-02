//! Bounded CLOCK (Second-Chance) cache with monotonic [`Instant`] per-entry TTL.

use super::{ClockCache, DEFAULT_SHARDED_CACHE_SHARDS, shard_index};
use crate::{CachePadded, RwLockExt};
use std::{
    borrow::Borrow,
    fmt,
    hash::Hash,
    sync::RwLock,
    time::{Duration, Instant},
};

#[derive(Debug, Clone)]
struct TtlEntry<V> {
    value: V,
    inserted_at: Instant,
    expires_at: Instant,
}

#[inline]
fn add_ttl(base: Instant, ttl: Duration) -> Instant {
    base.checked_add(ttl).unwrap_or(base)
}

/// Bounded-capacity CLOCK cache with per-entry monotonic [`Instant`] TTL,
/// lazy read-path expiry, and explicit [`Self::purge_expired`] compaction.
#[derive(Debug)]
pub struct TtlClockCache<K, V> {
    inner: ClockCache<K, TtlEntry<V>>,
    ttl: Duration,
}

impl<K: Eq + Hash, V> TtlClockCache<K, V> {
    /// Creates a bounded TTL CLOCK cache retaining at most `capacity.max(1)` entries
    /// with default per-entry `ttl`.
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            inner: ClockCache::new(capacity),
            ttl,
        }
    }

    /// Returns the default per-entry TTL.
    #[inline]
    pub const fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Updates the default TTL and recalculates entry deadlines relative to their insertion time.
    pub fn set_ttl(&mut self, ttl: Duration) {
        self.ttl = ttl;
        for entry in self.inner.iter_values_mut() {
            entry.expires_at = add_ttl(entry.inserted_at, ttl);
        }
    }

    /// Returns the maximum number of cached entries.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Returns the total number of stored entries (including not-yet-purged expired slots).
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when no entries are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Looks up `key` at [`Instant::now()`], returning `None` lazily if expired without
    /// modifying the CLOCK reference bit on expired entries.
    #[inline]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.get_at(key, Instant::now())
    }

    /// Looks up `key` at explicit monotonic `now`, setting the CLOCK reference bit only if live.
    pub fn get_at<Q>(&self, key: &Q, now: Instant) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner
            .get_if(key, |entry| entry.expires_at > now)
            .map(|entry| &entry.value)
    }

    /// Inserts or updates `(key, value)` with the cache's default TTL at [`Instant::now()`],
    /// returning the previous non-expired value if present.
    #[inline]
    pub fn insert(&mut self, key: K, value: V) -> Option<V>
    where
        K: Clone,
    {
        self.insert_with_ttl_at(key, value, self.ttl, Instant::now())
    }

    /// Inserts or updates `(key, value)` with the cache's default TTL at monotonic `now`.
    #[inline]
    pub fn insert_at(&mut self, key: K, value: V, now: Instant) -> Option<V>
    where
        K: Clone,
    {
        self.insert_with_ttl_at(key, value, self.ttl, now)
    }

    /// Inserts or updates `(key, value)` with an explicit per-entry `ttl` at [`Instant::now()`].
    #[inline]
    pub fn insert_with_ttl(&mut self, key: K, value: V, ttl: Duration) -> Option<V>
    where
        K: Clone,
    {
        self.insert_with_ttl_at(key, value, ttl, Instant::now())
    }

    /// Inserts or updates `(key, value)` with an explicit per-entry `ttl` at monotonic `now`,
    /// purging expired entries before evicting live entries when at capacity.
    pub fn insert_with_ttl_at(&mut self, key: K, value: V, ttl: Duration, now: Instant) -> Option<V>
    where
        K: Clone,
    {
        if self.inner.len() >= self.inner.capacity() && !self.inner.contains_key(&key) {
            self.purge_expired_at(now);
        }
        let entry = TtlEntry {
            value,
            inserted_at: now,
            expires_at: add_ttl(now, ttl),
        };
        self.inner
            .insert(key, entry)
            .filter(|prev| prev.expires_at > now)
            .map(|prev| prev.value)
    }

    /// Removes `key`, returning its value only if it had not expired at [`Instant::now()`].
    #[inline]
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.remove_at(key, Instant::now())
    }

    /// Removes `key`, returning its value only if it had not expired at monotonic `now`.
    pub fn remove_at<Q>(&mut self, key: &Q, now: Instant) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner
            .remove(key)
            .filter(|prev| prev.expires_at > now)
            .map(|prev| prev.value)
    }

    /// Removes all entries expired at [`Instant::now()`], returning the number purged.
    #[inline]
    pub fn purge_expired(&mut self) -> usize {
        self.purge_expired_at(Instant::now())
    }

    /// Removes all entries expired at monotonic `now`, returning the number purged.
    pub fn purge_expired_at(&mut self, now: Instant) -> usize {
        self.inner.retain(|_, entry| entry.expires_at > now)
    }

    /// Drops all cached entries.
    pub fn clear(&mut self) {
        self.inner.clear();
    }
}

type TtlShard<K, V> = CachePadded<RwLock<TtlClockCache<K, V>>>;

/// Cache-line-padded sharded [`TtlClockCache`] for concurrent read-mostly TTL workloads.
pub struct ShardedTtlClockCache<K, V> {
    shard_mask: usize,
    shards: Box<[TtlShard<K, V>]>,
}

impl<K: Eq + Hash, V> fmt::Debug for ShardedTtlClockCache<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedTtlClockCache")
            .field("shards", &self.shards.len())
            .field("capacity", &self.capacity())
            .field("len", &self.len())
            .finish()
    }
}

impl<K: Eq + Hash, V> ShardedTtlClockCache<K, V> {
    /// Creates a sharded TTL CLOCK cache with [`DEFAULT_SHARDED_CACHE_SHARDS`] shards.
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self::with_shards(capacity, DEFAULT_SHARDED_CACHE_SHARDS, ttl)
    }

    /// Creates a sharded TTL CLOCK cache with `shard_count` rounded up to a power of two
    /// (falling back to 1 shard when `capacity < shard_count`).
    pub fn with_shards(capacity: usize, shard_count: usize, ttl: Duration) -> Self {
        let cap = capacity.max(1);
        let desired = shard_count.max(1).next_power_of_two();
        let actual_shards = if cap >= desired { desired } else { 1 };
        let shard_mask = actual_shards - 1;
        let base = cap / actual_shards;
        let rem = cap % actual_shards;
        let shards = (0..actual_shards)
            .map(|idx| {
                CachePadded::new(RwLock::new(TtlClockCache::new(
                    base + usize::from(idx < rem),
                    ttl,
                )))
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { shard_mask, shards }
    }

    #[inline]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    pub fn capacity(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.read_or_recover().capacity())
            .sum()
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.read_or_recover().len()).sum()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn shard_len(&self, index: usize) -> Option<usize> {
        self.shards.get(index).map(|s| s.read_or_recover().len())
    }

    /// Looks up `key` under a shared shard read lock, lazily removing an expired entry if seen.
    pub fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
        V: Clone,
    {
        let idx = shard_index(key, self.shard_mask);
        let now = Instant::now();
        {
            let shard = self.shards[idx].read_or_recover();
            if !shard.inner.contains_key(key) {
                return None;
            }
            if let Some(val) = shard.get_at(key, now) {
                return Some(val.clone());
            }
        }
        let mut shard = self.shards[idx].write_or_recover();
        if let Some(val) = shard.get_at(key, now) {
            return Some(val.clone());
        }
        shard.remove_at(key, now);
        None
    }

    pub fn insert(&self, key: K, value: V) -> Option<V>
    where
        K: Clone,
    {
        self.shards[shard_index(&key, self.shard_mask)]
            .write_or_recover()
            .insert(key, value)
    }

    pub fn remove<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.shards[shard_index(key, self.shard_mask)]
            .write_or_recover()
            .remove(key)
    }

    pub fn purge_expired(&self) -> usize {
        let now = Instant::now();
        self.shards
            .iter()
            .map(|s| s.write_or_recover().purge_expired_at(now))
            .sum()
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            shard.write_or_recover().clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn ttl_clock_cache_lazy_expiry_purge_and_clock_eviction() {
        let t0 = Instant::now();
        let mut cache = TtlClockCache::new(2, Duration::from_secs(10));
        assert_eq!(cache.insert_at("a", 1, t0), None);
        assert_eq!(
            cache.insert_with_ttl_at("b", 2, Duration::from_secs(3), t0),
            None
        );

        let t2 = t0 + Duration::from_secs(2);
        assert_eq!(cache.get_at("a", t2), Some(&1));
        assert_eq!(cache.get_at("b", t2), Some(&2));

        // At t4, "b" is expired (lazy expiry returns None), while "a" remains live.
        let t4 = t0 + Duration::from_secs(4);
        assert_eq!(cache.get_at("b", t4), None);
        assert_eq!(cache.get_at("a", t4), Some(&1));

        // Inserting "c" when full purges expired "b" instead of evicting live "a".
        assert_eq!(cache.insert_at("c", 3, t4), None);
        assert_eq!(
            (
                cache.len(),
                cache.inner.peek("a").map(|e| e.value),
                cache.inner.peek("c").map(|e| e.value)
            ),
            (2, Some(1), Some(3))
        );

        // Touching "a" marks it referenced while "c" stays unreferenced; CLOCK evicts "c" for "d".
        assert_eq!(cache.get_at("a", t4), Some(&1));
        assert_eq!(cache.insert_at("d", 4, t4), None);
        assert_eq!(
            (
                cache.get_at("a", t4),
                cache.get_at("c", t4),
                cache.get_at("d", t4)
            ),
            (Some(&1), None, Some(&4))
        );

        // Explicit purge_expired_at clears entries whose deadline elapsed.
        let t11 = t0 + Duration::from_secs(11);
        assert_eq!(cache.purge_expired_at(t11), 1); // "a" expired at t0 + 10s, "d" lives until t4 + 10s
        assert_eq!((cache.len(), cache.get_at("d", t11)), (1, Some(&4)));

        // Dynamic set_ttl recalculates deadline relative to insertion time.
        cache.set_ttl(Duration::from_secs(5));
        assert_eq!(cache.get_at("d", t11), None);
        assert_eq!(cache.purge_expired_at(t11), 1);
        assert!(cache.is_empty());
    }

    #[test]
    fn sharded_ttl_clock_cache_concurrency_and_bounds() {
        assert_eq!(
            std::mem::align_of::<TtlShard<u64, u64>>(),
            crate::CACHE_LINE_ALIGN
        );
        let cache: ShardedTtlClockCache<String, u64> =
            ShardedTtlClockCache::new(64, Duration::from_secs(30));
        assert_eq!(
            (cache.shard_count(), cache.capacity()),
            (DEFAULT_SHARDED_CACHE_SHARDS, 64)
        );

        let barrier = Arc::new(Barrier::new(8));
        std::thread::scope(|scope| {
            for t in 0..8u64 {
                let (c, bar) = (&cache, &barrier);
                scope.spawn(move || {
                    bar.wait();
                    for i in 0..128u64 {
                        let key = format!("k-{t}-{i}");
                        c.insert(key.clone(), i);
                        if let Some(v) = c.get(&key) {
                            assert_eq!(v, i);
                        }
                        if i % 5 == 0 {
                            c.remove(&key);
                        }
                    }
                });
            }
        });
        assert!(cache.len() <= 64);
        assert_eq!(cache.purge_expired(), 0);
        cache.clear();
        assert!(cache.is_empty());
    }
}
