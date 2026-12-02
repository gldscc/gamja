//! Byte-budgeted CLOCK (Second-Chance) cache with O(1) amortized eviction.

use super::{DEFAULT_SHARDED_CACHE_SHARDS, shard_index};
use crate::{CachePadded, RwLockExt};
use std::{
    borrow::Borrow,
    collections::HashMap,
    fmt,
    hash::Hash,
    sync::{
        RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Debug)]
struct WeightedSlot<K, V> {
    key: K,
    value: V,
    weight_bytes: usize,
    referenced: AtomicBool,
}

/// Byte-budgeted CLOCK (Second-Chance) cache with `&self` read-hit tracking.
///
/// Tracks `used_bytes()` against `max_bytes`. Entries larger than `max_bytes`
/// (or any entry when `max_bytes == 0`) are rejected without evicting existing entries.
#[derive(Debug)]
pub struct WeightedClockCache<K, V> {
    max_bytes: usize,
    total_bytes: usize,
    index: HashMap<K, usize>,
    slots: Vec<Option<WeightedSlot<K, V>>>,
    free: Vec<usize>,
    hand: usize,
}

impl<K: Eq + Hash, V> WeightedClockCache<K, V> {
    /// Creates an empty byte-budgeted CLOCK cache capped at `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            total_bytes: 0,
            index: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            hand: 0,
        }
    }

    /// Maximum byte budget configured for this cache.
    #[inline]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Total weight in bytes of all currently cached entries.
    #[inline]
    pub const fn used_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Number of currently cached entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Returns `true` when no entries are cached.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Returns `true` if `key` is currently present without altering its reference bit.
    #[inline]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.index.contains_key(key)
    }

    /// Looks up `key` under a shared reference, setting its CLOCK reference bit.
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let idx = *self.index.get(key)?;
        let slot = self.slots.get(idx)?.as_ref()?;
        slot.referenced.store(true, Ordering::Relaxed);
        Some(&slot.value)
    }

    /// Inserts or updates `(key, value)` with weight `weight_bytes`.
    ///
    /// Returns `Err(value)` if the entry exceeds `max_bytes` (or `max_bytes == 0`); if `key`
    /// previously existed, the stale entry is still removed so stale data is never served.
    /// Otherwise returns `Ok(previous_value)`.
    pub fn try_insert(
        &mut self,
        key: K,
        value: V,
        weight_bytes: usize,
    ) -> std::result::Result<Option<V>, V>
    where
        K: Clone,
    {
        let prev = self.invalidate(&key);
        if !self.fits(weight_bytes) {
            return Err(value);
        }
        let referenced = prev.is_some();
        self.insert_fresh(key, value, weight_bytes, referenced);
        Ok(prev)
    }

    /// Inserts or updates `(key, value)` with weight `weight_bytes`, returning the previous
    /// value if `key` existed. Oversized entries are rejected (and any stale entry for `key`
    /// is invalidated).
    pub fn insert(&mut self, key: K, value: V, weight_bytes: usize) -> Option<V>
    where
        K: Clone,
    {
        let prev = self.invalidate(&key);
        if !self.fits(weight_bytes) {
            return prev;
        }
        let referenced = prev.is_some();
        self.insert_fresh(key, value, weight_bytes, referenced);
        prev
    }

    /// Returns a reference to the cached value for `key`, or inserts `(key, value, weight_bytes)`
    /// if missing. Returns `None` if `key` was missing and `weight_bytes` exceeds `max_bytes`.
    pub fn get_or_insert(&mut self, key: K, weight_bytes: usize, value: V) -> Option<&V>
    where
        K: Clone,
    {
        self.get_or_insert_with(key, || (value, weight_bytes))
    }

    /// Returns a reference to the cached value for `key`, or constructs and inserts
    /// `init() -> (value, weight_bytes)` if missing. Returns `None` if the newly constructed
    /// entry exceeds `max_bytes`.
    pub fn get_or_insert_with<F>(&mut self, key: K, init: F) -> Option<&V>
    where
        K: Clone,
        F: FnOnce() -> (V, usize),
    {
        if self.index.contains_key(&key) {
            return self.get(&key);
        }
        let (value, weight_bytes) = init();
        if !self.fits(weight_bytes) {
            return None;
        }
        let idx = self.insert_fresh(key, value, weight_bytes, false);
        self.slots[idx].as_ref().map(|slot| &slot.value)
    }

    /// Removes `key` from the cache, returning its value and reclaiming its byte weight.
    pub fn invalidate<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let idx = self.index.remove(key)?;
        let slot = self.slots.get_mut(idx).and_then(Option::take)?;
        self.total_bytes = self.total_bytes.saturating_sub(slot.weight_bytes);
        self.free.push(idx);
        Some(slot.value)
    }

    /// Retains only entries satisfying `keep(&key, &value)`, reclaiming evicted byte weights.
    pub fn retain<F>(&mut self, mut keep: F) -> usize
    where
        F: FnMut(&K, &V) -> bool,
    {
        let mut removed = 0usize;
        for idx in 0..self.slots.len() {
            let evict = match self.slots[idx].as_ref() {
                Some(slot) => !keep(&slot.key, &slot.value),
                None => false,
            };
            if evict && let Some(slot) = self.slots[idx].take() {
                self.index.remove(&slot.key);
                self.total_bytes = self.total_bytes.saturating_sub(slot.weight_bytes);
                self.free.push(idx);
                removed += 1;
            }
        }
        if self.index.is_empty() {
            self.slots.clear();
            self.free.clear();
            self.total_bytes = 0;
            self.hand = 0;
        }
        removed
    }

    /// Drops all cached entries and resets `used_bytes()` to `0`.
    pub fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.free.clear();
        self.total_bytes = 0;
        self.hand = 0;
    }

    #[inline]
    const fn fits(&self, weight_bytes: usize) -> bool {
        self.max_bytes > 0 && weight_bytes <= self.max_bytes
    }

    fn insert_fresh(&mut self, key: K, value: V, weight_bytes: usize, referenced: bool) -> usize
    where
        K: Clone,
    {
        while self.total_bytes.saturating_add(weight_bytes) > self.max_bytes {
            if !self.evict_one() {
                break;
            }
        }
        let idx = if let Some(slot_idx) = self.free.pop() {
            slot_idx
        } else {
            self.slots.push(None);
            self.slots.len() - 1
        };
        self.slots[idx] = Some(WeightedSlot {
            key: key.clone(),
            value,
            weight_bytes,
            referenced: AtomicBool::new(referenced),
        });
        self.index.insert(key, idx);
        self.total_bytes = self.total_bytes.saturating_add(weight_bytes);
        idx
    }

    fn evict_one(&mut self) -> bool {
        let len = self.slots.len();
        if len == 0 || self.index.is_empty() {
            return false;
        }
        if self.hand >= len {
            self.hand = 0;
        }
        for _ in 0..(len.saturating_mul(2).saturating_add(1)) {
            let idx = self.hand;
            self.hand = (idx + 1) % len;
            let evict = match self.slots[idx].as_mut() {
                None => false,
                Some(slot) => {
                    let referenced = slot.referenced.get_mut();
                    if *referenced {
                        *referenced = false;
                        false
                    } else {
                        true
                    }
                }
            };
            if evict {
                if let Some(entry) = self.slots[idx].take() {
                    self.index.remove(&entry.key);
                    self.total_bytes = self.total_bytes.saturating_sub(entry.weight_bytes);
                }
                self.free.push(idx);
                return true;
            }
        }
        false
    }
}

type WeightedShard<K, V> = CachePadded<RwLock<WeightedClockCache<K, V>>>;

/// Cache-line-padded sharded [`WeightedClockCache`] for concurrent byte-budgeted workloads.
pub struct ShardedWeightedClockCache<K, V> {
    shard_mask: usize,
    shards: Box<[WeightedShard<K, V>]>,
}

impl<K: Eq + Hash, V> fmt::Debug for ShardedWeightedClockCache<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedWeightedClockCache")
            .field("shards", &self.shards.len())
            .field("max_bytes", &self.max_bytes())
            .field("used_bytes", &self.used_bytes())
            .field("len", &self.len())
            .finish()
    }
}

impl<K: Eq + Hash, V> ShardedWeightedClockCache<K, V> {
    /// Creates a sharded byte-budgeted CLOCK cache using up to [`DEFAULT_SHARDED_CACHE_SHARDS`]
    /// shards, falling back to 1 shard when `max_bytes < DEFAULT_SHARDED_CACHE_SHARDS`.
    pub fn new(max_bytes: usize) -> Self {
        Self::with_shards_and_min(max_bytes, DEFAULT_SHARDED_CACHE_SHARDS, 1)
    }

    /// Creates a sharded byte-budgeted CLOCK cache with `shard_count` rounded up to a power
    /// of two, falling back to 1 shard when `max_bytes < shard_count * min_bytes_per_shard`.
    pub fn with_shards_and_min(
        max_bytes: usize,
        shard_count: usize,
        min_bytes_per_shard: usize,
    ) -> Self {
        let desired = shard_count.max(1).next_power_of_two();
        let min_total = desired.saturating_mul(min_bytes_per_shard.max(1));
        let actual_shards = if max_bytes >= min_total { desired } else { 1 };
        let shard_mask = actual_shards - 1;
        let base = max_bytes / actual_shards;
        let rem = max_bytes % actual_shards;
        let shards = (0..actual_shards)
            .map(|idx| {
                CachePadded::new(RwLock::new(WeightedClockCache::new(
                    base + usize::from(idx < rem),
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

    pub fn max_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.read_or_recover().max_bytes())
            .sum()
    }

    pub fn used_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.read_or_recover().used_bytes())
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

    pub fn shard_used_bytes(&self, index: usize) -> Option<usize> {
        self.shards
            .get(index)
            .map(|s| s.read_or_recover().used_bytes())
    }

    pub fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
        V: Clone,
    {
        self.shards[shard_index(key, self.shard_mask)]
            .read_or_recover()
            .get(key)
            .cloned()
    }

    pub fn insert(&self, key: K, value: V, weight_bytes: usize) -> Option<V>
    where
        K: Clone,
    {
        self.shards[shard_index(&key, self.shard_mask)]
            .write_or_recover()
            .insert(key, value, weight_bytes)
    }

    pub fn invalidate<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.shards[shard_index(key, self.shard_mask)]
            .write_or_recover()
            .invalidate(key)
    }

    pub fn retain<F>(&self, mut keep: F) -> usize
    where
        F: FnMut(&K, &V) -> bool,
    {
        self.shards
            .iter()
            .map(|s| s.write_or_recover().retain(&mut keep))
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
    fn weighted_clock_cache_accounting_oversized_eviction_and_retain() {
        let mut cache = WeightedClockCache::new(100);
        assert!(cache.is_empty() && cache.used_bytes() == 0 && cache.max_bytes() == 100);

        // Oversized entry rejected without altering cache state.
        assert_eq!(cache.try_insert("huge", 999, 101), Err(999));
        assert!(cache.is_empty() && cache.used_bytes() == 0);
        assert_eq!(cache.get_or_insert("huge", 101, 999), None);
        assert!(cache.is_empty());

        // Zero-budget cache rejects everything.
        let mut zero: WeightedClockCache<&str, i32> = WeightedClockCache::new(0);
        assert_eq!(zero.insert("a", 1, 0), None);
        assert_eq!(zero.try_insert("a", 1, 1), Err(1));
        assert!(zero.is_empty() && zero.used_bytes() == 0);

        // Second-chance CLOCK eviction order under byte budget.
        assert_eq!(cache.insert("k1", 10, 20), None);
        assert_eq!(cache.insert("k2", 20, 30), None);
        assert_eq!(cache.insert("k3", 30, 40), None);
        assert_eq!((cache.len(), cache.used_bytes()), (3, 90));

        // Pin k1; k2 remains unreferenced and should be evicted first when k4 (35 bytes) arrives.
        assert_eq!(cache.get("k1"), Some(&10));
        assert_eq!(cache.insert("k4", 40, 35), None);
        assert_eq!(
            (
                cache.get("k1"),
                cache.get("k2"),
                cache.get("k3"),
                cache.get("k4"),
                cache.used_bytes()
            ),
            (Some(&10), None, Some(&30), Some(&40), 95)
        );

        // Updating existing key adjusts byte accounting accurately (growing and shrinking).
        assert_eq!(cache.insert("k3", 31, 15), Some(30));
        assert_eq!(cache.used_bytes(), 70);
        assert_eq!(cache.insert("k3", 32, 80), Some(31));
        assert!(cache.used_bytes() <= 100 && cache.get("k3") == Some(&32));

        // Overwriting existing key with oversized value invalidates stale entry.
        assert_eq!(cache.try_insert("k3", 33, 101), Err(33));
        assert_eq!(cache.get("k3"), None);
        assert_eq!(cache.used_bytes(), 0);

        // get_or_insert and invalidate/retain/clear.
        assert_eq!(cache.get_or_insert("a", 40, 1), Some(&1));
        assert_eq!(cache.get_or_insert("a", 99, 2), Some(&1));
        assert_eq!(cache.get_or_insert_with("b", || (2, 50)), Some(&2));
        assert_eq!((cache.len(), cache.used_bytes()), (2, 90));
        assert_eq!(cache.invalidate("a"), Some(1));
        assert_eq!((cache.len(), cache.used_bytes()), (1, 50));
        assert_eq!(cache.retain(|k, _| *k != "b"), 1);
        assert!(cache.is_empty() && cache.used_bytes() == 0);
        cache.insert("c", 3, 25);
        cache.clear();
        assert!(cache.is_empty() && cache.used_bytes() == 0);
    }

    #[test]
    fn sharded_weighted_clock_cache_concurrency_and_budgets() {
        assert_eq!(
            std::mem::align_of::<WeightedShard<u64, u64>>(),
            crate::CACHE_LINE_ALIGN
        );
        let small: ShardedWeightedClockCache<u64, u64> =
            ShardedWeightedClockCache::with_shards_and_min(1024, 16, 4096);
        assert_eq!((small.shard_count(), small.max_bytes()), (1, 1024));

        let budget = 16 * 4096;
        let cache: ShardedWeightedClockCache<String, u64> =
            ShardedWeightedClockCache::with_shards_and_min(budget, 16, 4096);
        assert_eq!((cache.shard_count(), cache.max_bytes()), (16, budget));

        let barrier = Arc::new(Barrier::new(8));
        std::thread::scope(|scope| {
            for t in 0..8u64 {
                let (c, bar) = (&cache, &barrier);
                scope.spawn(move || {
                    bar.wait();
                    for i in 0..200u64 {
                        let key = format!("k-{t}-{i}");
                        c.insert(key.clone(), i, 512);
                        if let Some(v) = c.get(&key) {
                            assert_eq!(v, i);
                        }
                        if i % 10 == 0 {
                            c.invalidate(&key);
                        }
                    }
                });
            }
        });
        assert!(cache.used_bytes() <= budget);
        for idx in 0..cache.shard_count() {
            assert!(cache.shard_used_bytes(idx).unwrap() <= 4096);
        }
        cache.clear();
        assert_eq!((cache.used_bytes(), cache.len()), (0, 0));
    }
}
