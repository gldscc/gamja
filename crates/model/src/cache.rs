//! Zero-`unsafe`, zero-external-dependency bounded CLOCK (Second-Chance) cache.
//!
//! [`ClockCache::get`] takes `&self` and updates only a per-entry [`AtomicBool`]
//! reference bit, allowing `RwLock<ClockCache<K, V>>` read hits to scale
//! concurrently across all cores without write-lock upgrades.

use std::{
    borrow::Borrow,
    collections::HashMap,
    hash::Hash,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug)]
struct ClockSlot<K, V> {
    key: K,
    value: V,
    referenced: AtomicBool,
}

/// Bounded CLOCK (Second-Chance) cache with `&self` read-hit tracking.
#[derive(Debug)]
pub struct ClockCache<K, V> {
    capacity: usize,
    index: HashMap<K, usize>,
    slots: Vec<Option<ClockSlot<K, V>>>,
    free: Vec<usize>,
    hand: usize,
}

impl<K: Eq + Hash, V> ClockCache<K, V> {
    /// Creates a bounded cache retaining at most `capacity.max(1)` entries.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            index: HashMap::with_capacity(cap.min(256)),
            slots: Vec::with_capacity(cap.min(256)),
            free: Vec::new(),
            hand: 0,
        }
    }

    /// Returns the maximum number of cached entries.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the number of currently cached entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Returns `true` when no entries are cached.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Looks up `key` under a shared reference, setting the entry's reference bit.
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

    /// Inserts or updates `(key, value)`, returning the previous value if `key` existed.
    pub fn insert(&mut self, key: K, value: V) -> Option<V>
    where
        K: Clone,
    {
        if let Some(&idx) = self.index.get(&key)
            && let Some(slot) = self.slots.get_mut(idx).and_then(Option::as_mut)
        {
            let prev = std::mem::replace(&mut slot.value, value);
            *slot.referenced.get_mut() = true;
            return Some(prev);
        }
        if self.index.len() >= self.capacity {
            self.evict_one();
        }
        let idx = if let Some(slot_idx) = self.free.pop() {
            slot_idx
        } else {
            self.slots.push(None);
            self.slots.len() - 1
        };
        self.slots[idx] = Some(ClockSlot {
            key: key.clone(),
            value,
            referenced: AtomicBool::new(false),
        });
        self.index.insert(key, idx);
        None
    }

    /// Removes `key` from the cache, returning its value if present.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let idx = self.index.remove(key)?;
        let slot = self.slots.get_mut(idx).and_then(Option::take)?;
        self.free.push(idx);
        Some(slot.value)
    }

    /// Drops all cached entries.
    pub fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.free.clear();
        self.hand = 0;
    }

    fn evict_one(&mut self) {
        let len = self.slots.len();
        if len == 0 {
            return;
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
                }
                self.free.push(idx);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier, RwLock};

    #[test]
    fn get_insert_update_and_remove_basic() {
        let mut cache: ClockCache<String, i32> = ClockCache::new(3);
        assert!(cache.is_empty());
        assert_eq!(cache.capacity(), 3);

        assert_eq!(cache.insert("alpha".to_owned(), 1), None);
        assert_eq!(cache.insert("beta".to_owned(), 2), None);
        assert_eq!(cache.len(), 2);
        assert!(!cache.is_empty());

        // Borrowed lookup (&str for String key).
        assert_eq!(cache.get("alpha"), Some(&1));
        assert_eq!(cache.get("missing"), None);

        // Overwrite returns previous value.
        assert_eq!(cache.insert("alpha".to_owned(), 10), Some(1));
        assert_eq!(cache.get("alpha"), Some(&10));
        assert_eq!(cache.len(), 2);

        // Remove returns value and frees slot.
        assert_eq!(cache.remove("alpha"), Some(10));
        assert_eq!(cache.remove("alpha"), None);
        assert_eq!(cache.get("alpha"), None);
        assert_eq!(cache.len(), 1);

        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.get("beta"), None);
    }

    #[test]
    fn clock_eviction_gives_hot_entries_second_chance() {
        let mut cache = ClockCache::new(2);
        cache.insert("a", 1);
        cache.insert("b", 2);

        // Mark "a" as referenced via &self get.
        assert_eq!(cache.get("a"), Some(&1));

        // Inserting "c" sweeps "a" (clears ref bit) and evicts cold "b".
        cache.insert("c", 3);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get("b"), None);
        assert_eq!(cache.get("a"), Some(&1));
        assert_eq!(cache.get("c"), Some(&3));

        // Now "a" and "c" are referenced, hand is at slot 0 ("a").
        // Inserting "d" sweeps both and evicts "a".
        cache.insert("d", 4);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get("a"), None);
        assert_eq!(cache.get("c"), Some(&3));
        assert_eq!(cache.get("d"), Some(&4));
    }

    #[test]
    fn capacity_zero_clamps_to_one() {
        let mut cache = ClockCache::new(0);
        assert_eq!(cache.capacity(), 1);
        cache.insert(1, "one");
        cache.insert(2, "two");
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(&1), None);
        assert_eq!(cache.get(&2), Some(&"two"));
    }

    #[test]
    fn remove_and_reinsert_reuses_slots_without_unbounded_growth() {
        let mut cache = ClockCache::new(4);
        for round in 0..64u32 {
            for i in 0..4u32 {
                cache.insert(round * 10 + i, i);
            }
            assert_eq!(cache.len(), 4);
            assert!(cache.slots.len() <= 4);
            assert_eq!(cache.remove(&(round * 10 + 3)), Some(3));
            assert_eq!(cache.len(), 3);
        }
    }

    #[test]
    fn concurrent_reads_under_rwlock_pin_hot_keys() {
        let cache = RwLock::new(ClockCache::new(4));
        {
            let mut w = cache.write().unwrap();
            w.insert("hot1", 10);
            w.insert("cold1", 20);
            w.insert("hot2", 30);
            w.insert("cold2", 40);
        }

        let barrier = Arc::new(Barrier::new(4));
        std::thread::scope(|s| {
            for _ in 0..4 {
                let bar = Arc::clone(&barrier);
                let cache_ref = &cache;
                s.spawn(move || {
                    bar.wait();
                    let r = cache_ref.read().unwrap();
                    assert_eq!(r.get("hot1"), Some(&10));
                    assert_eq!(r.get("hot2"), Some(&30));
                });
            }
        });

        {
            let mut w = cache.write().unwrap();
            w.insert("new1", 50);
            w.insert("new2", 60);
            assert_eq!(w.len(), 4);
            assert_eq!(w.get("hot1"), Some(&10));
            assert_eq!(w.get("hot2"), Some(&30));
            assert_eq!(w.get("cold1"), None);
            assert_eq!(w.get("cold2"), None);
        }
    }
}
