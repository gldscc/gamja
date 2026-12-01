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
    fn clock_cache_crud_eviction_clamp_slot_reuse_and_concurrent_pin() {
        let mut c: ClockCache<String, i32> = ClockCache::new(3);
        assert!(c.is_empty() && c.capacity() == 3);
        assert_eq!(
            (
                c.insert("alpha".into(), 1),
                c.insert("beta".into(), 2),
                c.len()
            ),
            (None, None, 2)
        );
        assert_eq!((c.get("alpha"), c.get("missing")), (Some(&1), None));
        assert_eq!(c.insert("alpha".into(), 10), Some(1));
        assert_eq!(
            (c.remove("alpha"), c.remove("alpha"), c.len()),
            (Some(10), None, 1)
        );
        c.clear();
        assert!(c.is_empty());

        let mut ev = ClockCache::new(2);
        ev.insert("a", 1);
        ev.insert("b", 2);
        assert_eq!(ev.get("a"), Some(&1));
        ev.insert("c", 3);
        assert_eq!(
            (ev.get("b"), ev.get("a"), ev.get("c")),
            (None, Some(&1), Some(&3))
        );
        ev.insert("d", 4);
        assert_eq!(
            (ev.get("a"), ev.get("c"), ev.get("d")),
            (None, Some(&3), Some(&4))
        );

        let mut z = ClockCache::new(0);
        assert_eq!(z.capacity(), 1);
        z.insert(1, "one");
        z.insert(2, "two");
        assert_eq!((z.len(), z.get(&1), z.get(&2)), (1, None, Some(&"two")));

        let mut reuse = ClockCache::new(4);
        for r in 0..64u32 {
            for i in 0..4u32 {
                reuse.insert(r * 10 + i, i);
            }
            assert!(
                reuse.len() == 4
                    && reuse.slots.len() <= 4
                    && reuse.remove(&(r * 10 + 3)) == Some(3)
            );
        }

        let rw = RwLock::new(ClockCache::new(4));
        {
            let mut w = rw.write().unwrap();
            for (k, v) in [("hot1", 10), ("cold1", 20), ("hot2", 30), ("cold2", 40)] {
                w.insert(k, v);
            }
        }
        let bar = Arc::new(Barrier::new(4));
        std::thread::scope(|s| {
            for _ in 0..4 {
                let (b, r) = (Arc::clone(&bar), &rw);
                s.spawn(move || {
                    b.wait();
                    let g = r.read().unwrap();
                    assert_eq!((g.get("hot1"), g.get("hot2")), (Some(&10), Some(&30)));
                });
            }
        });
        let mut w = rw.write().unwrap();
        w.insert("new1", 50);
        w.insert("new2", 60);
        assert_eq!(
            (w.get("hot1"), w.get("hot2"), w.get("cold1"), w.get("cold2")),
            (Some(&10), Some(&30), None, None)
        );
    }
}
