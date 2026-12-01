//! Lock-free `ArcSwap`-backed CoW registries and cache-line-padded write-lock shards.

use crate::engine::vector_search;
use arc_swap::{ArcSwap, Guard};
use contracts::table::TableId;
use model::CachePadded;
use parking_lot::Mutex;
use std::{borrow::Borrow, collections::BTreeMap, sync::Arc};

/// Wait-free `ArcSwap<BTreeMap>` registry with serialized Copy-on-Write updates.
pub(crate) struct CowMap<K, V> {
    map: ArcSwap<BTreeMap<K, V>>,
    write_lock: Mutex<()>,
}

impl<K: Ord + Clone, V: Clone> CowMap<K, V> {
    pub(crate) fn new() -> Self {
        Self {
            map: ArcSwap::from_pointee(BTreeMap::new()),
            write_lock: Mutex::new(()),
        }
    }

    #[inline]
    pub(crate) fn load(&self) -> Guard<Arc<BTreeMap<K, V>>> {
        self.map.load()
    }

    pub(crate) fn insert(&self, key: K, value: V) {
        let _guard = self.write_lock.lock();
        let mut next = (**self.map.load()).clone();
        next.insert(key, value);
        self.map.store(Arc::new(next));
    }

    pub(crate) fn get_or_insert_with(&self, key: K, create: impl FnOnce() -> V) -> V {
        if let Some(existing) = self.map.load().get(&key) {
            return existing.clone();
        }
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if let Some(existing) = current.get(&key) {
            return existing.clone();
        }
        let value = create();
        let mut next = (**current).clone();
        next.insert(key, value.clone());
        self.map.store(Arc::new(next));
        value
    }

    pub(crate) fn insert_unless(
        &self,
        key: K,
        value: V,
        keep_existing: impl FnOnce(&V) -> bool,
    ) -> V {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if let Some(existing) = current.get(&key)
            && keep_existing(existing)
        {
            return existing.clone();
        }
        let mut next = (**current).clone();
        next.insert(key, value.clone());
        self.map.store(Arc::new(next));
        value
    }

    pub(crate) fn update_if(
        &self,
        should_update: impl FnOnce(&BTreeMap<K, V>) -> bool,
        mutate: impl FnOnce(&mut BTreeMap<K, V>),
    ) -> bool {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if !should_update(&current) {
            return false;
        }
        let mut next = (**current).clone();
        mutate(&mut next);
        self.map.store(Arc::new(next));
        true
    }

    pub(crate) fn remove(&self, key: &K) -> bool {
        self.remove_if(key, |_| true)
    }

    pub(crate) fn remove_if<Q: Ord + ?Sized>(&self, key: &Q, pred: impl FnOnce(&V) -> bool) -> bool
    where
        K: Borrow<Q>,
    {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if !current.get(key).is_some_and(pred) {
            return false;
        }
        let mut next = (**current).clone();
        next.remove(key);
        self.map.store(Arc::new(next));
        true
    }

    pub(crate) fn retain(&self, keep: impl Fn(&K, &V) -> bool) {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if current.iter().all(|(k, v)| keep(k, v)) {
            return;
        }
        let mut next = (**current).clone();
        next.retain(|k, v| keep(k, v));
        self.map.store(Arc::new(next));
    }
}

pub(crate) type SpfreshIndexCache =
    Arc<CowMap<(TableId, u32), Arc<vector_search::CachedSpfreshIndex>>>;
pub(crate) type SpfreshGenMap =
    Arc<CowMap<(TableId, u32), Arc<vector_search::SpfreshIndexGeneration>>>;
pub(crate) type VecDeltaTrackerMap =
    Arc<CowMap<(TableId, u32), Arc<vector_search::VecDeltaTracker>>>;

pub(crate) const WRITE_LOCK_SHARDS: usize = 64;
pub(crate) type WriteLockShards = [CachePadded<Mutex<()>>; WRITE_LOCK_SHARDS];

#[inline]
pub(crate) fn write_lock_shard_index(table_id: TableId) -> usize {
    (table_id.0 as usize) & (WRITE_LOCK_SHARDS - 1)
}
