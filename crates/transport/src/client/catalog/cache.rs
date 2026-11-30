use contracts::containers::{Container, Kind};
use model::{DatasetId, RwLockExt};
use std::{
    collections::HashMap,
    sync::RwLock,
    time::{Duration, Instant},
};

const MAX_RESOLUTION_CACHE_ENTRIES: usize = 4096;

struct CachedResolution {
    dataset: DatasetId,
    expires_at: Instant,
}

struct KindMaps<V> {
    buckets: HashMap<String, V>,
    shares: HashMap<String, V>,
}

impl<V> Default for KindMaps<V> {
    fn default() -> Self {
        Self {
            buckets: HashMap::new(),
            shares: HashMap::new(),
        }
    }
}

impl<V> KindMaps<V> {
    fn map(&self, kind: Kind) -> &HashMap<String, V> {
        match kind {
            Kind::Bucket => &self.buckets,
            Kind::Share => &self.shares,
        }
    }

    fn map_mut(&mut self, kind: Kind) -> &mut HashMap<String, V> {
        match kind {
            Kind::Bucket => &mut self.buckets,
            Kind::Share => &mut self.shares,
        }
    }
}

#[derive(Default)]
struct ResolutionCacheInner {
    entries: KindMaps<CachedResolution>,
    known_datasets: KindMaps<DatasetId>,
}

pub(super) struct ResolutionCache {
    ttl: Duration,
    inner: RwLock<ResolutionCacheInner>,
}

impl ResolutionCache {
    pub(super) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            inner: RwLock::new(ResolutionCacheInner::default()),
        }
    }

    pub(super) fn get(&self, kind: Kind, name: &str) -> Option<DatasetId> {
        let now = Instant::now();
        let guard = self.inner.read_or_recover();
        guard
            .entries
            .map(kind)
            .get(name)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| entry.dataset)
    }

    pub(super) fn insert(&self, kind: Kind, name: &str, dataset: DatasetId) {
        let now = Instant::now();
        let expires_at = now + self.ttl;
        let mut guard = self.inner.write_or_recover();
        let entries = guard.entries.map_mut(kind);
        if entries.len() >= MAX_RESOLUTION_CACHE_ENTRIES {
            entries.retain(|_, entry| entry.expires_at > now);
        }
        entries.insert(
            name.to_owned(),
            CachedResolution {
                dataset,
                expires_at,
            },
        );
        guard
            .known_datasets
            .map_mut(kind)
            .insert(name.to_owned(), dataset);
    }

    pub(super) fn invalidate(&self, kind: Kind, name: &str) -> Option<DatasetId> {
        let mut guard = self.inner.write_or_recover();
        let from_entry = guard.entries.map_mut(kind).remove(name).map(|e| e.dataset);
        let from_known = guard.known_datasets.map_mut(kind).remove(name);
        from_known.or(from_entry)
    }

    pub(super) fn record_containers(&self, kind: Kind, containers: &[Container]) {
        let mut guard = self.inner.write_or_recover();
        let known = guard.known_datasets.map_mut(kind);
        if known.len() >= MAX_RESOLUTION_CACHE_ENTRIES {
            known.clear();
        }
        for c in containers {
            known.insert(c.name.clone(), DatasetId(c.dataset));
        }
    }
}
