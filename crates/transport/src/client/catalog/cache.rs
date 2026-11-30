use contracts::containers::{Container, Kind};
use model::{CachePadded, DatasetId, RwLockExt};
use std::{
    collections::HashMap,
    sync::RwLock,
    time::{Duration, Instant},
};

const MAX_RESOLUTION_CACHE_ENTRIES: usize = 4096;
const RESOLUTION_CACHE_SHARDS: usize = 16;
const MAX_RESOLUTION_CACHE_ENTRIES_PER_SHARD: usize =
    MAX_RESOLUTION_CACHE_ENTRIES / RESOLUTION_CACHE_SHARDS;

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
    shards: [CachePadded<RwLock<ResolutionCacheInner>>; RESOLUTION_CACHE_SHARDS],
}

fn shard_index(kind: Kind, name: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let kind_tag = match kind {
        Kind::Bucket => 1u64,
        Kind::Share => 2u64,
    };
    hash ^= kind_tag;
    hash = hash.wrapping_mul(0x0100_0000_01b3);
    for &b in name.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    ((hash ^ (hash >> 4) ^ (hash >> 32)) as usize) & (RESOLUTION_CACHE_SHARDS - 1)
}

impl ResolutionCache {
    pub(super) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            shards: std::array::from_fn(|_| {
                CachePadded::new(RwLock::new(ResolutionCacheInner::default()))
            }),
        }
    }

    pub(super) fn get(&self, kind: Kind, name: &str) -> Option<DatasetId> {
        let now = Instant::now();
        let guard = self.shards[shard_index(kind, name)].read_or_recover();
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
        let mut guard = self.shards[shard_index(kind, name)].write_or_recover();
        let entries = guard.entries.map_mut(kind);
        if entries.len() >= MAX_RESOLUTION_CACHE_ENTRIES_PER_SHARD {
            entries.retain(|_, entry| entry.expires_at > now);
            if entries.len() >= MAX_RESOLUTION_CACHE_ENTRIES_PER_SHARD
                && !entries.contains_key(name)
                && let Some(oldest_key) = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest_key);
            }
        }
        entries.insert(
            name.to_owned(),
            CachedResolution {
                dataset,
                expires_at,
            },
        );
        let known = guard.known_datasets.map_mut(kind);
        if known.len() >= MAX_RESOLUTION_CACHE_ENTRIES_PER_SHARD && !known.contains_key(name) {
            known.clear();
        }
        known.insert(name.to_owned(), dataset);
    }

    pub(super) fn invalidate(&self, kind: Kind, name: &str) -> Option<DatasetId> {
        let mut guard = self.shards[shard_index(kind, name)].write_or_recover();
        let from_entry = guard.entries.map_mut(kind).remove(name).map(|e| e.dataset);
        let from_known = guard.known_datasets.map_mut(kind).remove(name);
        from_known.or(from_entry)
    }

    pub(super) fn record_containers(&self, kind: Kind, containers: &[Container]) {
        if containers.is_empty() {
            return;
        }
        let mut per_shard: [Vec<&Container>; RESOLUTION_CACHE_SHARDS] =
            std::array::from_fn(|_| Vec::new());
        for c in containers {
            per_shard[shard_index(kind, &c.name)].push(c);
        }
        for (idx, batch) in per_shard.into_iter().enumerate() {
            if batch.is_empty() {
                continue;
            }
            let mut guard = self.shards[idx].write_or_recover();
            let known = guard.known_datasets.map_mut(kind);
            if known.len() >= MAX_RESOLUTION_CACHE_ENTRIES_PER_SHARD {
                known.clear();
            }
            for c in batch {
                if known.len() >= MAX_RESOLUTION_CACHE_ENTRIES_PER_SHARD
                    && !known.contains_key(&c.name)
                {
                    known.clear();
                }
                known.insert(c.name.clone(), DatasetId(c.dataset));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, thread};

    #[test]
    fn resolution_cache_shards_across_all_16_buckets_and_enforces_capacity() {
        let cache = ResolutionCache::new(Duration::from_secs(30));
        let mut seen_shards = [false; RESOLUTION_CACHE_SHARDS];
        for i in 0..256 {
            let name = format!("bucket-{i:04}");
            seen_shards[shard_index(Kind::Bucket, &name)] = true;
        }
        assert!(
            seen_shards.iter().all(|&seen| seen),
            "expected container names to distribute across all 16 shards"
        );

        // Exceed total cap (4096) with live unexpired entries and verify per-shard and total bounds.
        for i in 0..5000u64 {
            cache.insert(Kind::Bucket, &format!("live-{i}"), DatasetId(i + 1));
        }
        let mut total_entries = 0usize;
        let mut total_known = 0usize;
        for shard in &cache.shards {
            let guard = shard.read_or_recover();
            assert!(guard.entries.buckets.len() <= MAX_RESOLUTION_CACHE_ENTRIES_PER_SHARD);
            assert!(guard.known_datasets.buckets.len() <= MAX_RESOLUTION_CACHE_ENTRIES_PER_SHARD);
            total_entries += guard.entries.buckets.len();
            total_known += guard.known_datasets.buckets.len();
        }
        assert!(total_entries <= MAX_RESOLUTION_CACHE_ENTRIES);
        assert!(total_known <= MAX_RESOLUTION_CACHE_ENTRIES);

        let containers: Vec<Container> = (0..64u64)
            .map(|i| Container {
                kind: Kind::Share,
                name: format!("share-{i}"),
                id: format!("id-{i}"),
                dataset: 10_000 + i,
                revision: 1,
                slot: i as u32,
                read_only: false,
            })
            .collect();
        cache.record_containers(Kind::Share, &containers);
        assert_eq!(
            cache.invalidate(Kind::Share, "share-17"),
            Some(DatasetId(10_017))
        );
        assert_eq!(cache.invalidate(Kind::Share, "share-17"), None);
    }

    #[test]
    fn resolution_cache_concurrent_reads_writes_and_invalidations() {
        let cache = Arc::new(ResolutionCache::new(Duration::from_secs(10)));
        thread::scope(|scope| {
            for t in 0..8u64 {
                let c = Arc::clone(&cache);
                scope.spawn(move || {
                    for i in 0..128u64 {
                        let name = format!("tenant-{t}-bucket-{i}");
                        c.insert(Kind::Bucket, &name, DatasetId(t * 1000 + i + 1));
                        let _ = c.get(Kind::Bucket, &name);
                        if i % 4 == 0 {
                            assert_eq!(
                                c.invalidate(Kind::Bucket, &name),
                                Some(DatasetId(t * 1000 + i + 1))
                            );
                            assert!(c.get(Kind::Bucket, &name).is_none());
                        }
                    }
                });
            }
        });
    }
}
