#![forbid(unsafe_code)]
//! In-memory cache of durable per-dataset byte usage and container name lookups.
//!
//! Durable counters live under `QUOTA_DATASET_BYTES_PREFIX` (`\x82ops/quota/ds_bytes/<u64_be>`)
//! on each dataset's owning shard and are updated atomically inside the owner mutation commit
//! (`crates/metadata`, `crates/filesystem`, and `crates/pool`); their baselines are established
//! by the owning Pool at open. This module NEVER writes durable state: it reads durable counters
//! at startup, on promotion before serving writes, and after each committed mutation.

use super::AgentQuotaRuntime;
use contracts::containers::{Directory, Kind as ContainerKind};
#[cfg(test)]
use model::Error;
use model::{DatasetId, Result};
use pool::{MicroStoreRouter, QuotaDecision, QuotaReservation, QuotaScope};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Load every durable per-dataset counter (persisted value plus uncheckpointed approval-journal
/// deltas) from all healthy shards. Missing baselines never exist here: each Pool establishes
/// them at open, before journal recovery (`pool::Pool` quota baseline initialization).
fn load_durable_dataset_bytes(
    router: &MicroStoreRouter,
) -> Result<BTreeMap<DatasetId, Arc<AtomicU64>>> {
    let mut seeded = BTreeMap::new();
    for shard in router.healthy_shards() {
        for (dataset, bytes) in shard.durable_dataset_bytes_all()? {
            seeded.insert(dataset, Arc::new(AtomicU64::new(bytes)));
        }
    }
    Ok(seeded)
}

/// Seed in-memory per-dataset logical byte totals on startup from durable counters across all
/// healthy shards.
pub(super) fn seed_durable_dataset_bytes(
    router: &MicroStoreRouter,
) -> Result<BTreeMap<DatasetId, Arc<AtomicU64>>> {
    load_durable_dataset_bytes(router)
}

impl AgentQuotaRuntime {
    pub fn tracked_dataset_bytes(&self, dataset: DatasetId) -> u64 {
        self.dataset_bytes
            .load()
            .get(&dataset)
            .map_or(0, |a| a.load(Ordering::Acquire))
    }

    /// Reload durable per-dataset counters from every installed shard and refresh container
    /// caches and active enforcer usage BEFORE the promoted shard serves writes.
    pub fn reload_durable_counters(&self) -> Result<()> {
        let mut buckets = BTreeMap::new();
        for entry in self.catalog.containers(ContainerKind::Bucket)? {
            buckets.insert(DatasetId(entry.dataset), entry.name);
        }
        let mut shares = BTreeMap::new();
        for entry in self.catalog.containers(ContainerKind::Share)? {
            shares.insert(DatasetId(entry.dataset), entry.name);
        }
        let reloaded = load_durable_dataset_bytes(&self.router)?;
        {
            let _cache = self.cache_write.lock();
            self.bucket_cache.store(Arc::new(buckets));
            self.share_cache.store(Arc::new(shares));
        }
        {
            let _bytes = self.dataset_bytes_write.lock();
            self.dataset_bytes.store(Arc::new(reloaded));
            self.stale_datasets.lock().clear();
        }
        for scope in self.enforcer.active_scopes() {
            let bytes = self.tracked_bytes_for_scope(&scope).unwrap_or(0);
            self.enforcer.set_usage(&scope, bytes, bytes);
        }
        Ok(())
    }

    /// Evict a retired dataset from in-memory caches after its durable counter has already been
    /// deleted by the retirement commit batch.
    pub fn evict_dataset(&self, dataset: DatasetId) {
        {
            let _guard = self.dataset_bytes_write.lock();
            let current = self.dataset_bytes.load();
            if current.contains_key(&dataset) {
                let mut next = (**current).clone();
                next.remove(&dataset);
                self.dataset_bytes.store(Arc::new(next));
            }
        }
        {
            let _guard = self.cache_write.lock();
            let buckets = self.bucket_cache.load();
            if buckets.contains_key(&dataset) {
                let mut next = (**buckets).clone();
                next.remove(&dataset);
                self.bucket_cache.store(Arc::new(next));
            }
            let shares = self.share_cache.load();
            if shares.contains_key(&dataset) {
                let mut next = (**shares).clone();
                next.remove(&dataset);
                self.share_cache.store(Arc::new(next));
            }
        }
    }

    fn set_cached_dataset_bytes(&self, dataset: DatasetId, bytes: u64) {
        if let Some(counter) = self.dataset_bytes.load().get(&dataset) {
            counter.store(bytes, Ordering::Release);
            return;
        }
        let _guard = self.dataset_bytes_write.lock();
        let current = self.dataset_bytes.load();
        if let Some(counter) = current.get(&dataset) {
            counter.store(bytes, Ordering::Release);
        } else {
            let mut next = (**current).clone();
            next.insert(dataset, Arc::new(AtomicU64::new(bytes)));
            self.dataset_bytes.store(Arc::new(next));
        }
    }

    fn apply_fallback_cached_delta(&self, dataset: DatasetId, delta: i64) {
        if delta == 0 {
            return;
        }
        if let Some(counter) = self.dataset_bytes.load().get(&dataset) {
            apply_signed_counter(counter, delta);
            return;
        }
        let _guard = self.dataset_bytes_write.lock();
        let current = self.dataset_bytes.load();
        if let Some(counter) = current.get(&dataset) {
            apply_signed_counter(counter, delta);
        } else {
            let mut next = (**current).clone();
            let initial = u64::try_from(delta).unwrap_or(0);
            next.insert(dataset, Arc::new(AtomicU64::new(initial)));
            self.dataset_bytes.store(Arc::new(next));
        }
    }

    fn read_durable_dataset_bytes(&self, dataset: DatasetId) -> Result<u64> {
        #[cfg(test)]
        if self.inject_refresh_failure.swap(false, Ordering::AcqRel) {
            return Err(Error::Conflict(
                "injected durable quota refresh failure".into(),
            ));
        }
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        Ok(shard.durable_dataset_bytes(dataset)?.unwrap_or(0))
    }

    /// Refresh the in-memory per-dataset cache from the owning shard's committed durable value
    /// after an owner mutation committed. The mutation outcome is already durable, so a failed
    /// read never surfaces to the caller: the cache takes the committed `fallback_delta` and the
    /// dataset is marked stale until [`Self::resync_stale_dataset_caches`] (or the next
    /// successful refresh) replaces it with the durable value.
    pub(super) fn refresh_dataset_cache(&self, dataset: DatasetId, fallback_delta: i64) {
        let _refresh = self.dataset_refresh_locks[(dataset.0 as usize) & 15].lock();
        match self.read_durable_dataset_bytes(dataset) {
            Ok(committed) => {
                self.set_cached_dataset_bytes(dataset, committed);
                self.stale_datasets.lock().remove(&dataset);
            }
            Err(err) => {
                self.apply_fallback_cached_delta(dataset, fallback_delta);
                self.stale_datasets.lock().insert(dataset);
                model::log::warn(
                    "gamja-agent",
                    "durable quota usage refresh failed after a committed mutation",
                    &[
                        model::log::Field::u64("dataset", dataset.0),
                        model::log::Field::display("error", &err),
                    ],
                );
            }
        }
    }

    /// Replace every stale cached dataset total with its durable value. Datasets whose durable
    /// read still fails stay stale for the next maintenance tick.
    pub fn resync_stale_dataset_caches(&self) -> usize {
        let stale: Vec<DatasetId> = self.stale_datasets.lock().iter().copied().collect();
        let mut resynced = 0usize;
        for dataset in stale {
            let _refresh = self.dataset_refresh_locks[(dataset.0 as usize) & 15].lock();
            if let Ok(committed) = self.read_durable_dataset_bytes(dataset) {
                self.set_cached_dataset_bytes(dataset, committed);
                self.stale_datasets.lock().remove(&dataset);
                resynced += 1;
            }
        }
        resynced
    }

    /// Number of datasets whose cached usage awaits a durable resync.
    pub fn stale_dataset_count(&self) -> usize {
        self.stale_datasets.lock().len()
    }

    /// Refresh the in-memory dataset cache from the committed durable counter, settle `delta` on
    /// every scope, and release `reservation` in the same per-scope critical section.
    pub(super) fn refresh_after_commit(
        &self,
        dataset: DatasetId,
        scopes: &[QuotaScope],
        delta: i64,
        mut reservation: QuotaReservation,
    ) {
        self.refresh_dataset_cache(dataset, delta);
        let mut warned_scope: Option<(&QuotaScope, u64)> = None;
        for scope in scopes {
            let settled = self
                .enforcer
                .settle_usage_delta(scope, delta, delta, &mut reservation);
            if delta > 0
                && warned_scope.is_none()
                && let Some((usage, decision)) = settled
                && !matches!(decision, QuotaDecision::Allow)
            {
                warned_scope = Some((scope, usage.logical_bytes));
            }
        }
        drop(reservation);
        if let Some((scope, used_bytes)) = warned_scope {
            self.soft_warnings_total.fetch_add(1, Ordering::Relaxed);
            model::log::warn(
                "gamja-agent",
                "tenant soft quota threshold reached",
                &[
                    model::log::Field::debug("scope", scope),
                    model::log::Field::u64("dataset", dataset.0),
                    model::log::Field::u64("used_bytes", used_bytes),
                ],
            );
        }
    }

    pub(super) fn resolve_container_name(&self, dataset: DatasetId, is_file: bool) -> String {
        let (cache, kind) = if is_file {
            (&self.share_cache, ContainerKind::Share)
        } else {
            (&self.bucket_cache, ContainerKind::Bucket)
        };
        if let Some(name) = cache.load().get(&dataset) {
            return name.clone();
        }
        if let Ok(entries) = self.catalog.containers(kind) {
            let _guard = self.cache_write.lock();
            let current = cache.load();
            if let Some(name) = current.get(&dataset) {
                return name.clone();
            }
            let mut next = (**current).clone();
            for entry in entries {
                next.insert(DatasetId(entry.dataset), entry.name);
            }
            let resolved = next.get(&dataset).cloned();
            cache.store(Arc::new(next));
            if let Some(name) = resolved {
                return name;
            }
        }
        format!("dataset-{}", dataset.0)
    }

    pub(super) fn tracked_bytes_for_scope(&self, scope: &QuotaScope) -> Option<u64> {
        let bytes_map = self.dataset_bytes.load();
        if bytes_map.is_empty() {
            return None;
        }
        match scope {
            QuotaScope::Tenant(id) if id == "*" => {
                let total = bytes_map
                    .values()
                    .fold(0u64, |acc, a| acc.saturating_add(a.load(Ordering::Acquire)));
                Some(total)
            }
            QuotaScope::Bucket(name) => self.find_container_bytes(ContainerKind::Bucket, name),
            QuotaScope::Volume(name) => self.find_container_bytes(ContainerKind::Share, name),
            QuotaScope::Tenant(name) => self
                .find_container_bytes(ContainerKind::Bucket, name)
                .or_else(|| self.find_container_bytes(ContainerKind::Share, name)),
        }
    }

    fn find_container_bytes(&self, kind: ContainerKind, name: &str) -> Option<u64> {
        if let Some(rest) = name.strip_prefix("dataset-")
            && let Ok(id) = rest.parse::<u64>()
        {
            return Some(self.tracked_dataset_bytes(DatasetId(id)));
        }
        let entries = self.catalog.containers(kind).ok()?;
        let found = entries.into_iter().find(|c| c.name == name)?;
        Some(self.tracked_dataset_bytes(DatasetId(found.dataset)))
    }
}

fn apply_signed_counter(atom: &AtomicU64, delta: i64) -> u64 {
    let mut cur = atom.load(Ordering::Acquire);
    loop {
        let next = contracts::ops::apply_signed_usage_delta(cur, delta);
        match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return next,
            Err(actual) => cur = actual,
        }
    }
}
