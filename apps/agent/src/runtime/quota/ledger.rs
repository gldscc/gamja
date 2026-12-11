#![forbid(unsafe_code)]
//! In-memory cache of durable per-dataset byte usage and container name lookups.
//!
//! Durable counters live under [`QUOTA_DATASET_BYTES_PREFIX`] (`\x82ops/quota/ds_bytes/<u64_be>`)
//! on each dataset's owning shard and are updated atomically inside the owner mutation commit
//! (`crates/metadata`, `crates/filesystem`, and `crates/pool`). This module NEVER performs
//! unguarded post-commit side writes: it reads durable counters at startup, on promotion before
//! serving writes, and after each committed mutation, and bootstraps missing counters for
//! pre-existing datasets once from metadata through a guarded `AssertAbsent` replicated commit.

use super::AgentQuotaRuntime;
use contracts::{
    MAX_OBJECT_BATCH,
    containers::{Directory, Kind as ContainerKind},
    files::{FileKind, FilesMetaPort, ROOT_INODE},
    ops::{QUOTA_DATASET_BYTES_PREFIX, quota_dataset_bytes_key},
    storage::{KvBatchOp, KvCommitStatus},
};
use model::{DatasetId, Error, Result};
use pool::{MicroStoreRouter, MicroStoreShard, QuotaDecision, QuotaReservation, QuotaScope};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const SHARE_SCAN_PAGE_LIMIT: usize = 64;
const SHARE_SCAN_MAX_DEPTH: usize = 64;

fn sum_bucket_metadata_bytes(shard: &MicroStoreShard, dataset: DatasetId) -> Result<u64> {
    let objects = shard.user_objects();
    let mut total = 0u64;
    let mut after: Option<String> = None;
    loop {
        let page = objects.list_objects(dataset, "", after.as_deref(), MAX_OBJECT_BATCH)?;
        if page.objects.is_empty() {
            break;
        }
        for obj in &page.objects {
            total = total.saturating_add(obj.size);
        }
        after = page.next_cursor;
        if after.is_none() {
            break;
        }
    }
    Ok(total)
}

fn sum_share_metadata_bytes(shard: &MicroStoreShard, dataset: DatasetId) -> Result<u64> {
    if !shard.pool().contains_filesystem(dataset)? {
        return Ok(0);
    }
    let files = shard.filesystem(dataset, false)?;
    let mut total = 0u64;
    let mut seen_files = BTreeSet::new();
    let mut stack: Vec<(u64, u64, VecDeque<u64>, bool)> =
        vec![(ROOT_INODE, 0, VecDeque::new(), false)];
    while let Some(frame) = stack.last_mut() {
        if frame.2.is_empty() {
            if frame.3 {
                stack.pop();
                continue;
            }
            let page = files
                .readdir_plus(frame.0, frame.1, SHARE_SCAN_PAGE_LIMIT)
                .map_err(Error::from)?;
            if let Some(last) = page.entries.last() {
                frame.1 = last.cookie;
                frame.3 = page.eof;
            } else {
                frame.3 = true;
            }
            for entry in page.entries {
                let attrs = match entry.attrs {
                    Some(attrs) => attrs,
                    None => files.getattr(entry.inode).map_err(Error::from)?,
                };
                match attrs.kind {
                    FileKind::File if attrs.nlink > 0 && seen_files.insert(attrs.inode) => {
                        total = total.saturating_add(attrs.size);
                    }
                    FileKind::Directory => frame.2.push_back(attrs.inode),
                    _ => {}
                }
            }
        }
        if let Some(child_dir) = frame.2.pop_front() {
            if stack.len() >= SHARE_SCAN_MAX_DEPTH {
                return Err(Error::ResourceExhausted(
                    "share directory depth limit exceeded during quota bootstrap".into(),
                ));
            }
            stack.push((child_dir, 0, VecDeque::new(), false));
        }
    }
    Ok(total)
}

fn bootstrap_missing_dataset_counter(
    shard: &MicroStoreShard,
    dataset: DatasetId,
    is_share: bool,
    persist_if_writable: bool,
) -> Result<Option<u64>> {
    if let Some(existing) = shard.durable_dataset_bytes(dataset)? {
        return Ok(Some(existing));
    }
    let total = if is_share {
        sum_share_metadata_bytes(shard, dataset)?
    } else {
        sum_bucket_metadata_bytes(shard, dataset)?
    };
    if total == 0 {
        return Ok(None);
    }
    if !persist_if_writable
        || shard.is_fenced()
        || shard.is_draining()
        || shard.runtime().is_follower()
    {
        return Ok(Some(total));
    }
    let key = quota_dataset_bytes_key(dataset);
    debug_assert!(key.starts_with(QUOTA_DATASET_BYTES_PREFIX));
    let val = total.to_be_bytes();
    let durability = shard.kv_durability();
    durability.before_write(dataset.0)?;
    let encoded = contracts::storage::encode_tkv1_ops(
        [KvBatchOp::AssertAbsent(&key), KvBatchOp::Put(&key, &val)],
        64,
    )?;
    match durability.commit_conditional_kv_ops(dataset.0, &encoded)? {
        KvCommitStatus::Committed => Ok(Some(total)),
        KvCommitStatus::ConditionFailed => {
            Ok(shard.durable_dataset_bytes(dataset)?.or(Some(total)))
        }
        KvCommitStatus::Unbridged => Err(Error::Conflict(
            "replicated KV durability port declined quota counter bootstrap".into(),
        )),
    }
}

fn load_durable_dataset_bytes(
    router: &MicroStoreRouter,
    buckets: &BTreeMap<DatasetId, String>,
    shares: &BTreeMap<DatasetId, String>,
    persist_missing: bool,
) -> Result<BTreeMap<DatasetId, Arc<AtomicU64>>> {
    let mut seeded = BTreeMap::new();
    for shard in router.healthy_shards() {
        for (dataset, bytes) in shard.durable_dataset_bytes_all()? {
            seeded.insert(dataset, Arc::new(AtomicU64::new(bytes)));
        }
    }
    for &dataset in buckets.keys() {
        if seeded.contains_key(&dataset) {
            continue;
        }
        let shard = router.shard_for_dataset_healthy(dataset)?;
        if let Some(bytes) =
            bootstrap_missing_dataset_counter(&shard, dataset, false, persist_missing)?
        {
            seeded.insert(dataset, Arc::new(AtomicU64::new(bytes)));
        }
    }
    for &dataset in shares.keys() {
        if seeded.contains_key(&dataset) {
            continue;
        }
        let shard = router.shard_for_dataset_healthy(dataset)?;
        if let Some(bytes) =
            bootstrap_missing_dataset_counter(&shard, dataset, true, persist_missing)?
        {
            seeded.insert(dataset, Arc::new(AtomicU64::new(bytes)));
        }
    }
    Ok(seeded)
}

/// Seed in-memory per-dataset logical byte totals on startup from durable counters across all
/// healthy shards, bootstrapping missing pre-existing bucket/share counters once via guarded
/// `AssertAbsent` commits.
pub(super) fn seed_durable_dataset_bytes(
    router: &MicroStoreRouter,
    initial_buckets: &BTreeMap<DatasetId, String>,
    initial_shares: &BTreeMap<DatasetId, String>,
) -> Result<BTreeMap<DatasetId, Arc<AtomicU64>>> {
    load_durable_dataset_bytes(router, initial_buckets, initial_shares, true)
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
        self.reload_durable_counters_inner(false)
    }

    /// Persist missing counters for pre-existing datasets through guarded `AssertAbsent` commits
    /// once shards have entered Primary leadership, refreshing the in-memory cache and enforcer.
    pub fn bootstrap_missing_counters(&self) -> Result<()> {
        self.reload_durable_counters_inner(true)
    }

    fn reload_durable_counters_inner(&self, persist_missing: bool) -> Result<()> {
        let mut buckets = BTreeMap::new();
        for entry in self.catalog.containers(ContainerKind::Bucket)? {
            buckets.insert(DatasetId(entry.dataset), entry.name);
        }
        let mut shares = BTreeMap::new();
        for entry in self.catalog.containers(ContainerKind::Share)? {
            shares.insert(DatasetId(entry.dataset), entry.name);
        }
        let reloaded =
            load_durable_dataset_bytes(&self.router, &buckets, &shares, persist_missing)?;
        {
            let _cache = self.cache_write.lock();
            self.bucket_cache.store(Arc::new(buckets));
            self.share_cache.store(Arc::new(shares));
        }
        {
            let _bytes = self.dataset_bytes_write.lock();
            self.dataset_bytes.store(Arc::new(reloaded));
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

    /// Refresh the in-memory per-dataset cache from the owning shard's committed durable value
    /// after an owner mutation succeeds.
    pub(super) fn refresh_dataset_cache(
        &self,
        dataset: DatasetId,
        fallback_delta: i64,
    ) -> Result<()> {
        let _refresh = self.dataset_refresh_locks[(dataset.0 as usize) & 15].lock();
        match self.router.shard_for_dataset_healthy(dataset) {
            Ok(shard) => match shard.durable_dataset_bytes(dataset)? {
                Some(committed) => self.set_cached_dataset_bytes(dataset, committed),
                None => self.apply_fallback_cached_delta(dataset, fallback_delta),
            },
            Err(_) => self.apply_fallback_cached_delta(dataset, fallback_delta),
        }
        Ok(())
    }

    /// Refresh the in-memory dataset cache from the committed durable counter, settle `delta` on
    /// every scope, and release `reservation` in the same per-scope critical section.
    pub(super) fn refresh_after_commit(
        &self,
        dataset: DatasetId,
        scopes: &[QuotaScope],
        delta: i64,
        mut reservation: QuotaReservation,
    ) -> Result<()> {
        let cache_result = self.refresh_dataset_cache(dataset, delta);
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
        cache_result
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
