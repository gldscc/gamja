#![forbid(unsafe_code)]
//! Lock-free durable per-dataset byte usage ledger and container name lookup cache.
//!
//! Persists per-dataset logical byte totals under `\x82ops/quota/ds_bytes/<dataset_u64_be>`
//! through the owning shard's replicated `KvDurabilityPort` so tenant hard byte quotas survive
//! `gamja-agent` restarts and Primary->Follower failovers, and deletes the ledger row cleanly
//! when a dataset is retired.

use super::AgentQuotaRuntime;
use contracts::{
    MAX_OBJECT_BATCH,
    containers::{Directory, Kind as ContainerKind},
    storage::{KvBatchOp, encode_tkv1_ops},
};
use model::{DatasetId, binary::read_u64_be};
use pool::{MicroStoreRouter, MicroStoreShard, QuotaDecision, QuotaScope, scan_prefix_paged};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Replicated operational KV prefix storing durable per-dataset logical byte totals:
/// `\x82ops/quota/ds_bytes/<dataset_u64_be>` -> `<logical_bytes_u64_be>`.
pub const QUOTA_DATASET_BYTES_PREFIX: &[u8] = b"\x82ops/quota/ds_bytes/";
const QUOTA_DATASET_BYTES_KEY_LEN: usize = QUOTA_DATASET_BYTES_PREFIX.len() + 8;

pub(crate) fn quota_dataset_bytes_key(dataset: DatasetId) -> [u8; QUOTA_DATASET_BYTES_KEY_LEN] {
    let mut key = [0u8; QUOTA_DATASET_BYTES_KEY_LEN];
    key[..QUOTA_DATASET_BYTES_PREFIX.len()].copy_from_slice(QUOTA_DATASET_BYTES_PREFIX);
    key[QUOTA_DATASET_BYTES_PREFIX.len()..].copy_from_slice(&dataset.0.to_be_bytes());
    key
}

fn decode_quota_dataset_bytes_key(key: &[u8]) -> Option<DatasetId> {
    let tail = key.strip_prefix(QUOTA_DATASET_BYTES_PREFIX)?;
    if tail.len() != 8 {
        return None;
    }
    read_u64_be(tail).ok().map(DatasetId)
}

fn persist_dataset_bytes_on_shard(shard: &MicroStoreShard, dataset: DatasetId, bytes: u64) {
    if shard.is_fenced() || shard.store.is_draining() || shard.runtime().is_follower() {
        return;
    }
    let key = quota_dataset_bytes_key(dataset);
    let val = bytes.to_be_bytes();
    let durability = shard.kv_durability();
    if durability.before_write(dataset.0).is_err() {
        return;
    }
    if let Ok(encoded) = encode_tkv1_ops([KvBatchOp::Put(&key, &val)], 64) {
        let _ = durability.commit_kv_ops(dataset.0, &encoded);
    }
}

fn delete_dataset_bytes_on_shard(shard: &MicroStoreShard, dataset: DatasetId) {
    if shard.is_fenced() || shard.store.is_draining() || shard.runtime().is_follower() {
        return;
    }
    let key = quota_dataset_bytes_key(dataset);
    let durability = shard.kv_durability();
    if durability.before_write(dataset.0).is_err() {
        return;
    }
    if let Ok(encoded) = encode_tkv1_ops([KvBatchOp::Delete(&key)], 48) {
        let _ = durability.commit_kv_ops(dataset.0, &encoded);
    }
}

fn sum_bucket_metadata_bytes(shard: &MicroStoreShard, dataset: DatasetId) -> u64 {
    let objects = shard.user_objects();
    let mut total = 0u64;
    let mut after: Option<String> = None;
    loop {
        let Ok(page) = objects.list_objects(dataset, "", after.as_deref(), MAX_OBJECT_BATCH) else {
            break;
        };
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
    total
}

/// Seed in-memory per-dataset logical byte totals on startup from durable `\x82ops/quota/ds_bytes/`
/// counters across all healthy shards, falling back to metadata-only object size summation for
/// pre-existing buckets that have not yet persisted a ledger counter.
pub(super) fn seed_durable_dataset_bytes(
    router: &MicroStoreRouter,
    initial_buckets: &BTreeMap<DatasetId, String>,
) -> BTreeMap<DatasetId, Arc<AtomicU64>> {
    let mut seeded = BTreeMap::new();
    for shard in router.healthy_shards() {
        let Ok(snap) = shard.store.snapshot() else {
            continue;
        };
        if !snap.may_contain_prefix(QUOTA_DATASET_BYTES_PREFIX) {
            continue;
        }
        let _ = scan_prefix_paged(&snap, QUOTA_DATASET_BYTES_PREFIX).visit(|key, value| {
            if let Some(ds) = decode_quota_dataset_bytes_key(key)
                && value.len() == 8
                && let Ok(bytes) = read_u64_be(value)
            {
                seeded.insert(ds, Arc::new(AtomicU64::new(bytes)));
            }
            Ok(())
        });
    }
    for &dataset in initial_buckets.keys() {
        if seeded.contains_key(&dataset) {
            continue;
        }
        let Ok(shard) = router.shard_for_dataset_healthy(dataset) else {
            continue;
        };
        let total = sum_bucket_metadata_bytes(&shard, dataset);
        if total > 0 {
            seeded.insert(dataset, Arc::new(AtomicU64::new(total)));
            persist_dataset_bytes_on_shard(&shard, dataset, total);
        }
    }
    seeded
}

impl AgentQuotaRuntime {
    pub fn tracked_dataset_bytes(&self, dataset: DatasetId) -> u64 {
        self.dataset_bytes
            .load()
            .get(&dataset)
            .map_or(0, |a| a.load(Ordering::Acquire))
    }

    /// Evict a retired dataset from in-memory caches and delete its durable byte counter so
    /// zero orphaned quota keys remain in `volume::Store`.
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
        if let Ok(shard) = self.router.shard_for_dataset_healthy(dataset) {
            delete_dataset_bytes_on_shard(&shard, dataset);
        }
    }

    pub(super) fn record_delta(
        &self,
        dataset: DatasetId,
        scopes: &[QuotaScope],
        delta: i64,
        warn_hint: bool,
    ) {
        if delta != 0 {
            self.record_dataset_delta(dataset, delta);
        }
        if scopes.is_empty() {
            return;
        }
        let mut warned_scope: Option<(&QuotaScope, u64)> = None;
        for scope in scopes {
            let usage = if delta != 0 {
                self.enforcer.try_apply_usage_delta(scope, delta, delta)
            } else {
                self.enforcer.usage(scope).ok()
            };
            if delta > 0
                && warned_scope.is_none()
                && (warn_hint
                    || matches!(
                        self.enforcer.check_capacity(scope, 0, 0),
                        Ok(QuotaDecision::WarnNearSoft)
                    ))
            {
                let used = usage.map_or(0, |u| u.logical_bytes);
                warned_scope = Some((scope, used));
            }
        }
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

    pub(super) fn record_dataset_delta(&self, dataset: DatasetId, delta: i64) {
        if delta == 0 {
            return;
        }
        let updated = if let Some(counter) = self.dataset_bytes.load().get(&dataset) {
            apply_signed_counter(counter, delta)
        } else {
            let _guard = self.dataset_bytes_write.lock();
            let current = self.dataset_bytes.load();
            if let Some(counter) = current.get(&dataset) {
                apply_signed_counter(counter, delta)
            } else {
                let mut next = (**current).clone();
                let initial = u64::try_from(delta).unwrap_or(0);
                next.insert(dataset, Arc::new(AtomicU64::new(initial)));
                self.dataset_bytes.store(Arc::new(next));
                initial
            }
        };
        if let Ok(shard) = self.router.shard_for_dataset_healthy(dataset) {
            persist_dataset_bytes_on_shard(&shard, dataset, updated);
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

pub(super) fn signed_delta(new_bytes: u64, prev_bytes: u64) -> i64 {
    if new_bytes >= prev_bytes {
        i64::try_from(new_bytes - prev_bytes).unwrap_or(i64::MAX)
    } else {
        -i64::try_from(prev_bytes - new_bytes).unwrap_or(i64::MAX)
    }
}

fn apply_signed_counter(atom: &AtomicU64, delta: i64) -> u64 {
    let mut cur = atom.load(Ordering::Acquire);
    loop {
        let next = if delta >= 0 {
            cur.saturating_add(delta as u64)
        } else {
            cur.saturating_sub(delta.unsigned_abs())
        };
        match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return next,
            Err(observed) => cur = observed,
        }
    }
}
