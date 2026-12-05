#![forbid(unsafe_code)]
//! Lock-free per-dataset byte usage ledger and container name lookup cache.

use super::AgentQuotaRuntime;
use contracts::containers::{Directory, Kind as ContainerKind};
use model::DatasetId;
use pool::{QuotaDecision, QuotaScope};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

impl AgentQuotaRuntime {
    pub(super) fn tracked_dataset_bytes(&self, dataset: DatasetId) -> u64 {
        self.dataset_bytes
            .load()
            .get(&dataset)
            .map_or(0, |a| a.load(Ordering::Acquire))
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
        if let Some(counter) = self.dataset_bytes.load().get(&dataset) {
            apply_signed_counter(counter, delta);
            return;
        }
        let _guard = self.dataset_bytes_write.lock();
        let current = self.dataset_bytes.load();
        if let Some(counter) = current.get(&dataset) {
            apply_signed_counter(counter, delta);
            return;
        }
        let mut next = (**current).clone();
        let initial = u64::try_from(delta).unwrap_or(0);
        next.insert(dataset, Arc::new(AtomicU64::new(initial)));
        self.dataset_bytes.store(Arc::new(next));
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

fn apply_signed_counter(atom: &AtomicU64, delta: i64) {
    let mut cur = atom.load(Ordering::Acquire);
    loop {
        let next = if delta >= 0 {
            cur.saturating_add(delta as u64)
        } else {
            cur.saturating_sub(delta.unsigned_abs())
        };
        match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(observed) => cur = observed,
        }
    }
}
