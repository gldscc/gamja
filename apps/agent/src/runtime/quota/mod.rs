#![forbid(unsafe_code)]
//! Live data-plane tenant/bucket/volume quota enforcement runtime for `gamja-agent`.
//!
//! Synchronizes `TenantQuota` rules from `gamja-controller` into a shared [`pool::QuotaEnforcer`],
//! tracks per-dataset byte usage with lock-free reads, and enforces hard capacity and rate limits
//! across object (`QuotaObjectService`) and file (`QuotaFilesPort`) write paths.

mod files_port;
mod object_service;

pub use files_port::QuotaFilesPort;
pub use object_service::QuotaObjectService;

use super::shield::current_principal;
use crate::catalog::Catalog;
use arc_swap::ArcSwap;
use contracts::{
    ObjectService,
    containers::{Directory, Kind as ContainerKind},
    files::FilesPort,
    ops::TenantQuota,
};
use model::{DatasetId, Error, Result, time::now_ms};
use parking_lot::Mutex;
use pool::{
    PoolStorageAccess, QuotaDecision, QuotaEnforcer, QuotaRule, QuotaScope, RateLimitDecision,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use transport::ControllerClient;

const QUOTA_HARD_LIMIT_MSG: &str = "tenant quota hard_bytes exceeded";
const QUOTA_RATE_LIMIT_MSG: &str = "tenant quota rate limit exceeded";

/// Parse a `TenantQuota.tenant_id` string into a [`QuotaScope`].
///
/// Supports explicit prefixes (`bucket:<name>`, `volume:<name>`, `share:<name>`, `tenant:<id>`)
/// as well as plain identifiers (stored as [`QuotaScope::Tenant`], which matches bucket names,
/// share names, dataset tags, principal IDs, and the `"*"` cluster-wide wildcard).
pub fn parse_quota_scope(tenant_id: &str) -> QuotaScope {
    if let Some(bucket) = tenant_id.strip_prefix("bucket:")
        && !bucket.is_empty()
    {
        return QuotaScope::Bucket(bucket.to_owned());
    }
    if let Some(vol) = tenant_id
        .strip_prefix("volume:")
        .or_else(|| tenant_id.strip_prefix("share:"))
        && !vol.is_empty()
    {
        return QuotaScope::Volume(vol.to_owned());
    }
    if let Some(tenant) = tenant_id.strip_prefix("tenant:")
        && !tenant.is_empty()
    {
        return QuotaScope::Tenant(tenant.to_owned());
    }
    QuotaScope::Tenant(tenant_id.to_owned())
}

/// Agent-local data-plane quota runtime backed by [`pool::QuotaEnforcer`].
pub struct AgentQuotaRuntime {
    enforcer: Arc<QuotaEnforcer>,
    storage: Arc<dyn PoolStorageAccess>,
    catalog: Arc<Catalog>,
    bucket_cache: ArcSwap<BTreeMap<DatasetId, String>>,
    share_cache: ArcSwap<BTreeMap<DatasetId, String>>,
    cache_write: Mutex<()>,
    dataset_bytes: ArcSwap<BTreeMap<DatasetId, Arc<AtomicU64>>>,
    dataset_bytes_write: Mutex<()>,
    soft_warnings_total: AtomicU64,
    hard_rejections_total: AtomicU64,
    last_sync_ok_ms: AtomicU64,
}

impl AgentQuotaRuntime {
    pub fn new(storage: Arc<dyn PoolStorageAccess>, catalog: Arc<Catalog>) -> Self {
        let mut initial_buckets = BTreeMap::new();
        if let Ok(entries) = catalog.containers(ContainerKind::Bucket) {
            for entry in entries {
                initial_buckets.insert(DatasetId(entry.dataset), entry.name);
            }
        }
        let mut initial_shares = BTreeMap::new();
        if let Ok(entries) = catalog.containers(ContainerKind::Share) {
            for entry in entries {
                initial_shares.insert(DatasetId(entry.dataset), entry.name);
            }
        }
        Self {
            enforcer: Arc::new(QuotaEnforcer::new()),
            storage,
            catalog,
            bucket_cache: ArcSwap::from_pointee(initial_buckets),
            share_cache: ArcSwap::from_pointee(initial_shares),
            cache_write: Mutex::new(()),
            dataset_bytes: ArcSwap::from_pointee(BTreeMap::new()),
            dataset_bytes_write: Mutex::new(()),
            soft_warnings_total: AtomicU64::new(0),
            hard_rejections_total: AtomicU64::new(0),
            last_sync_ok_ms: AtomicU64::new(0),
        }
    }

    pub fn enforcer(&self) -> &Arc<QuotaEnforcer> {
        &self.enforcer
    }

    pub fn soft_warnings_total(&self) -> u64 {
        self.soft_warnings_total.load(Ordering::Acquire)
    }

    pub fn hard_rejections_total(&self) -> u64 {
        self.hard_rejections_total.load(Ordering::Acquire)
    }

    pub fn last_sync_ok_ms(&self) -> u64 {
        self.last_sync_ok_ms.load(Ordering::Acquire)
    }

    pub fn wrap_objects(self: &Arc<Self>, inner: Arc<dyn ObjectService>) -> Arc<dyn ObjectService> {
        Arc::new(QuotaObjectService::new(inner, Arc::clone(self)))
    }

    pub fn wrap_files(
        self: &Arc<Self>,
        dataset: DatasetId,
        inner: Arc<dyn FilesPort>,
    ) -> Arc<dyn FilesPort> {
        Arc::new(QuotaFilesPort::new(dataset, inner, Arc::clone(self)))
    }

    /// Atomically replace active quota rules from a controller `TenantQuota` snapshot.
    ///
    /// Existing byte counters and unchanged token buckets are preserved for retained scopes;
    /// newly added scopes matching an existing container are seeded from tracked dataset usage.
    pub fn sync_from_quotas(&self, quotas: &[TenantQuota]) -> Result<usize> {
        let mut mapped: Vec<(QuotaScope, QuotaRule)> = Vec::with_capacity(quotas.len());
        for quota in quotas {
            quota.validate()?;
            let scope = parse_quota_scope(&quota.tenant_id);
            let rule = quota.limits.to_pool_rule();
            rule.validate()?;
            mapped.push((scope, rule));
        }

        let existing: BTreeSet<QuotaScope> = self.enforcer.active_scopes().into_iter().collect();
        let ts = now_ms();
        self.enforcer.sync_rules(&mapped, ts)?;
        for (scope, _) in &mapped {
            if !existing.contains(scope)
                && let Some(bytes) = self.tracked_bytes_for_scope(scope)
                && bytes > 0
            {
                self.enforcer.set_usage(scope, bytes, bytes);
            }
        }
        self.last_sync_ok_ms.store(ts, Ordering::Release);
        Ok(mapped.len())
    }

    /// Pull the latest `TenantQuota` rules from `gamja-controller`.
    ///
    /// Fail-safe on transient outages or invalid payloads: preserves all last-known rules
    /// untouched and returns `false` so the caller retries on the next tick.
    pub fn sync_from_controller(&self, controller: &ControllerClient) -> bool {
        let quotas = match controller.list_tenant_quotas() {
            Ok(q) => q,
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "controller quota sync failed; preserving last-known rules",
                    &[model::log::Field::display("error", &err)],
                );
                return false;
            }
        };
        match self.sync_from_quotas(&quotas) {
            Ok(_) => true,
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "controller quota snapshot invalid; preserving last-known rules",
                    &[model::log::Field::display("error", &err)],
                );
                false
            }
        }
    }

    pub(super) fn tracked_dataset_bytes(&self, dataset: DatasetId) -> u64 {
        self.dataset_bytes
            .load()
            .get(&dataset)
            .map_or(0, |a| a.load(Ordering::Acquire))
    }

    pub(super) fn resolve_scopes(&self, dataset: DatasetId, is_file: bool) -> Vec<QuotaScope> {
        if !self.enforcer.has_rules() {
            return Vec::new();
        }
        let container_name = self.resolve_container_name(dataset, is_file);
        let dataset_tag = format!("dataset-{}", dataset.0);
        let principal = current_principal();

        let mut candidates = Vec::with_capacity(7);
        if is_file {
            candidates.push(QuotaScope::Volume(container_name.clone()));
            candidates.push(QuotaScope::Tenant(container_name.clone()));
            if dataset_tag != container_name {
                candidates.push(QuotaScope::Volume(dataset_tag.clone()));
                candidates.push(QuotaScope::Tenant(dataset_tag));
            }
        } else {
            candidates.push(QuotaScope::Bucket(container_name.clone()));
            candidates.push(QuotaScope::Tenant(container_name.clone()));
            if dataset_tag != container_name {
                candidates.push(QuotaScope::Bucket(dataset_tag.clone()));
                candidates.push(QuotaScope::Tenant(dataset_tag));
            }
        }
        if let Some(p) = principal
            && !p.is_empty()
        {
            let scoped = parse_quota_scope(&p);
            if !candidates.contains(&scoped) {
                candidates.push(scoped);
            }
            let exact = QuotaScope::Tenant(p);
            if !candidates.contains(&exact) {
                candidates.push(exact);
            }
        }
        let wildcard = QuotaScope::Tenant("*".to_owned());
        if !candidates.contains(&wildcard) {
            candidates.push(wildcard);
        }

        candidates
            .into_iter()
            .filter(|scope| self.enforcer.has_scope(scope))
            .collect()
    }

    /// Admit a write whose net byte delta (`net_add_bytes`) and I/O transfer size (`io_bytes`)
    /// are known upfront. Returns `Ok(true)` if any matched scope crossed its soft threshold.
    pub(super) fn admit_known_write(
        &self,
        scopes: &[QuotaScope],
        net_add_bytes: u64,
        io_bytes: u64,
    ) -> Result<bool> {
        if scopes.is_empty() {
            return Ok(false);
        }
        // Check capacity across every matching scope first so a hard-limit rejection on a later
        // scope never drains rate-limit tokens on an earlier scope.
        for scope in scopes {
            if matches!(
                self.enforcer
                    .check_capacity(scope, net_add_bytes, net_add_bytes)?,
                QuotaDecision::RejectHardLimit
            ) {
                self.record_hard_rejection();
                return Err(Error::ResourceExhausted(QUOTA_HARD_LIMIT_MSG.into()));
            }
        }

        let ts = now_ms();
        let mut warn = false;
        for scope in scopes {
            let adm = self.enforcer.admit_write_for_storage(
                self.storage.as_ref(),
                scope,
                net_add_bytes,
                net_add_bytes,
                io_bytes,
                ts,
            )?;
            if !adm.is_allowed() {
                self.record_hard_rejection();
                let msg = if matches!(adm.capacity, QuotaDecision::RejectHardLimit) {
                    QUOTA_HARD_LIMIT_MSG
                } else {
                    QUOTA_RATE_LIMIT_MSG
                };
                return Err(Error::ResourceExhausted(msg.into()));
            }
            if matches!(adm.capacity, QuotaDecision::WarnNearSoft) {
                warn = true;
            }
        }
        Ok(warn)
    }

    /// Verify capacity across all `scopes` without consuming rate-limit tokens.
    /// Returns `Ok(true)` if any scope reaches or exceeds its soft threshold.
    pub(super) fn check_capacity_for_scopes(
        &self,
        scopes: &[QuotaScope],
        net_add_bytes: u64,
    ) -> Result<bool> {
        if scopes.is_empty() {
            return Ok(false);
        }
        if self.storage.is_fenced() || self.storage.is_draining() {
            return Err(Error::ResourceExhausted(
                "pool storage is fenced or draining".into(),
            ));
        }
        let mut warn = false;
        for scope in scopes {
            match self
                .enforcer
                .check_capacity(scope, net_add_bytes, net_add_bytes)?
            {
                QuotaDecision::RejectHardLimit => {
                    self.record_hard_rejection();
                    return Err(Error::ResourceExhausted(QUOTA_HARD_LIMIT_MSG.into()));
                }
                QuotaDecision::WarnNearSoft => warn = true,
                QuotaDecision::Allow => {}
            }
        }
        Ok(warn)
    }

    /// Return the strictest remaining byte headroom across `scopes` for a write replacing
    /// `reclaim_bytes` existing bytes.
    pub(super) fn headroom_for_scopes(
        &self,
        scopes: &[QuotaScope],
        reclaim_bytes: u64,
    ) -> Option<u64> {
        let mut limit: Option<u64> = None;
        for scope in scopes {
            if let Some(headroom) = self.enforcer.headroom_bytes(scope, reclaim_bytes) {
                limit = Some(limit.map_or(headroom, |prev| prev.min(headroom)));
            }
        }
        limit
    }

    /// Admit the start of a streaming write (verifying storage health, existing hard limit, and
    /// IOPS budget) and return the strictest remaining byte headroom across `scopes`.
    pub(super) fn begin_streaming_write(
        &self,
        scopes: &[QuotaScope],
        reclaim_bytes: u64,
    ) -> Result<Option<u64>> {
        if scopes.is_empty() {
            return Ok(None);
        }
        let _ = self.admit_known_write(scopes, 0, 0)?;
        Ok(self.headroom_for_scopes(scopes, reclaim_bytes))
    }

    pub(super) fn check_stream_bandwidth(
        &self,
        scopes: &[QuotaScope],
        chunk_bytes: u64,
    ) -> Result<()> {
        if scopes.is_empty() || chunk_bytes == 0 {
            return Ok(());
        }
        let ts = now_ms();
        for scope in scopes {
            let (_, bw) = self.enforcer.check_rate_limit(scope, 0, chunk_bytes, ts)?;
            if !matches!(bw, RateLimitDecision::Allow) {
                self.record_hard_rejection();
                return Err(Error::ResourceExhausted(QUOTA_RATE_LIMIT_MSG.into()));
            }
        }
        Ok(())
    }

    pub(super) fn record_hard_rejection(&self) {
        self.hard_rejections_total.fetch_add(1, Ordering::Relaxed);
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

    fn resolve_container_name(&self, dataset: DatasetId, is_file: bool) -> String {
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

    fn tracked_bytes_for_scope(&self, scope: &QuotaScope) -> Option<u64> {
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

/// Streaming [`Read`] wrapper enforcing hard byte headroom and bandwidth token buckets
/// before an unbounded object or file upload can commit past a tenant's quota.
pub(super) struct QuotaCountingReader<'a> {
    inner: &'a mut dyn Read,
    quota: &'a AgentQuotaRuntime,
    scopes: &'a [QuotaScope],
    max_bytes: Option<u64>,
    read_bytes: u64,
    exceeded: Option<Error>,
}

impl<'a> QuotaCountingReader<'a> {
    pub(super) fn new(
        inner: &'a mut dyn Read,
        quota: &'a AgentQuotaRuntime,
        scopes: &'a [QuotaScope],
        max_bytes: Option<u64>,
    ) -> Self {
        Self {
            inner,
            quota,
            scopes,
            max_bytes,
            read_bytes: 0,
            exceeded: None,
        }
    }

    pub(super) fn take_exceeded(&mut self) -> Option<Error> {
        self.exceeded.take()
    }
}

impl Read for QuotaCountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.exceeded.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                QUOTA_HARD_LIMIT_MSG,
            ));
        }
        let n = self.inner.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        let next = self.read_bytes.saturating_add(n as u64);
        if let Some(limit) = self.max_bytes
            && next > limit
        {
            self.quota.record_hard_rejection();
            self.exceeded = Some(Error::ResourceExhausted(QUOTA_HARD_LIMIT_MSG.into()));
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                QUOTA_HARD_LIMIT_MSG,
            ));
        }
        if let Err(err) = self.quota.check_stream_bandwidth(self.scopes, n as u64) {
            self.exceeded = Some(err);
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                QUOTA_RATE_LIMIT_MSG,
            ));
        }
        self.read_bytes = next;
        Ok(n)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_quota_scope_maps_prefixed_and_plain_identifiers() {
        assert_eq!(
            parse_quota_scope("bucket:analytics"),
            QuotaScope::Bucket("analytics".into())
        );
        assert_eq!(
            parse_quota_scope("volume:docs"),
            QuotaScope::Volume("docs".into())
        );
        assert_eq!(
            parse_quota_scope("share:team"),
            QuotaScope::Volume("team".into())
        );
        assert_eq!(
            parse_quota_scope("tenant:acme"),
            QuotaScope::Tenant("acme".into())
        );
        assert_eq!(
            parse_quota_scope("analytics"),
            QuotaScope::Tenant("analytics".into())
        );
        assert_eq!(parse_quota_scope("*"), QuotaScope::Tenant("*".into()));
    }

    #[test]
    fn signed_delta_handles_growth_shrink_and_equality() {
        assert_eq!(signed_delta(500, 200), 300);
        assert_eq!(signed_delta(200, 500), -300);
        assert_eq!(signed_delta(200, 200), 0);
    }
}
