#![forbid(unsafe_code)]
//! Quota scope parsing, write admission policy checks, and streaming byte-budget reader.

use super::{AgentQuotaRuntime, QUOTA_HARD_LIMIT_MSG, QUOTA_RATE_LIMIT_MSG};
use crate::runtime::shield::current_principal;
use model::{DatasetId, Error, Result, time::now_ms};
use pool::{QuotaDecision, QuotaScope, RateLimitDecision};
use std::{
    io::{self, Read},
    sync::atomic::Ordering,
};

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

impl AgentQuotaRuntime {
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
        dataset: DatasetId,
        scopes: &[QuotaScope],
        net_add_bytes: u64,
        io_bytes: u64,
    ) -> Result<bool> {
        if scopes.is_empty() {
            return Ok(false);
        }
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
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
            let adm = shard.admit_quota_write(
                &self.enforcer,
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
        dataset: DatasetId,
        scopes: &[QuotaScope],
        net_add_bytes: u64,
    ) -> Result<bool> {
        if scopes.is_empty() {
            return Ok(false);
        }
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        if shard.is_fenced() || shard.is_draining() {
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
        dataset: DatasetId,
        scopes: &[QuotaScope],
        reclaim_bytes: u64,
    ) -> Result<Option<u64>> {
        if scopes.is_empty() {
            return Ok(None);
        }
        let _ = self.admit_known_write(dataset, scopes, 0, 0)?;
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
