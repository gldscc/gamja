#![forbid(unsafe_code)]
//! Quota scope parsing, write admission policy checks, and streaming byte-budget reader.

use super::{AgentQuotaRuntime, QUOTA_HARD_LIMIT_MSG, QUOTA_RATE_LIMIT_MSG};
use crate::runtime::shield::current_principal;
use contracts::upload::UploadControl;
use model::{DatasetId, Error, Result};
use pool::{QuotaReservation, QuotaScope, RateLimitDecision};
use std::{
    io::{self, Read},
    sync::atomic::Ordering,
    time::Duration,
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
    /// Return the quota scopes with an active rule that a write to `dataset` is charged against.
    pub(super) fn resolve_scopes(&self, dataset: DatasetId, is_file: bool) -> Vec<QuotaScope> {
        if !self.enforcer.has_rules() {
            return Vec::new();
        }
        self.active_scopes(&self.scope_candidates(dataset, is_file))
    }

    /// Keep only the `candidates` that currently have an installed rule.
    pub(super) fn active_scopes(&self, candidates: &[QuotaScope]) -> Vec<QuotaScope> {
        if !self.enforcer.has_rules() {
            return Vec::new();
        }
        candidates
            .iter()
            .filter(|scope| self.enforcer.has_scope(scope))
            .cloned()
            .collect()
    }

    /// Every scope a write to `dataset` under the current principal could be charged against,
    /// whether or not a rule is installed for it yet. A staged put captures these at prepare time
    /// so it can revalidate against the rules active at publication.
    pub(super) fn scope_candidates(&self, dataset: DatasetId, is_file: bool) -> Vec<QuotaScope> {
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
    }

    /// Admit a write whose net byte growth (`net_add_bytes`) and I/O transfer size (`io_bytes`)
    /// are known upfront by atomically reserving `net_add_bytes` against every matched scope's
    /// hard cap, then consuming rate-limit tokens.
    ///
    /// The caller must keep the returned [`QuotaReservation`] alive until the write is published
    /// and then settle it through `record_delta`; dropping it on any failure path releases the
    /// hold.
    pub(super) fn admit_known_write(
        &self,
        dataset: DatasetId,
        scopes: &[QuotaScope],
        net_add_bytes: u64,
        io_bytes: u64,
    ) -> Result<QuotaReservation> {
        if scopes.is_empty() {
            return Ok(QuotaReservation::default());
        }
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        let _usage = self.lock_fresh_usage()?;
        // Reserve capacity across every matching scope first so a hard-limit rejection on a
        // later scope never drains rate-limit tokens on an earlier scope.
        let Some(reservation) = self.enforcer.try_reserve(scopes, net_add_bytes) else {
            self.record_hard_rejection();
            return Err(Error::ResourceExhausted(QUOTA_HARD_LIMIT_MSG.into()));
        };

        if shard.is_fenced() || shard.is_draining() {
            return Err(Error::ResourceExhausted(
                "pool storage is fenced or draining".into(),
            ));
        }
        let ts = self.now_ms();
        let (iops_limit, bandwidth_limit) =
            self.enforcer.check_rate_limits(scopes, 1, io_bytes, ts)?;
        if !matches!(iops_limit, RateLimitDecision::Allow)
            || !matches!(bandwidth_limit, RateLimitDecision::Allow)
        {
            self.record_hard_rejection();
            return Err(Error::ResourceExhausted(QUOTA_RATE_LIMIT_MSG.into()));
        }
        Ok(reservation)
    }

    /// Revalidate `reservation` against the rules currently active for `scopes` and resize it to
    /// `target_bytes` of net growth, failing closed with a hard quota rejection when any scope
    /// would exceed its cap. The check runs even when the hold does not grow, so a cap lowered
    /// (or a rule re-created) after admission is enforced before publication.
    pub(super) fn grow_reservation(
        &self,
        reservation: &mut QuotaReservation,
        scopes: &[QuotaScope],
        target_bytes: u64,
    ) -> Result<()> {
        let _usage = self.lock_fresh_usage()?;
        if self.enforcer.try_grow(reservation, scopes, target_bytes) {
            return Ok(());
        }
        self.record_hard_rejection();
        Err(Error::ResourceExhausted(QUOTA_HARD_LIMIT_MSG.into()))
    }

    /// Debit only actual grants, with the same admission state machine for the
    /// synchronous reader and async staging boundary. Every successful grant
    /// is progress; cancellation and deadline expiry are checked even if the
    /// bucket has available tokens.
    fn pacing_step(
        &self,
        scopes: &[QuotaScope],
        remaining: &mut u64,
        control: &UploadControl,
    ) -> Result<Option<Duration>> {
        control.check()?;
        while *remaining > 0 && !scopes.is_empty() {
            match self
                .enforcer
                .grant_stream_bandwidth(scopes, *remaining, self.now_ms())
            {
                Ok(granted) => {
                    *remaining -= granted;
                    control.progress()?;
                }
                Err(delay) => {
                    // Batch fractional/small grants and periodically recheck changed rules.
                    return Ok(Some(
                        delay.clamp(Duration::from_millis(10), Duration::from_secs(1)),
                    ));
                }
            }
        }
        Ok(None)
    }

    pub(super) fn pace_stream_bandwidth(
        &self,
        scopes: &[QuotaScope],
        mut remaining: u64,
        control: &UploadControl,
    ) -> Result<()> {
        while let Some(delay) = self.pacing_step(scopes, &mut remaining, control)? {
            // Read is synchronous, so bound cancellation latency without holding
            // any accounting locks or sleeping on an async reactor.
            self.clock.wait(
                delay
                    .min(control.remaining()?)
                    .min(Duration::from_millis(20)),
            );
        }
        Ok(())
    }

    pub(super) async fn pace_staged_bandwidth(
        &self,
        scopes: &[QuotaScope],
        mut remaining: u64,
        control: &UploadControl,
    ) -> Result<()> {
        while let Some(delay) = self.pacing_step(scopes, &mut remaining, control)? {
            self.clock.wait_async(delay, control).await?;
        }
        Ok(())
    }

    fn stream_read_cap(&self, scopes: &[QuotaScope], requested: usize) -> usize {
        self.enforcer
            .bandwidth_read_budget(scopes, self.now_ms())
            .map_or(requested, |budget| {
                // Probe one byte when empty: EOF must never wait for refill, nor may an
                // exhausted limiter return a false EOF for a nonempty input.
                requested.min(usize::try_from(budget.max(1)).unwrap_or(usize::MAX))
            })
    }

    pub(super) fn record_hard_rejection(&self) {
        self.hard_rejections_total.fetch_add(1, Ordering::Relaxed);
    }
}

/// Streaming [`Read`] wrapper that grows the write's hard-quota [`QuotaReservation`] chunk by
/// chunk and enforces bandwidth token buckets before an unbounded object or file upload can
/// publish past a tenant's quota. `reclaim_bytes` (the replaced entry's size) is consumed before
/// any new growth is reserved.
pub(super) struct QuotaCountingReader<'a> {
    inner: &'a mut dyn Read,
    quota: &'a AgentQuotaRuntime,
    scopes: &'a [QuotaScope],
    reservation: &'a mut QuotaReservation,
    reclaim_bytes: u64,
    read_bytes: u64,
    failure: Option<Error>,
    control: UploadControl,
}

impl<'a> QuotaCountingReader<'a> {
    pub(super) fn new(
        inner: &'a mut dyn Read,
        quota: &'a AgentQuotaRuntime,
        scopes: &'a [QuotaScope],
        reservation: &'a mut QuotaReservation,
        reclaim_bytes: u64,
    ) -> Self {
        Self {
            inner,
            quota,
            scopes,
            reservation,
            reclaim_bytes,
            read_bytes: 0,
            failure: None,
            control: UploadControl::current(),
        }
    }

    pub(super) fn take_failure(&mut self) -> Option<Error> {
        self.failure.take()
    }

    /// Preserve the domain error across storage engines that wrap Read errors.
    fn fail(&mut self, err: Error) -> io::Error {
        let read_err = read_error(&err);
        self.failure = Some(err);
        read_err
    }

    fn check(&mut self) -> io::Result<()> {
        self.control.check().map_err(|err| self.fail(err.into()))
    }
}

fn read_error(err: &Error) -> io::Error {
    match err {
        Error::Io(err) => io::Error::new(err.kind(), err.to_string()),
        Error::ResourceExhausted(_) => {
            io::Error::new(io::ErrorKind::StorageFull, QUOTA_HARD_LIMIT_MSG)
        }
        err => io::Error::other(err.to_string()),
    }
}

impl Read for QuotaCountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(failure) = &self.failure {
            return Err(read_error(failure));
        }
        self.check()?;
        let cap = self.quota.stream_read_cap(self.scopes, buf.len());
        let n = match self.inner.read(&mut buf[..cap]) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => return Err(err),
            Err(err) => return Err(self.fail(err.into())),
        };
        self.check()?;
        if n == 0 {
            return Ok(0);
        }
        let next = self.read_bytes.saturating_add(n as u64);
        let growth = next.saturating_sub(self.reclaim_bytes);
        self.quota
            .grow_reservation(self.reservation, self.scopes, growth)
            .map_err(|err| self.fail(err))?;
        self.quota
            .pace_stream_bandwidth(self.scopes, n as u64, &self.control)
            .map_err(|err| self.fail(err))?;
        self.control
            .progress()
            .map_err(|err| self.fail(err.into()))?;
        self.read_bytes = next;
        Ok(n)
    }
}
