//! Re-export of the shared lock-free [`AtomicTokenBucket`] from `model` and serialized all-or-nothing
//! multi-scope rate-limit debit helpers for [`super::QuotaEnforcer`].

use super::{QuotaEnforcer, QuotaScope};
use contracts::ops::QuotaRule;
use model::Result;
pub use model::token_bucket::{AtomicTokenBucket, RateLimitDecision};
use parking_lot::MutexGuard;
use std::{collections::BTreeSet, time::Duration};

/// Per-scope IOPS and bandwidth token buckets.
///
/// ## Burst and Overshoot Policy
/// Each bucket starts full at a 1-second burst (`burst = rate_per_sec`). Burst caps accumulated
/// idle credit rather than the maximum supported request size: a single supported charge larger
/// than `burst` is admitted once the bucket has refilled to full burst and carries the overshoot
/// as refill debt so subsequent writes see a finite `retry_after_ms` and make finite progress.
///
/// ## Rejection Charging Policy
/// Multi-bucket and multi-scope checks are all-or-nothing: if either IOPS or bandwidth on any
/// matched scope is throttled, no debit is performed. The enforcer holds every matched scope
/// lock in scope-key order across refill, check and commit.
pub(super) struct ScopeRateBuckets {
    iops: Option<AtomicTokenBucket>,
    bw: Option<AtomicTokenBucket>,
}

impl ScopeRateBuckets {
    pub(super) fn from_rule(rule: &QuotaRule, now_ms: u64) -> Result<Self> {
        let iops = rule
            .max_iops
            .map(|r| AtomicTokenBucket::new(r, now_ms))
            .transpose()?;
        let bw = rule
            .max_bandwidth_bps
            .map(|r| AtomicTokenBucket::new(r, now_ms))
            .transpose()?;
        Ok(Self { iops, bw })
    }

    pub(super) fn preserve_unchanged(
        prev_rule: &QuotaRule,
        prev: Self,
        next_rule: &QuotaRule,
        fresh: Self,
    ) -> Self {
        Self {
            iops: if prev_rule.max_iops == next_rule.max_iops {
                prev.iops
            } else {
                fresh.iops
            },
            bw: if prev_rule.max_bandwidth_bps == next_rule.max_bandwidth_bps {
                prev.bw
            } else {
                fresh.bw
            },
        }
    }

    /// Check every bucket before spending anything. The guards keep the entire admission
    /// isolated from competing admissions and budget/refill observations.
    pub(super) fn consume_all_or_nothing(
        scopes: &[MutexGuard<'_, Self>],
        iops: u64,
        bytes: u64,
        now_ms: u64,
    ) -> (RateLimitDecision, RateLimitDecision) {
        let iops_dec = decision(scopes.iter().filter_map(|s| s.iops.as_ref()), iops, now_ms);
        let bw_dec = decision(scopes.iter().filter_map(|s| s.bw.as_ref()), bytes, now_ms);
        if (iops_dec, bw_dec) == (RateLimitDecision::Allow, RateLimitDecision::Allow) {
            for scope in scopes {
                if let Some(bucket) = &scope.iops {
                    bucket.spend(iops);
                }
                if let Some(bucket) = &scope.bw {
                    bucket.spend(bytes);
                }
            }
        }
        (iops_dec, bw_dec)
    }

    /// Minimum available whole-byte budget (zero when exhausted, None when unrestricted).
    pub(super) fn min_bandwidth_read_budget(
        scopes: &[MutexGuard<'_, Self>],
        now_ms: u64,
    ) -> Option<u64> {
        scopes
            .iter()
            .filter_map(|s| s.bw.as_ref())
            .map(|bw| {
                bw.refill_at(now_ms);
                bw.available_tokens()
            })
            .min()
    }

    /// Consume only immediately available bandwidth, never overshooting into debt. Return
    /// the refill delay for the next byte if none can be granted.
    pub(super) fn grant_bandwidth(
        scopes: &[MutexGuard<'_, Self>],
        requested: u64,
        now_ms: u64,
    ) -> std::result::Result<u64, Duration> {
        let grant = Self::min_bandwidth_read_budget(scopes, now_ms)
            .unwrap_or(requested)
            .min(requested);
        if requested != 0 && grant == 0 {
            let delay = retry_after(scopes.iter().filter_map(|s| s.bw.as_ref()), 1, now_ms);
            return Err(Duration::from_millis(delay.max(1)));
        }
        for scope in scopes {
            if let Some(bucket) = &scope.bw {
                bucket.spend(grant);
            }
        }
        Ok(grant)
    }
}

fn decision<'a>(
    buckets: impl Iterator<Item = &'a AtomicTokenBucket>,
    units: u64,
    now_ms: u64,
) -> RateLimitDecision {
    match retry_after(buckets, units, now_ms) {
        0 => RateLimitDecision::Allow,
        retry_after_ms => RateLimitDecision::Throttled { retry_after_ms },
    }
}

fn retry_after<'a>(
    buckets: impl Iterator<Item = &'a AtomicTokenBucket>,
    units: u64,
    now_ms: u64,
) -> u64 {
    buckets
        .filter_map(|bucket| match bucket.peek_with_debt(units, now_ms) {
            RateLimitDecision::Allow => None,
            RateLimitDecision::Throttled { retry_after_ms } => Some(retry_after_ms),
        })
        .max()
        .unwrap_or(0)
}

impl QuotaEnforcer {
    /// Atomically consume IOPS and bandwidth tokens for `scope` at `now_ms`, all-or-nothing.
    ///
    /// Refused checks leave zero partial charges on either bucket.
    pub fn check_rate_limit(
        &self,
        scope: &QuotaScope,
        iops: u64,
        bytes: u64,
        now_ms: u64,
    ) -> Result<(RateLimitDecision, RateLimitDecision)> {
        self.check_rate_limits(std::slice::from_ref(scope), iops, bytes, now_ms)
    }

    /// Atomically consume IOPS and bandwidth tokens across all deduplicated installed `scopes` at
    /// `now_ms`, all-or-nothing.
    ///
    /// If any scope throttles, no debit is committed to any scope or bucket.
    pub fn check_rate_limits(
        &self,
        scopes: &[QuotaScope],
        iops: u64,
        bytes: u64,
        now_ms: u64,
    ) -> Result<(RateLimitDecision, RateLimitDecision)> {
        if scopes.is_empty() || (iops == 0 && bytes == 0) {
            return Ok((RateLimitDecision::Allow, RateLimitDecision::Allow));
        }
        Ok(self.with_rate_scopes(scopes, |rates| {
            ScopeRateBuckets::consume_all_or_nothing(rates, iops, bytes, now_ms)
        }))
    }

    /// Return the minimum immediately available byte budget, including zero when depleted,
    /// or None if no matched scope enforces bandwidth.
    pub fn bandwidth_read_budget(&self, scopes: &[QuotaScope], now_ms: u64) -> Option<u64> {
        self.with_rate_scopes(scopes, |rates| {
            ScopeRateBuckets::min_bandwidth_read_budget(rates, now_ms)
        })
    }

    /// Atomically grant up to the requested bytes without accruing bandwidth debt. A depleted
    /// scope returns the refill delay; callers can retain their input and retry after waiting.
    pub fn grant_stream_bandwidth(
        &self,
        scopes: &[QuotaScope],
        requested: u64,
        now_ms: u64,
    ) -> std::result::Result<u64, Duration> {
        self.with_rate_scopes(scopes, |rates| {
            ScopeRateBuckets::grant_bandwidth(rates, requested, now_ms)
        })
    }

    fn with_rate_scopes<T>(
        &self,
        scopes: &[QuotaScope],
        f: impl FnOnce(&[MutexGuard<'_, ScopeRateBuckets>]) -> T,
    ) -> T {
        // Retain the map read lock throughout the transaction: rule refresh cannot replace
        // a scope while its buckets are in use. Every operation takes scope locks in key order.
        let map = self.scopes.read();
        let ordered = scopes.iter().collect::<BTreeSet<_>>();
        let rates: Vec<_> = ordered
            .iter()
            .filter_map(|scope| map.get(*scope))
            .map(|e| e.rate.lock())
            .collect();
        f(&rates)
    }
}
