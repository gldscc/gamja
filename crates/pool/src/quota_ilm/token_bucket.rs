//! Re-export of the shared lock-free [`AtomicTokenBucket`] from `model` and all-or-nothing
//! multi-scope rate-limit debit helpers for [`super::QuotaEnforcer`].

use contracts::ops::QuotaRule;
use model::Result;
pub use model::token_bucket::{AtomicTokenBucket, RateLimitDecision};
use std::sync::Arc;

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
/// matched scope is throttled, every debit performed during the check is refunded before
/// returning so refused operations leave zero partial charges.
pub(super) struct ScopeRateBuckets {
    pub(super) iops: Option<Arc<AtomicTokenBucket>>,
    pub(super) bw: Option<Arc<AtomicTokenBucket>>,
}

impl ScopeRateBuckets {
    pub(super) fn from_rule(rule: &QuotaRule, now_ms: u64) -> Result<Self> {
        let iops = rule
            .max_iops
            .map(|r| AtomicTokenBucket::new(r, now_ms).map(Arc::new))
            .transpose()?;
        let bw = rule
            .max_bandwidth_bps
            .map(|r| AtomicTokenBucket::new(r, now_ms).map(Arc::new))
            .transpose()?;
        Ok(Self { iops, bw })
    }

    pub(super) fn preserve_unchanged(
        prev_rule: &QuotaRule,
        prev: &Self,
        next_rule: &QuotaRule,
        fresh: Self,
    ) -> Self {
        Self {
            iops: if prev_rule.max_iops == next_rule.max_iops {
                prev.iops.clone()
            } else {
                fresh.iops
            },
            bw: if prev_rule.max_bandwidth_bps == next_rule.max_bandwidth_bps {
                prev.bw.clone()
            } else {
                fresh.bw
            },
        }
    }

    /// Atomically consume `(iops, bytes)` across every scope in `scopes`, refunding all tentative
    /// debits on refusal so no bucket or earlier scope retains a partial charge.
    pub(super) fn consume_all_or_nothing(
        scopes: &[&Self],
        iops: u64,
        bytes: u64,
        now_ms: u64,
    ) -> (RateLimitDecision, RateLimitDecision) {
        let mut debited: Vec<(&Self, bool, bool)> = Vec::with_capacity(scopes.len());
        for scope in scopes {
            let iops_dec = scope.iops.as_ref().map_or(RateLimitDecision::Allow, |b| {
                b.try_consume_with_debt(iops, now_ms)
            });
            if !matches!(iops_dec, RateLimitDecision::Allow) {
                let bw_dec = scope.bw.as_ref().map_or(RateLimitDecision::Allow, |b| {
                    b.peek_with_debt(bytes, now_ms)
                });
                refund_debited(&debited, iops, bytes);
                return (iops_dec, bw_dec);
            }
            let iops_charged = scope.iops.is_some() && iops > 0;
            let bw_dec = scope.bw.as_ref().map_or(RateLimitDecision::Allow, |b| {
                b.try_consume_with_debt(bytes, now_ms)
            });
            if !matches!(bw_dec, RateLimitDecision::Allow) {
                if iops_charged && let Some(b) = scope.iops.as_ref() {
                    b.refund(iops);
                }
                refund_debited(&debited, iops, bytes);
                return (RateLimitDecision::Allow, bw_dec);
            }
            let bw_charged = scope.bw.is_some() && bytes > 0;
            debited.push((scope, iops_charged, bw_charged));
        }
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    }

    /// Return the minimum immediately available whole-byte budget across all bandwidth-limited
    /// scopes at `now_ms`, clamped to `>= 1`, or `None` if no scope limits bandwidth.
    pub(super) fn min_bandwidth_read_budget<'a>(
        scopes: impl IntoIterator<Item = &'a Self>,
        now_ms: u64,
    ) -> Option<u64> {
        let mut min_budget: Option<u64> = None;
        for scope in scopes {
            let Some(bw) = scope.bw.as_ref() else {
                continue;
            };
            bw.refill_at(now_ms);
            let avail = bw.available_tokens().max(1);
            min_budget = Some(min_budget.map_or(avail, |cur| cur.min(avail)));
        }
        min_budget
    }
}

fn refund_debited(debited: &[(&ScopeRateBuckets, bool, bool)], iops: u64, bytes: u64) {
    for (scope, iops_charged, bw_charged) in debited {
        if *iops_charged && let Some(b) = scope.iops.as_ref() {
            b.refund(iops);
        }
        if *bw_charged && let Some(b) = scope.bw.as_ref() {
            b.refund(bytes);
        }
    }
}
