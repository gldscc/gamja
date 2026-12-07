use super::token_bucket::{AtomicTokenBucket, RateLimitDecision};
use crate::MicroStoreRouter;
pub use contracts::ops::QuotaRule;
use model::{Error, Result};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

/// Scope to which a [`QuotaRule`] applies.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum QuotaScope {
    Tenant(String),
    Bucket(String),
    Volume(String),
}

impl QuotaScope {
    pub fn tenant(id: impl Into<String>) -> Self {
        Self::Tenant(id.into())
    }

    pub fn bucket(id: impl Into<String>) -> Self {
        Self::Bucket(id.into())
    }

    pub fn volume(id: impl Into<String>) -> Self {
        Self::Volume(id.into())
    }
}

/// Capacity admission decision returned by [`QuotaEnforcer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaDecision {
    Allow,
    WarnNearSoft,
    RejectHardLimit,
}

/// Combined capacity + rate-limit admission outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaAdmission {
    pub capacity: QuotaDecision,
    pub iops_limit: RateLimitDecision,
    pub bandwidth_limit: RateLimitDecision,
}

impl QuotaAdmission {
    pub const fn is_allowed(&self) -> bool {
        !matches!(self.capacity, QuotaDecision::RejectHardLimit)
            && matches!(self.iops_limit, RateLimitDecision::Allow)
            && matches!(self.bandwidth_limit, RateLimitDecision::Allow)
    }
}

/// Tracked logical and physical bytes for a [`QuotaScope`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaUsage {
    pub logical_bytes: u64,
    pub physical_bytes: u64,
}

struct ScopeEntry {
    rule: QuotaRule,
    logical_bytes: AtomicU64,
    physical_bytes: AtomicU64,
    iops_bucket: Option<Arc<AtomicTokenBucket>>,
    bw_bucket: Option<Arc<AtomicTokenBucket>>,
}

/// Thread-safe per-tenant/bucket/volume quota tracker and atomic rate-limiter.
pub struct QuotaEnforcer {
    scopes: RwLock<BTreeMap<QuotaScope, Arc<ScopeEntry>>>,
    rule_count: AtomicUsize,
}

impl Default for QuotaEnforcer {
    fn default() -> Self {
        Self::new()
    }
}

impl QuotaEnforcer {
    pub fn new() -> Self {
        Self {
            scopes: RwLock::new(BTreeMap::new()),
            rule_count: AtomicUsize::new(0),
        }
    }

    /// Lock-free check indicating whether at least one quota rule is currently installed.
    #[inline]
    pub fn has_rules(&self) -> bool {
        self.rule_count.load(Ordering::Acquire) > 0
    }

    /// Return whether a quota rule is currently installed for `scope`.
    pub fn has_scope(&self, scope: &QuotaScope) -> bool {
        self.scopes.read().contains_key(scope)
    }

    /// Return the currently installed [`QuotaRule`] for `scope`, if any.
    pub fn rule(&self, scope: &QuotaScope) -> Option<QuotaRule> {
        self.scopes.read().get(scope).map(|entry| entry.rule)
    }

    /// Return all currently active quota scopes in deterministic order.
    pub fn active_scopes(&self) -> Vec<QuotaScope> {
        self.scopes.read().keys().cloned().collect()
    }

    /// Install or update the [`QuotaRule`] for `scope`, preserving existing byte counters.
    pub fn set_rule(&self, scope: QuotaScope, rule: QuotaRule, now_ms: u64) -> Result<()> {
        rule.validate()?;
        let iops_bucket = rule
            .max_iops
            .map(|r| AtomicTokenBucket::new(r, now_ms).map(Arc::new))
            .transpose()?;
        let bw_bucket = rule
            .max_bandwidth_bps
            .map(|r| AtomicTokenBucket::new(r, now_ms).map(Arc::new))
            .transpose()?;

        let mut map = self.scopes.write();
        let (prev_logical, prev_physical) = map.get(&scope).map_or((0, 0), |entry| {
            (
                entry.logical_bytes.load(Ordering::Acquire),
                entry.physical_bytes.load(Ordering::Acquire),
            )
        });
        map.insert(
            scope,
            Arc::new(ScopeEntry {
                rule,
                logical_bytes: AtomicU64::new(prev_logical),
                physical_bytes: AtomicU64::new(prev_physical),
                iops_bucket,
                bw_bucket,
            }),
        );
        self.rule_count.store(map.len(), Ordering::Release);
        Ok(())
    }

    /// Remove the quota rule for `scope`, returning `true` if a rule was present.
    pub fn remove_rule(&self, scope: &QuotaScope) -> bool {
        let mut map = self.scopes.write();
        let removed = map.remove(scope).is_some();
        if removed {
            self.rule_count.store(map.len(), Ordering::Release);
        }
        removed
    }

    /// Atomically replace the active rule set with `rules`, preserving existing byte counters
    /// and unchanged rate-limit buckets for retained scopes. Fails closed without mutating
    /// existing rules if any incoming rule fails validation.
    pub fn sync_rules(&self, rules: &[(QuotaScope, QuotaRule)], now_ms: u64) -> Result<()> {
        for (_, rule) in rules {
            rule.validate()?;
        }
        let mut prepared = Vec::with_capacity(rules.len());
        for (scope, rule) in rules {
            let iops_bucket = rule
                .max_iops
                .map(|r| AtomicTokenBucket::new(r, now_ms).map(Arc::new))
                .transpose()?;
            let bw_bucket = rule
                .max_bandwidth_bps
                .map(|r| AtomicTokenBucket::new(r, now_ms).map(Arc::new))
                .transpose()?;
            prepared.push((scope.clone(), *rule, iops_bucket, bw_bucket));
        }

        let mut map = self.scopes.write();
        let mut next = BTreeMap::new();
        for (scope, rule, fresh_iops, fresh_bw) in prepared {
            let entry = if let Some(prev) = map.get(&scope) {
                let iops_bucket = if prev.rule.max_iops == rule.max_iops {
                    prev.iops_bucket.clone()
                } else {
                    fresh_iops
                };
                let bw_bucket = if prev.rule.max_bandwidth_bps == rule.max_bandwidth_bps {
                    prev.bw_bucket.clone()
                } else {
                    fresh_bw
                };
                Arc::new(ScopeEntry {
                    rule,
                    logical_bytes: AtomicU64::new(prev.logical_bytes.load(Ordering::Acquire)),
                    physical_bytes: AtomicU64::new(prev.physical_bytes.load(Ordering::Acquire)),
                    iops_bucket,
                    bw_bucket,
                })
            } else {
                Arc::new(ScopeEntry {
                    rule,
                    logical_bytes: AtomicU64::new(0),
                    physical_bytes: AtomicU64::new(0),
                    iops_bucket: fresh_iops,
                    bw_bucket: fresh_bw,
                })
            };
            next.insert(scope, entry);
        }
        self.rule_count.store(next.len(), Ordering::Release);
        *map = next;
        Ok(())
    }

    /// Initialize or overwrite usage counters for an existing `scope`.
    /// Returns `false` if `scope` has no active rule.
    pub fn set_usage(&self, scope: &QuotaScope, logical_bytes: u64, physical_bytes: u64) -> bool {
        let map = self.scopes.read();
        let Some(entry) = map.get(scope) else {
            return false;
        };
        entry.logical_bytes.store(logical_bytes, Ordering::Release);
        entry
            .physical_bytes
            .store(physical_bytes, Ordering::Release);
        true
    }

    /// Return the maximum payload bytes a write replacing `reclaim_bytes` can commit without
    /// exceeding `hard_bytes` for `scope`, or `None` if `scope` has no hard byte cap.
    pub fn headroom_bytes(&self, scope: &QuotaScope, reclaim_bytes: u64) -> Option<u64> {
        let map = self.scopes.read();
        let entry = map.get(scope)?;
        let hard = entry.rule.hard_bytes?;
        let current = entry
            .logical_bytes
            .load(Ordering::Acquire)
            .max(entry.physical_bytes.load(Ordering::Acquire));
        let effective = current.saturating_sub(reclaim_bytes);
        Some(hard.saturating_sub(effective))
    }

    pub fn usage(&self, scope: &QuotaScope) -> Result<QuotaUsage> {
        let map = self.scopes.read();
        Ok(map
            .get(scope)
            .map_or(QuotaUsage::default(), |entry| QuotaUsage {
                logical_bytes: entry.logical_bytes.load(Ordering::Acquire),
                physical_bytes: entry.physical_bytes.load(Ordering::Acquire),
            }))
    }

    /// Record committed usage delta (positive or negative) for `scope`.
    pub fn apply_usage_delta(
        &self,
        scope: &QuotaScope,
        logical_delta: i64,
        physical_delta: i64,
    ) -> Result<QuotaUsage> {
        let map = self.scopes.read();
        let entry = map.get(scope).ok_or(Error::NotFound)?;
        let logical = apply_signed_delta(&entry.logical_bytes, logical_delta);
        let physical = apply_signed_delta(&entry.physical_bytes, physical_delta);
        Ok(QuotaUsage {
            logical_bytes: logical,
            physical_bytes: physical,
        })
    }

    /// Best-effort variant of [`Self::apply_usage_delta`] returning `None` if `scope` was
    /// concurrently removed by a rule sync.
    pub fn try_apply_usage_delta(
        &self,
        scope: &QuotaScope,
        logical_delta: i64,
        physical_delta: i64,
    ) -> Option<QuotaUsage> {
        let map = self.scopes.read();
        let entry = map.get(scope)?;
        let logical = apply_signed_delta(&entry.logical_bytes, logical_delta);
        let physical = apply_signed_delta(&entry.physical_bytes, physical_delta);
        Some(QuotaUsage {
            logical_bytes: logical,
            physical_bytes: physical,
        })
    }

    /// Evaluate capacity decision for a prospective write without mutating usage or rate buckets.
    pub fn check_capacity(
        &self,
        scope: &QuotaScope,
        add_logical_bytes: u64,
        add_physical_bytes: u64,
    ) -> Result<QuotaDecision> {
        let map = self.scopes.read();
        let Some(entry) = map.get(scope) else {
            return Ok(QuotaDecision::Allow);
        };
        let proj_logical = entry
            .logical_bytes
            .load(Ordering::Acquire)
            .saturating_add(add_logical_bytes);
        let proj_physical = entry
            .physical_bytes
            .load(Ordering::Acquire)
            .saturating_add(add_physical_bytes);
        Ok(evaluate_capacity_decision(
            &entry.rule,
            proj_logical.max(proj_physical),
        ))
    }

    /// Atomically consume IOPS and bandwidth tokens for `scope` at `now_ms`.
    pub fn check_rate_limit(
        &self,
        scope: &QuotaScope,
        iops: u64,
        bytes: u64,
        now_ms: u64,
    ) -> Result<(RateLimitDecision, RateLimitDecision)> {
        let entry = {
            let map = self.scopes.read();
            map.get(scope).cloned()
        };
        let Some(entry) = entry else {
            return Ok((RateLimitDecision::Allow, RateLimitDecision::Allow));
        };
        let iops_decision = entry
            .iops_bucket
            .as_ref()
            .map_or(RateLimitDecision::Allow, |b| b.try_consume(iops, now_ms));
        let bw_decision = entry
            .bw_bucket
            .as_ref()
            .map_or(RateLimitDecision::Allow, |b| b.try_consume(bytes, now_ms));
        Ok((iops_decision, bw_decision))
    }

    /// Check both capacity quota and atomic token-bucket rate limits for a prospective write.
    pub fn admit_write(
        &self,
        scope: &QuotaScope,
        add_logical_bytes: u64,
        add_physical_bytes: u64,
        io_bytes: u64,
        now_ms: u64,
    ) -> Result<QuotaAdmission> {
        let capacity = self.check_capacity(scope, add_logical_bytes, add_physical_bytes)?;
        if matches!(capacity, QuotaDecision::RejectHardLimit) {
            return Ok(QuotaAdmission {
                capacity,
                iops_limit: RateLimitDecision::Allow,
                bandwidth_limit: RateLimitDecision::Allow,
            });
        }
        let (iops_limit, bandwidth_limit) = self.check_rate_limit(scope, 1, io_bytes, now_ms)?;
        Ok(QuotaAdmission {
            capacity,
            iops_limit,
            bandwidth_limit,
        })
    }

    /// Query aggregate `(committed_bytes, total_capacity_bytes)` from a shard's `volume::Store`.
    pub fn storage_capacity(store: &volume::Store) -> Result<(u64, u64)> {
        let stats = store.stats()?;
        let mut committed = 0u64;
        let mut capacity = 0u64;
        for dev in &stats.devices {
            committed = committed.saturating_add(dev.committed_tail);
            capacity = capacity.saturating_add(dev.capacity);
        }
        Ok((committed, capacity))
    }

    /// Query aggregate `(committed_bytes, total_capacity_bytes)` across all healthy shards in a
    /// [`MicroStoreRouter`].
    pub fn router_capacity(router: &MicroStoreRouter) -> Result<(u64, u64)> {
        let mut committed = 0u64;
        let mut capacity = 0u64;
        for shard in router.healthy_shards() {
            let (c, cap) = Self::storage_capacity(&shard.store)?;
            committed = committed.saturating_add(c);
            capacity = capacity.saturating_add(cap);
        }
        Ok((committed, capacity))
    }

    /// Admit a prospective write against both a shard store's availability gate
    /// (failing closed while fenced or draining) and this enforcer's quota/rate rules.
    pub fn admit_write_for_store(
        &self,
        store: &volume::Store,
        scope: &QuotaScope,
        add_logical_bytes: u64,
        add_physical_bytes: u64,
        io_bytes: u64,
        now_ms: u64,
    ) -> Result<QuotaAdmission> {
        if store.is_fenced() || store.is_draining() {
            return Err(Error::ResourceExhausted(
                "pool storage is fenced or draining".into(),
            ));
        }
        self.admit_write(
            scope,
            add_logical_bytes,
            add_physical_bytes,
            io_bytes,
            now_ms,
        )
    }
}

fn evaluate_capacity_decision(rule: &QuotaRule, projected_bytes: u64) -> QuotaDecision {
    if let Some(hard) = rule.hard_bytes
        && projected_bytes > hard
    {
        return QuotaDecision::RejectHardLimit;
    }
    if let Some(warn_base) = rule.soft_bytes.or(rule.hard_bytes) {
        let warn_threshold = (u128::from(warn_base) * u128::from(rule.warn_at_pct)) / 100;
        if u128::from(projected_bytes) >= warn_threshold {
            return QuotaDecision::WarnNearSoft;
        }
    }
    QuotaDecision::Allow
}

fn apply_signed_delta(atom: &AtomicU64, delta: i64) -> u64 {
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
