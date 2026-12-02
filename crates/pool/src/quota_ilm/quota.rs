use super::token_bucket::{AtomicTokenBucket, RateLimitDecision};
use crate::PoolStorageAccess;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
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

/// Capacity and rate-limit quota rule for a tenant, bucket, or volume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaRule {
    pub soft_bytes: Option<u64>,
    pub hard_bytes: Option<u64>,
    pub max_iops: Option<u64>,
    pub max_bandwidth_bps: Option<u64>,
    pub warn_at_pct: u8,
}

impl QuotaRule {
    pub fn validate(&self) -> Result<()> {
        if self.warn_at_pct == 0 || self.warn_at_pct > 100 {
            return Err(Error::InvalidArgument(
                "quota warn_at_pct must be in 1..=100",
            ));
        }
        if let (Some(soft), Some(hard)) = (self.soft_bytes, self.hard_bytes)
            && soft > hard
        {
            return Err(Error::InvalidArgument(
                "quota soft_bytes cannot exceed hard_bytes",
            ));
        }
        if self.max_iops == Some(0) {
            return Err(Error::InvalidArgument("quota max_iops must be >= 1"));
        }
        if self.max_bandwidth_bps == Some(0) {
            return Err(Error::InvalidArgument(
                "quota max_bandwidth_bps must be >= 1",
            ));
        }
        Ok(())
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
        }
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

        let mut map = self
            .scopes
            .write()
            .map_err(|_| Error::OutcomeUnknown("quota map lock poisoned".into()))?;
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
        Ok(())
    }

    pub fn usage(&self, scope: &QuotaScope) -> Result<QuotaUsage> {
        let map = self
            .scopes
            .read()
            .map_err(|_| Error::OutcomeUnknown("quota map lock poisoned".into()))?;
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
        let map = self
            .scopes
            .read()
            .map_err(|_| Error::OutcomeUnknown("quota map lock poisoned".into()))?;
        let entry = map.get(scope).ok_or(Error::NotFound)?;
        let logical = apply_signed_delta(&entry.logical_bytes, logical_delta);
        let physical = apply_signed_delta(&entry.physical_bytes, physical_delta);
        Ok(QuotaUsage {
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
        let map = self
            .scopes
            .read()
            .map_err(|_| Error::OutcomeUnknown("quota map lock poisoned".into()))?;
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
            let map = self
                .scopes
                .read()
                .map_err(|_| Error::OutcomeUnknown("quota map lock poisoned".into()))?;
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

    /// Query aggregate `(committed_bytes, total_capacity_bytes)` from a [`PoolStorageAccess`] port
    /// without coupling [`QuotaEnforcer`] to `Pool` internals.
    pub fn storage_capacity(storage: &dyn PoolStorageAccess) -> Result<(u64, u64)> {
        let stats = storage.storage_stats()?;
        let mut committed = 0u64;
        let mut capacity = 0u64;
        for dev in &stats.devices {
            committed = committed.saturating_add(dev.committed_tail);
            capacity = capacity.saturating_add(dev.capacity);
        }
        Ok((committed, capacity))
    }

    /// Admit a prospective write against both the [`PoolStorageAccess`] availability gate
    /// (failing closed while fenced or draining) and this enforcer's quota/rate rules.
    pub fn admit_write_for_storage(
        &self,
        storage: &dyn PoolStorageAccess,
        scope: &QuotaScope,
        add_logical_bytes: u64,
        add_physical_bytes: u64,
        io_bytes: u64,
        now_ms: u64,
    ) -> Result<QuotaAdmission> {
        if storage.is_fenced() || storage.is_draining() {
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
