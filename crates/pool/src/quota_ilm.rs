//! Phase 13B Quota enforcement (capacity + lock-free atomic token-bucket IOPS/bandwidth)
//! and deterministic ILM lifecycle evaluation (`to_cold`, `to_expire`).
#![forbid(unsafe_code)]

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

pub const MS_PER_DAY: u64 = 86_400_000;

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

/// Rate-limiter admission decision returned by [`AtomicTokenBucket`] / [`QuotaEnforcer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allow,
    Throttled { retry_after_ms: u64 },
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

/// Lock-free atomic token bucket using milli-token precision (`1 token = 1,000 milli-tokens`)
/// so `elapsed_ms * rate_per_sec` refills with zero millisecond rounding error.
pub struct AtomicTokenBucket {
    rate_per_sec: u64,
    max_milli_tokens: u64,
    milli_tokens: AtomicU64,
    last_refill_ms: AtomicU64,
}

impl AtomicTokenBucket {
    pub fn new(rate_per_sec: u64, initial_now_ms: u64) -> Result<Self> {
        if rate_per_sec == 0 {
            return Err(Error::InvalidArgument(
                "token bucket rate_per_sec must be >= 1",
            ));
        }
        let max_milli_tokens = rate_per_sec.saturating_mul(1000);
        Ok(Self {
            rate_per_sec,
            max_milli_tokens,
            milli_tokens: AtomicU64::new(max_milli_tokens),
            last_refill_ms: AtomicU64::new(initial_now_ms),
        })
    }

    pub const fn rate_per_sec(&self) -> u64 {
        self.rate_per_sec
    }

    /// Refill up to `now_ms` using a single winning CAS on `last_refill_ms`, then atomically
    /// attempt to consume `units` tokens.
    pub fn try_consume(&self, units: u64, now_ms: u64) -> RateLimitDecision {
        if units == 0 {
            return RateLimitDecision::Allow;
        }
        let cost_milli = units.saturating_mul(1000);
        if cost_milli > self.max_milli_tokens {
            return RateLimitDecision::Throttled {
                retry_after_ms: u64::MAX,
            };
        }

        // Single-winner time advancement prevents duplicate refill races across threads.
        loop {
            let prev_ms = self.last_refill_ms.load(Ordering::Acquire);
            if now_ms <= prev_ms {
                break;
            }
            if self
                .last_refill_ms
                .compare_exchange_weak(prev_ms, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let elapsed_ms = now_ms - prev_ms;
                let refill_milli = u128::from(elapsed_ms)
                    .saturating_mul(u128::from(self.rate_per_sec))
                    .min(u128::from(self.max_milli_tokens))
                    as u64;
                if refill_milli > 0 {
                    let _ =
                        self.milli_tokens
                            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                Some(cur.saturating_add(refill_milli).min(self.max_milli_tokens))
                            });
                }
                break;
            }
        }

        let mut cur = self.milli_tokens.load(Ordering::Acquire);
        loop {
            if cur < cost_milli {
                let deficit_milli = cost_milli - cur;
                let retry_after_ms = deficit_milli.div_ceil(self.rate_per_sec).max(1);
                return RateLimitDecision::Throttled { retry_after_ms };
            }
            match self.milli_tokens.compare_exchange_weak(
                cur,
                cur - cost_milli,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return RateLimitDecision::Allow,
                Err(observed) => cur = observed,
            }
        }
    }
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

/// Lifecycle action performed by an [`IlmRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IlmAction {
    TransitionCold { after_days: u32 },
    Expire { after_days: u32 },
}

/// Information Lifecycle Management rule matching keys starting with `prefix`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IlmRule {
    pub id: String,
    pub prefix: String,
    pub action: IlmAction,
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IlmStorageClass {
    Hot,
    Cold,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IlmObject {
    pub dataset_id: u64,
    pub key: String,
    pub created_at_ms: u64,
    pub size_bytes: u64,
    pub storage_class: IlmStorageClass,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IlmPlannedAction {
    pub dataset_id: u64,
    pub key: String,
    pub rule_id: String,
    pub age_days: u64,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IlmPlan {
    pub to_cold: Vec<IlmPlannedAction>,
    pub to_expire: Vec<IlmPlannedAction>,
    pub skipped_internal: usize,
}

/// Returns `true` for internal Gamja system prefixes (`b"\x80"`, `b"\x81"`, `b"\x82"`,
/// UTF-8 `\u{0080}..\u{0082}`, and `_gamja_ops`) that ILM must never transition or expire.
pub fn is_internal_system_key(key: &[u8]) -> bool {
    if key.starts_with(b"\x80") || key.starts_with(b"\x81") || key.starts_with(b"\x82") {
        return true;
    }
    if key.starts_with("\u{0080}".as_bytes())
        || key.starts_with("\u{0081}".as_bytes())
        || key.starts_with("\u{0082}".as_bytes())
    {
        return true;
    }
    if key.starts_with(b"_gamja_ops") {
        return true;
    }
    if let Ok(s) = std::str::from_utf8(key) {
        return s.split('/').any(|seg| seg == "_gamja_ops");
    }
    false
}

/// Pure deterministic Information Lifecycle Management evaluator.
pub struct IlmEvaluator;

impl IlmEvaluator {
    /// Evaluate `rules` against `objects` at `now_ms`.
    /// Safely skips all internal system keys (`b"\x82"`, `b"\x80"`, `b"\x81"`, `_gamja_ops`)
    /// even if a rule has an empty or matching prefix.
    pub fn evaluate(rules: &[IlmRule], objects: &[IlmObject], now_ms: u64) -> IlmPlan {
        let mut plan = IlmPlan::default();
        let active_rules: Vec<&IlmRule> = rules.iter().filter(|r| r.enabled).collect();

        for obj in objects {
            if is_internal_system_key(obj.key.as_bytes()) {
                plan.skipped_internal += 1;
                continue;
            }
            let age_ms = now_ms.saturating_sub(obj.created_at_ms);
            let age_days = age_ms / MS_PER_DAY;

            let mut expire_match: Option<&IlmRule> = None;
            let mut cold_match: Option<&IlmRule> = None;

            for rule in &active_rules {
                if !obj.key.starts_with(&rule.prefix) {
                    continue;
                }
                match rule.action {
                    IlmAction::Expire { after_days } => {
                        if age_ms >= u64::from(after_days).saturating_mul(MS_PER_DAY)
                            && expire_match.is_none_or(|prev| rule.id < prev.id)
                        {
                            expire_match = Some(rule);
                        }
                    }
                    IlmAction::TransitionCold { after_days } => {
                        if obj.storage_class != IlmStorageClass::Cold
                            && age_ms >= u64::from(after_days).saturating_mul(MS_PER_DAY)
                            && cold_match.is_none_or(|prev| rule.id < prev.id)
                        {
                            cold_match = Some(rule);
                        }
                    }
                }
            }

            if let Some(rule) = expire_match {
                plan.to_expire.push(IlmPlannedAction {
                    dataset_id: obj.dataset_id,
                    key: obj.key.clone(),
                    rule_id: rule.id.clone(),
                    age_days,
                    size_bytes: obj.size_bytes,
                });
            } else if let Some(rule) = cold_match {
                plan.to_cold.push(IlmPlannedAction {
                    dataset_id: obj.dataset_id,
                    key: obj.key.clone(),
                    rule_id: rule.id.clone(),
                    age_days,
                    size_bytes: obj.size_bytes,
                });
            }
        }

        plan.to_cold.sort_by(|a, b| {
            a.dataset_id
                .cmp(&b.dataset_id)
                .then_with(|| a.key.cmp(&b.key))
        });
        plan.to_expire.sort_by(|a, b| {
            a.dataset_id
                .cmp(&b.dataset_id)
                .then_with(|| a.key.cmp(&b.key))
        });
        plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_enforcer_tracks_usage_decisions_and_token_buckets() -> Result<()> {
        let enforcer = QuotaEnforcer::new();
        let scope = QuotaScope::bucket("analytics");
        enforcer.set_rule(
            scope.clone(),
            QuotaRule {
                soft_bytes: Some(1_000),
                hard_bytes: Some(1_200),
                max_iops: Some(2),
                max_bandwidth_bps: Some(1_000),
                warn_at_pct: 80,
            },
            0,
        )?;

        assert_eq!(
            enforcer.check_capacity(&scope, 500, 500)?,
            QuotaDecision::Allow
        );
        enforcer.apply_usage_delta(&scope, 800, 600)?;
        assert_eq!(
            enforcer.check_capacity(&scope, 50, 50)?,
            QuotaDecision::WarnNearSoft
        );
        assert_eq!(
            enforcer.check_capacity(&scope, 401, 100)?,
            QuotaDecision::RejectHardLimit
        );
        // Physical usage exceeding hard limit must also trigger RejectHardLimit.
        assert_eq!(
            enforcer.check_capacity(&scope, 10, 601)?,
            QuotaDecision::RejectHardLimit
        );

        // Token bucket allows 2 IOPS burst at t=0, throttles 3rd, then refills 1 token at t=500ms.
        let a1 = enforcer.admit_write(&scope, 10, 10, 400, 0)?;
        let a2 = enforcer.admit_write(&scope, 10, 10, 400, 0)?;
        let a3 = enforcer.admit_write(&scope, 10, 10, 100, 0)?;
        assert!(a1.is_allowed());
        assert!(a2.is_allowed());
        assert!(!a3.is_allowed());
        assert!(matches!(a3.iops_limit, RateLimitDecision::Throttled { .. }));

        let a4 = enforcer.admit_write(&scope, 10, 10, 500, 500)?;
        assert!(a4.is_allowed());
        Ok(())
    }

    #[test]
    fn ilm_evaluator_skips_internal_prefixes_and_orders_deterministically() {
        let rules = vec![
            IlmRule {
                id: "r-cold".into(),
                prefix: "".into(),
                action: IlmAction::TransitionCold { after_days: 7 },
                enabled: true,
            },
            IlmRule {
                id: "r-expire".into(),
                prefix: "logs/".into(),
                action: IlmAction::Expire { after_days: 30 },
                enabled: true,
            },
            IlmRule {
                id: "r-disabled".into(),
                prefix: "keep/".into(),
                action: IlmAction::Expire { after_days: 1 },
                enabled: false,
            },
        ];
        let now_ms = 40 * MS_PER_DAY;
        let objects = vec![
            IlmObject {
                dataset_id: 1,
                key: "\u{0082}ops/1m/foo".into(),
                created_at_ms: 0,
                size_bytes: 100,
                storage_class: IlmStorageClass::Hot,
            },
            IlmObject {
                dataset_id: 1,
                key: "_gamja_ops/rollups/1".into(),
                created_at_ms: 0,
                size_bytes: 100,
                storage_class: IlmStorageClass::Hot,
            },
            IlmObject {
                dataset_id: 1,
                key: "bucket/_gamja_ops/internal".into(),
                created_at_ms: 0,
                size_bytes: 100,
                storage_class: IlmStorageClass::Hot,
            },
            IlmObject {
                dataset_id: 1,
                key: "logs/app.log".into(),
                created_at_ms: 0,
                size_bytes: 500,
                storage_class: IlmStorageClass::Hot,
            },
            IlmObject {
                dataset_id: 1,
                key: "data/archive.tar".into(),
                created_at_ms: 30 * MS_PER_DAY,
                size_bytes: 900,
                storage_class: IlmStorageClass::Hot,
            },
            IlmObject {
                dataset_id: 1,
                key: "keep/pinned.bin".into(),
                created_at_ms: 0,
                size_bytes: 200,
                storage_class: IlmStorageClass::Cold,
            },
        ];

        let plan = IlmEvaluator::evaluate(&rules, &objects, now_ms);
        assert!(is_internal_system_key(b"\x82ops/1m/foo"));
        assert!(is_internal_system_key(b"\x82ext/vec/1"));
        assert!(!is_internal_system_key(b"logs/app.log"));
        assert_eq!(plan.skipped_internal, 3);
        assert_eq!(plan.to_expire.len(), 1);
        assert_eq!(plan.to_expire[0].key, "logs/app.log");
        assert_eq!(plan.to_cold.len(), 1);
        assert_eq!(plan.to_cold[0].key, "data/archive.tar");
    }
}
