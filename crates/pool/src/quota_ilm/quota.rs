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
    /// Bytes admitted to in-flight writes that have not yet been committed or released.
    /// Shared across rule refreshes so outstanding [`QuotaReservation`]s stay visible.
    reserved_bytes: Arc<AtomicU64>,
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
        let (prev_logical, prev_physical, reserved_bytes) =
            map.get(&scope).map_or((0, 0, Arc::default()), |entry| {
                (
                    entry.logical_bytes.load(Ordering::Acquire),
                    entry.physical_bytes.load(Ordering::Acquire),
                    Arc::clone(&entry.reserved_bytes),
                )
            });
        map.insert(
            scope,
            Arc::new(ScopeEntry {
                rule,
                logical_bytes: AtomicU64::new(prev_logical),
                physical_bytes: AtomicU64::new(prev_physical),
                reserved_bytes,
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
                    reserved_bytes: Arc::clone(&prev.reserved_bytes),
                    iops_bucket,
                    bw_bucket,
                })
            } else {
                Arc::new(ScopeEntry {
                    rule,
                    logical_bytes: AtomicU64::new(0),
                    physical_bytes: AtomicU64::new(0),
                    reserved_bytes: Arc::default(),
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

    /// Return the bytes currently held by outstanding [`QuotaReservation`]s against `scope`.
    pub fn reserved_bytes(&self, scope: &QuotaScope) -> u64 {
        self.scopes
            .read()
            .get(scope)
            .map_or(0, |entry| entry.reserved_bytes.load(Ordering::Acquire))
    }

    /// Evaluate capacity decision for a prospective write without mutating usage or rate buckets.
    ///
    /// Bytes held by outstanding [`QuotaReservation`]s count against the hard cap only: the soft
    /// warning tracks committed usage, so a writer whose committed delta is recorded while its own
    /// reservation is still held is never counted twice.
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
        let projected = proj_logical.max(proj_physical);
        let reserved = entry.reserved_bytes.load(Ordering::Acquire);
        if matches!(
            evaluate_capacity_decision(&entry.rule, projected.saturating_add(reserved)),
            QuotaDecision::RejectHardLimit
        ) {
            return Ok(QuotaDecision::RejectHardLimit);
        }
        Ok(evaluate_capacity_decision(&entry.rule, projected))
    }

    /// Atomically reserve `add_bytes` of pending growth against every installed scope in
    /// `scopes`, all-or-nothing. Returns `None` (holding nothing) if any scope's committed usage
    /// plus outstanding reservations plus `add_bytes` would exceed its hard cap.
    ///
    /// The returned [`QuotaReservation`] must outlive the write's publication: callers apply the
    /// committed usage delta first and drop the reservation afterwards, so the scope is never
    /// observed below its true pending usage. Dropping it on any failure path releases the hold.
    pub fn try_reserve(&self, scopes: &[QuotaScope], add_bytes: u64) -> Option<QuotaReservation> {
        let mut reservation = QuotaReservation {
            scopes: scopes.to_vec(),
            holds: Vec::new(),
            bytes: 0,
            warn: false,
        };
        self.try_grow(&mut reservation, add_bytes)
            .then_some(reservation)
    }

    /// Grow `reservation` so it holds at least `target_bytes` against each of its scopes,
    /// all-or-nothing. Returns `false` (leaving the reservation unchanged) on a hard-cap breach.
    pub fn try_grow(&self, reservation: &mut QuotaReservation, target_bytes: u64) -> bool {
        let add = target_bytes.saturating_sub(reservation.bytes);
        let map = self.scopes.read();
        let mut taken: Vec<Arc<AtomicU64>> = Vec::with_capacity(reservation.scopes.len());
        let mut warn = false;
        for scope in &reservation.scopes {
            let Some(entry) = map.get(scope) else {
                continue;
            };
            if taken
                .iter()
                .any(|held| Arc::ptr_eq(held, &entry.reserved_bytes))
            {
                continue;
            }
            match reserve_on_entry(entry, add) {
                QuotaDecision::RejectHardLimit => {
                    for held in &taken {
                        release_counter(held, add);
                    }
                    return false;
                }
                QuotaDecision::WarnNearSoft => warn = true,
                QuotaDecision::Allow => {}
            }
            taken.push(Arc::clone(&entry.reserved_bytes));
        }
        drop(map);
        for counter in taken {
            match reservation
                .holds
                .iter_mut()
                .find(|(held, _)| Arc::ptr_eq(held, &counter))
            {
                Some((_, bytes)) => *bytes = bytes.saturating_add(add),
                None => reservation.holds.push((counter, add)),
            }
        }
        reservation.bytes = reservation.bytes.saturating_add(add);
        reservation.warn |= warn;
        true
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

/// Pending hard-quota growth admitted to one in-flight write across all of its matched scopes.
///
/// Held bytes count against each scope's hard cap until the reservation is dropped. Reservations
/// are process-local: a crash discards them together with the in-flight write, and restart
/// re-seeds committed usage from the durable ledger, so no reservation can leak across restarts.
#[derive(Default)]
pub struct QuotaReservation {
    scopes: Vec<QuotaScope>,
    holds: Vec<(Arc<AtomicU64>, u64)>,
    bytes: u64,
    warn: bool,
}

impl QuotaReservation {
    /// Total pending bytes held against each matched scope.
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Whether any reserve or grow step crossed a scope's soft warning threshold.
    pub const fn warn(&self) -> bool {
        self.warn
    }
}

impl Drop for QuotaReservation {
    fn drop(&mut self) {
        for (counter, bytes) in self.holds.drain(..) {
            release_counter(&counter, bytes);
        }
    }
}

/// Atomically admit `add` pending bytes on one scope; never reserves on a hard-cap breach.
fn reserve_on_entry(entry: &ScopeEntry, add: u64) -> QuotaDecision {
    let mut reserved = entry.reserved_bytes.load(Ordering::Acquire);
    loop {
        let committed = entry
            .logical_bytes
            .load(Ordering::Acquire)
            .max(entry.physical_bytes.load(Ordering::Acquire));
        let projected = committed.saturating_add(reserved).saturating_add(add);
        let decision = evaluate_capacity_decision(&entry.rule, projected);
        if add == 0 || matches!(decision, QuotaDecision::RejectHardLimit) {
            return decision;
        }
        match entry.reserved_bytes.compare_exchange_weak(
            reserved,
            reserved.saturating_add(add),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return decision,
            Err(observed) => reserved = observed,
        }
    }
}

fn release_counter(counter: &AtomicU64, bytes: u64) {
    if bytes == 0 {
        return;
    }
    let _ = counter.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        Some(cur.saturating_sub(bytes))
    });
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
