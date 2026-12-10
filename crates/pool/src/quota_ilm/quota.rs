use super::token_bucket::{AtomicTokenBucket, RateLimitDecision};
use crate::MicroStoreRouter;
pub use contracts::ops::QuotaRule;
use model::{Error, Result};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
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

/// Committed usage and in-flight reservations of one scope, guarded by a single lock so hard-cap
/// admission, reservation, and usage settlement are serialized against each other: an admission
/// can never combine a stale committed value with a reservation counter another writer has
/// already settled.
#[derive(Clone, Copy, Debug, Default)]
struct LedgerState {
    logical_bytes: u64,
    physical_bytes: u64,
    /// Bytes admitted to in-flight writes that have not yet been settled or released.
    reserved_bytes: u64,
}

impl LedgerState {
    const fn usage(&self) -> QuotaUsage {
        QuotaUsage {
            logical_bytes: self.logical_bytes,
            physical_bytes: self.physical_bytes,
        }
    }

    fn committed(&self) -> u64 {
        self.logical_bytes.max(self.physical_bytes)
    }
}

/// Shared across rule refreshes of the same scope so committed usage and outstanding
/// [`QuotaReservation`]s survive a policy change; a removed and re-created scope starts a new one.
type ScopeLedger = Mutex<LedgerState>;

struct ScopeEntry {
    rule: QuotaRule,
    ledger: Arc<ScopeLedger>,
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
        let ledger = map
            .get(&scope)
            .map_or_else(Arc::default, |entry| Arc::clone(&entry.ledger));
        map.insert(
            scope,
            Arc::new(ScopeEntry {
                rule,
                ledger,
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
                    ledger: Arc::clone(&prev.ledger),
                    iops_bucket,
                    bw_bucket,
                })
            } else {
                Arc::new(ScopeEntry {
                    rule,
                    ledger: Arc::default(),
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
        let mut state = entry.ledger.lock();
        state.logical_bytes = logical_bytes;
        state.physical_bytes = physical_bytes;
        true
    }

    pub fn usage(&self, scope: &QuotaScope) -> Result<QuotaUsage> {
        let map = self.scopes.read();
        Ok(map
            .get(scope)
            .map_or(QuotaUsage::default(), |entry| entry.ledger.lock().usage()))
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
        let mut state = entry.ledger.lock();
        apply_delta(&mut state, logical_delta, physical_delta);
        Ok(state.usage())
    }

    /// Settle a published write on `scope`: apply its committed usage delta and release the
    /// bytes `reservation` holds on that scope in one critical section, so the growth is never
    /// uncounted nor double-counted in between. Returns the committed usage and its capacity
    /// decision (committed usage only, so pending holds of other writes never raise a warning),
    /// or `None` if `scope` was concurrently removed by a rule sync.
    pub fn settle_usage_delta(
        &self,
        scope: &QuotaScope,
        logical_delta: i64,
        physical_delta: i64,
        reservation: &mut QuotaReservation,
    ) -> Option<(QuotaUsage, QuotaDecision)> {
        let map = self.scopes.read();
        let entry = map.get(scope)?;
        let held = reservation.take_hold(&entry.ledger);
        let mut state = entry.ledger.lock();
        apply_delta(&mut state, logical_delta, physical_delta);
        state.reserved_bytes = state.reserved_bytes.saturating_sub(held);
        Some((
            state.usage(),
            evaluate_capacity_decision(&entry.rule, state.committed()),
        ))
    }

    /// Return the bytes currently held by outstanding [`QuotaReservation`]s against `scope`.
    pub fn reserved_bytes(&self, scope: &QuotaScope) -> u64 {
        self.scopes
            .read()
            .get(scope)
            .map_or(0, |entry| entry.ledger.lock().reserved_bytes)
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
        let state = *entry.ledger.lock();
        let projected = state
            .logical_bytes
            .saturating_add(add_logical_bytes)
            .max(state.physical_bytes.saturating_add(add_physical_bytes));
        let reserved = state.reserved_bytes;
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
    /// The returned [`QuotaReservation`] must outlive the write's publication: callers settle it
    /// with [`Self::settle_usage_delta`], which commits the usage delta and releases the hold in
    /// one step. Dropping it on any failure path releases the hold.
    pub fn try_reserve(&self, scopes: &[QuotaScope], add_bytes: u64) -> Option<QuotaReservation> {
        let mut reservation = QuotaReservation::default();
        self.try_grow(&mut reservation, scopes, add_bytes)
            .then_some(reservation)
    }

    /// Revalidate `reservation` against the rules currently installed for `scopes` and resize it
    /// to hold exactly `target_bytes` on each of them, all-or-nothing.
    ///
    /// Every call re-checks each active scope's hard cap (committed usage plus every other
    /// writer's holds plus `target_bytes`) even when the hold does not grow, so a lowered cap or a
    /// removed and re-created scope (whose fresh counter the old hold never charged) is enforced
    /// before publication. Holds on scopes that are no longer active are released. Returns
    /// `false`, leaving the reservation and every counter unchanged, on a hard-cap breach.
    pub fn try_grow(
        &self,
        reservation: &mut QuotaReservation,
        scopes: &[QuotaScope],
        target_bytes: u64,
    ) -> bool {
        let map = self.scopes.read();
        let mut charged: Vec<(Arc<ScopeLedger>, u64)> = Vec::with_capacity(scopes.len());
        for scope in scopes {
            let Some(entry) = map.get(scope) else {
                continue;
            };
            if charged
                .iter()
                .any(|(ledger, _)| Arc::ptr_eq(ledger, &entry.ledger))
            {
                continue;
            }
            let prior = reservation.held_on(&entry.ledger);
            if !rebind_hold(&entry.ledger, &entry.rule, prior, target_bytes) {
                for (ledger, prior) in &charged {
                    rebind_unchecked(ledger, target_bytes, *prior);
                }
                return false;
            }
            charged.push((Arc::clone(&entry.ledger), prior));
        }
        drop(map);
        let stale = std::mem::replace(
            &mut reservation.holds,
            charged
                .into_iter()
                .map(|(ledger, _)| (ledger, target_bytes))
                .collect(),
        );
        for (ledger, bytes) in stale {
            if !reservation
                .holds
                .iter()
                .any(|(held, _)| Arc::ptr_eq(held, &ledger))
            {
                rebind_unchecked(&ledger, bytes, 0);
            }
        }
        reservation.bytes = target_bytes;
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
/// Held bytes count against each scope's hard cap until the reservation is settled or dropped.
/// Reservations are process-local: a crash discards them together with the in-flight write, and
/// restart re-seeds committed usage from the durable ledger, so no reservation can leak across
/// restarts.
#[derive(Default)]
pub struct QuotaReservation {
    holds: Vec<(Arc<ScopeLedger>, u64)>,
    bytes: u64,
}

impl QuotaReservation {
    /// Pending bytes held against each matched scope.
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    fn held_on(&self, ledger: &Arc<ScopeLedger>) -> u64 {
        self.holds
            .iter()
            .find(|(held, _)| Arc::ptr_eq(held, ledger))
            .map_or(0, |(_, bytes)| *bytes)
    }

    fn take_hold(&mut self, ledger: &Arc<ScopeLedger>) -> u64 {
        self.holds
            .iter()
            .position(|(held, _)| Arc::ptr_eq(held, ledger))
            .map_or(0, |idx| self.holds.swap_remove(idx).1)
    }
}

impl Drop for QuotaReservation {
    fn drop(&mut self) {
        for (ledger, bytes) in self.holds.drain(..) {
            rebind_unchecked(&ledger, bytes, 0);
        }
    }
}

/// Replace this write's `prior` hold on `ledger` with `target` bytes unless committed usage plus
/// every other writer's holds plus `target` would exceed the hard cap. The check and the update
/// run under the ledger lock that usage settlement takes as well.
fn rebind_hold(ledger: &ScopeLedger, rule: &QuotaRule, prior: u64, target: u64) -> bool {
    let mut state = ledger.lock();
    let others = state.reserved_bytes.saturating_sub(prior);
    let projected = state
        .committed()
        .saturating_add(others)
        .saturating_add(target);
    if matches!(
        evaluate_capacity_decision(rule, projected),
        QuotaDecision::RejectHardLimit
    ) {
        return false;
    }
    state.reserved_bytes = others.saturating_add(target);
    true
}

/// Swap a `from`-byte hold on `ledger` for a `to`-byte hold without a capacity check (rollback
/// to a previously admitted size, or release when `to == 0`).
fn rebind_unchecked(ledger: &ScopeLedger, from: u64, to: u64) {
    if from == to {
        return;
    }
    let mut state = ledger.lock();
    state.reserved_bytes = state.reserved_bytes.saturating_sub(from).saturating_add(to);
}

fn apply_delta(state: &mut LedgerState, logical_delta: i64, physical_delta: i64) {
    state.logical_bytes = apply_signed(state.logical_bytes, logical_delta);
    state.physical_bytes = apply_signed(state.physical_bytes, physical_delta);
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

const fn apply_signed(current: u64, delta: i64) -> u64 {
    if delta >= 0 {
        current.saturating_add(delta.unsigned_abs())
    } else {
        current.saturating_sub(delta.unsigned_abs())
    }
}
