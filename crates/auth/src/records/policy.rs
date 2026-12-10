use super::Kind;
use crate::{
    AuthSessionLimits,
    table_store::{AuthTable, CounterStripeState, CounterStripeUpdate, INITIAL_POLICY_GENERATION},
};
use model::{Error, Result};
use std::collections::BTreeMap;

pub(crate) const COUNTER_STRIPES: usize = 16;
const MAX_RECONCILE_RETRIES: usize = 16;

/// Authoritative per-kind quota policy generations learned at boot (`initialize` or
/// `load_readonly`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PolicyGenerations([u64; Kind::ALL.len()]);

impl PolicyGenerations {
    pub(crate) const fn initial() -> Self {
        Self([INITIAL_POLICY_GENERATION; Kind::ALL.len()])
    }

    pub(crate) const fn get(self, kind: Kind) -> u64 {
        self.0[kind.index()]
    }

    pub(crate) fn set(&mut self, kind: Kind, generation: u64) {
        self.0[kind.index()] = generation;
    }
}

pub(crate) fn stripe_pk(kind: Kind, stripe: usize) -> String {
    format!("cnt:{}:{stripe:02}", kind.stripe_tag())
}

pub(super) fn active_stripes(limit: u64) -> usize {
    if limit == 0 {
        return 0;
    }
    usize::try_from(limit)
        .unwrap_or(COUNTER_STRIPES)
        .clamp(1, COUNTER_STRIPES)
}

pub(super) fn stripe_cap(limit: u64, active: usize, stripe: usize) -> u64 {
    if stripe >= active || active == 0 {
        return 0;
    }
    let active_u64 = active as u64;
    let base = limit / active_u64;
    let rem = limit % active_u64;
    base + u64::from((stripe as u64) < rem)
}

pub(super) fn stripe_for_key(kind: Kind, key: &str, active: usize) -> usize {
    if active <= 1 {
        return 0;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in kind.stripe_tag().bytes().chain(*b":").chain(key.bytes()) {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
    ((hash ^ (hash >> 32)) as usize) % active
}

pub(super) fn all_stripe_pks(kind: Kind) -> Vec<String> {
    (0..COUNTER_STRIPES)
        .map(|stripe| stripe_pk(kind, stripe))
        .collect()
}

fn extract_kind_stripes(
    map: &BTreeMap<String, CounterStripeState>,
    kind: Kind,
) -> Result<[CounterStripeState; COUNTER_STRIPES]> {
    let mut out = [CounterStripeState {
        count: 0,
        limit: 0,
        draining: false,
        generation: 0,
    }; COUNTER_STRIPES];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pk = stripe_pk(kind, idx);
        *slot = map.get(&pk).copied().ok_or_else(|| {
            Error::Corruption(
                "incompatible or incomplete auth counter stripe layout; fresh auth state is required"
                    .into(),
            )
        })?;
    }
    Ok(out)
}

pub(super) fn load_kind_stripes(
    store: &AuthTable,
    kind: Kind,
) -> Result<[CounterStripeState; COUNTER_STRIPES]> {
    let pks = all_stripe_pks(kind);
    let map = store.load_counter_stripes(&pks)?;
    extract_kind_stripes(&map, kind)
}

pub(super) fn sum_stripes(stripes: &[CounterStripeState; COUNTER_STRIPES]) -> Result<u64> {
    stripes.iter().try_fold(0u64, |acc, stripe| {
        acc.checked_add(stripe.count)
            .ok_or_else(|| Error::Corruption("authority count overflow".into()))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DurablePolicy {
    pub(super) limit: u64,
    pub(super) generation: u64,
    pub(super) draining: bool,
}

/// Returns `Ok(Some(policy))` when all 16 stripes agree on `(limit, generation, draining)`,
/// `Ok(None)` on a transient torn cross-shard `BatchGet` during an in-flight 2PC commit,
/// or `Err(Corruption)` if any stripe has an invalid generation (`< 1`).
pub(super) fn durable_policy(
    stripes: &[CounterStripeState; COUNTER_STRIPES],
) -> Result<Option<DurablePolicy>> {
    if stripes
        .iter()
        .any(|s| s.generation < INITIAL_POLICY_GENERATION)
    {
        return Err(Error::Corruption(
            "auth counter stripe has invalid 'policy_gen' state".into(),
        ));
    }
    let first = stripes[0];
    if stripes.iter().all(|s| {
        s.limit == first.limit && s.generation == first.generation && s.draining == first.draining
    }) {
        Ok(Some(DurablePolicy {
            limit: first.limit,
            generation: first.generation,
            draining: first.draining,
        }))
    } else {
        Ok(None)
    }
}

pub(super) fn is_valid_for_policy(
    stripes: &[CounterStripeState; COUNTER_STRIPES],
    limit: u64,
    generation: u64,
    total: u64,
) -> bool {
    let active = active_stripes(limit);
    if total <= limit {
        stripes
            .iter()
            .all(|s| s.limit == limit && s.generation == generation && !s.draining)
            && (0..active).all(|s| stripes[s].count <= stripe_cap(limit, active, s))
            && (active..COUNTER_STRIPES).all(|s| stripes[s].count == 0)
    } else {
        stripes
            .iter()
            .all(|s| s.limit == limit && s.generation == generation && s.draining)
    }
}

fn build_reconcile_updates(
    kind: Kind,
    stripes: &[CounterStripeState; COUNTER_STRIPES],
    limit: u64,
    generation: u64,
    total: u64,
) -> Vec<CounterStripeUpdate> {
    let active = active_stripes(limit);
    let mut target = *stripes;
    if total <= limit {
        let mut excess = 0u64;
        for slot in &mut target[active..] {
            excess = excess.saturating_add(slot.count);
            slot.count = 0;
        }
        for (s, slot) in target.iter_mut().enumerate().take(active) {
            let cap = stripe_cap(limit, active, s);
            if slot.count > cap {
                excess = excess.saturating_add(slot.count - cap);
                slot.count = cap;
            }
        }
        for (s, slot) in target.iter_mut().enumerate().take(active) {
            if excess == 0 {
                break;
            }
            let cap = stripe_cap(limit, active, s);
            let room = cap.saturating_sub(slot.count);
            let take = room.min(excess);
            slot.count += take;
            excess -= take;
        }
        debug_assert_eq!(excess, 0);
        for slot in &mut target {
            slot.limit = limit;
            slot.draining = false;
            slot.generation = generation;
        }
    } else {
        // Aggregate exceeds new limit: keep exact per-stripe counts and mark ALL stripes
        // draining so fast-path creates remain fail-closed until total drains below `limit`.
        for slot in &mut target {
            slot.limit = limit;
            slot.draining = true;
            slot.generation = generation;
        }
    }

    // Verify exact observed `(cnt, lim, draining, policy_gen)` across ALL 16 stripes in one
    // atomic tx so concurrent creates, deletes, or overlapping startups cannot slip past this
    // snapshot.
    (0..COUNTER_STRIPES)
        .map(|s| CounterStripeUpdate::reconcile(stripe_pk(kind, s), stripes[s], target[s]))
        .collect()
}

/// Boot-time quota policy transition planner.
///
/// Advances the monotonic `policy_gen` whenever `limit` changes so stale authority instances
/// from prior generations are fenced off on admission; preserves `policy_gen` when `limit`
/// already matches the durable policy.
pub(super) fn plan_policy_transition(
    kind: Kind,
    stripes: &[CounterStripeState; COUNTER_STRIPES],
    policy: DurablePolicy,
    limit: u64,
) -> Result<(u64, Vec<CounterStripeUpdate>)> {
    let total = sum_stripes(stripes)?;
    let target_gen = if policy.limit == limit {
        policy.generation
    } else {
        policy
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::Corruption("authority policy generation overflow".into()))?
    };
    if is_valid_for_policy(stripes, limit, target_gen, total) {
        return Ok((target_gen, Vec::new()));
    }
    Ok((
        target_gen,
        build_reconcile_updates(kind, stripes, limit, target_gen, total),
    ))
}

/// Create-path drain-exit reconciliation planner.
///
/// Rejects stale writers whose `(limit, generation)` does not match the persisted policy and
/// preserves `(limit, generation)` unchanged when exiting the draining state.
pub(super) fn plan_drain_exit(
    kind: Kind,
    stripes: &[CounterStripeState; COUNTER_STRIPES],
    limit: u64,
    generation: u64,
) -> Result<Vec<CounterStripeUpdate>> {
    let Some(policy) = durable_policy(stripes)? else {
        return Err(Error::Conflict(
            "concurrent auth counter policy transition in progress".into(),
        ));
    };
    if policy.limit != limit || policy.generation != generation {
        return Err(Error::Conflict(
            "stale authority quota policy generation; restart required".into(),
        ));
    }
    let total = sum_stripes(stripes)?;
    if total >= limit || is_valid_for_policy(stripes, limit, generation, total) {
        return Ok(Vec::new());
    }
    Ok(build_reconcile_updates(
        kind, stripes, limit, generation, total,
    ))
}

fn load_consistent_policy(
    store: &AuthTable,
    kind: Kind,
    mut initial: Option<[CounterStripeState; COUNTER_STRIPES]>,
) -> Result<([CounterStripeState; COUNTER_STRIPES], DurablePolicy)> {
    for attempt in 0..MAX_RECONCILE_RETRIES {
        let stripes = match initial.take() {
            Some(arr) => arr,
            None => load_kind_stripes(store, kind)?,
        };
        if let Some(policy) = durable_policy(&stripes)? {
            return Ok((stripes, policy));
        }
        if attempt + 1 < MAX_RECONCILE_RETRIES {
            std::thread::yield_now();
            continue;
        }
    }
    Err(Error::Corruption(
        "inconsistent auth counter stripe policy metadata".into(),
    ))
}

fn reconcile_kind(
    store: &AuthTable,
    kind: Kind,
    limit: u64,
    mut initial: Option<[CounterStripeState; COUNTER_STRIPES]>,
) -> Result<u64> {
    for attempt in 0..MAX_RECONCILE_RETRIES {
        let (stripes, policy) = load_consistent_policy(store, kind, initial.take())?;
        let (target_gen, updates) = plan_policy_transition(kind, &stripes, policy, limit)?;
        if updates.is_empty() {
            return Ok(target_gen);
        }
        match store.apply_with_counters(&updates, &[]) {
            Ok(()) => return Ok(target_gen),
            Err(Error::Conflict(_)) if attempt + 1 < MAX_RECONCILE_RETRIES => continue,
            Err(error) => return Err(error),
        }
    }
    Err(Error::ResourceExhausted(
        "authority counter reconciliation contention".into(),
    ))
}

pub(super) fn reconcile_limits(
    store: &AuthTable,
    limits: &AuthSessionLimits,
) -> Result<PolicyGenerations> {
    let all_pks: Vec<String> = Kind::ALL.into_iter().flat_map(all_stripe_pks).collect();
    let initial = store.load_counter_stripes(&all_pks)?;
    if initial.len() != all_pks.len() {
        return Err(Error::Corruption(
            "incompatible or incomplete auth counter stripe layout; fresh auth state is required"
                .into(),
        ));
    }

    let mut gens = PolicyGenerations::initial();
    for kind in Kind::ALL {
        let stripes = extract_kind_stripes(&initial, kind)?;
        let generation = reconcile_kind(store, kind, kind.limit(limits), Some(stripes))?;
        gens.set(kind, generation);
    }
    Ok(gens)
}

/// Read-only policy loader for stateless gateways (`Authority::open_readonly`).
///
/// Never mutates `_gamja.auth.sessions`; reads the durable `(limit, generation)` established
/// by the credential authority so legitimate STS/credential admissions succeed while stale
/// instances remain fenced off if the credential authority later transitions quotas.
pub(super) fn load_readonly_policy(
    store: &AuthTable,
    mut effective_limits: AuthSessionLimits,
) -> Result<(PolicyGenerations, AuthSessionLimits)> {
    let all_pks: Vec<String> = Kind::ALL.into_iter().flat_map(all_stripe_pks).collect();
    let initial = store.load_counter_stripes(&all_pks)?;
    if initial.len() != all_pks.len() {
        return Err(Error::Corruption(
            "incompatible or incomplete auth counter stripe layout; fresh auth state is required"
                .into(),
        ));
    }

    let mut gens = PolicyGenerations::initial();
    for kind in Kind::ALL {
        let stripes = extract_kind_stripes(&initial, kind)?;
        let (_, policy) = load_consistent_policy(store, kind, Some(stripes))?;
        gens.set(kind, policy.generation);
        match kind {
            Kind::Session => effective_limits.max_sessions = policy.limit,
            Kind::Credential => effective_limits.max_credentials = policy.limit,
            Kind::DavCredential => {}
            Kind::Flow => effective_limits.max_flows = policy.limit,
        }
    }
    Ok((gens, effective_limits))
}
