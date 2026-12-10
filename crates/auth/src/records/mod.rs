use crate::{
    AuthSessionLimits, Authority,
    table_store::{AuthRecordMutation, AuthTable, CounterStripeUpdate, RecordCondition},
};
use model::{ChunkId, Error, Result};
use serde::{Serialize, de::DeserializeOwned};

pub(crate) const PREFIX: &str = "auth/v1/";
pub(crate) const MASTER: &str = "auth/v1/master";
pub(crate) const MAX_RECORD: usize = 60 * 1024;
pub(crate) const COUNTER_STRIPES: usize = 16;
const MAX_COUNTER_RETRIES: usize = 12;
const MAX_RECONCILE_RETRIES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Session,
    Credential,
    DavCredential,
    Flow,
}

impl Kind {
    pub(crate) const ALL: [Self; 4] = [
        Self::Session,
        Self::Credential,
        Self::DavCredential,
        Self::Flow,
    ];

    pub(crate) fn ttl_prefix(self) -> Option<&'static str> {
        Some(self.stripe_tag())
    }

    pub(crate) fn stripe_tag(self) -> &'static str {
        match self {
            Kind::Session => "session",
            Kind::Flow => "flow",
            Kind::Credential => "credential",
            Kind::DavCredential => "davcredential",
        }
    }

    pub(crate) fn limit(self, limits: &AuthSessionLimits) -> u64 {
        match self {
            Kind::Session => limits.max_sessions,
            Kind::Credential | Kind::DavCredential => limits.max_credentials,
            Kind::Flow => limits.max_flows,
        }
    }
}

pub(crate) fn stripe_pk(kind: Kind, stripe: usize) -> String {
    format!("cnt:{}:{stripe:02}", kind.stripe_tag())
}

fn active_stripes(limit: u64) -> usize {
    if limit == 0 {
        return 0;
    }
    usize::try_from(limit)
        .unwrap_or(COUNTER_STRIPES)
        .clamp(1, COUNTER_STRIPES)
}

fn stripe_cap(limit: u64, active: usize, stripe: usize) -> u64 {
    if stripe >= active || active == 0 {
        return 0;
    }
    let active_u64 = active as u64;
    let base = limit / active_u64;
    let rem = limit % active_u64;
    base + u64::from((stripe as u64) < rem)
}

fn stripe_for_key(kind: Kind, key: &str, active: usize) -> usize {
    if active <= 1 {
        return 0;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in kind.stripe_tag().bytes().chain(*b":").chain(key.bytes()) {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
    ((hash ^ (hash >> 32)) as usize) % active
}

fn all_stripe_pks(kind: Kind) -> Vec<String> {
    (0..COUNTER_STRIPES)
        .map(|stripe| stripe_pk(kind, stripe))
        .collect()
}

fn load_kind_stripes(store: &AuthTable, kind: Kind) -> Result<[u64; COUNTER_STRIPES]> {
    let pks = all_stripe_pks(kind);
    let map = store.load_counter_stripes(&pks)?;
    let mut out = [0u64; COUNTER_STRIPES];
    for (idx, pk) in pks.iter().enumerate() {
        out[idx] = map.get(pk).copied().unwrap_or(0);
    }
    Ok(out)
}

fn sum_stripes(stripes: &[u64; COUNTER_STRIPES]) -> Result<u64> {
    stripes.iter().try_fold(0u64, |acc, &value| {
        acc.checked_add(value)
            .ok_or_else(|| Error::Corruption("authority count overflow".into()))
    })
}

fn plan_rebalance(
    kind: Kind,
    stripes: &[u64; COUNTER_STRIPES],
    limit: u64,
) -> Result<Vec<CounterStripeUpdate>> {
    let total = sum_stripes(stripes)?;
    let active = active_stripes(limit);
    if total == 0 || active == 0 {
        return Ok(Vec::new());
    }

    let valid = if total <= limit {
        (0..active).all(|s| stripes[s] <= stripe_cap(limit, active, s))
            && (active..COUNTER_STRIPES).all(|s| stripes[s] == 0)
    } else {
        (0..active).all(|s| stripes[s] >= stripe_cap(limit, active, s))
    };
    if valid {
        return Ok(Vec::new());
    }

    let mut target = *stripes;
    if total <= limit {
        let mut excess = 0u64;
        for slot in &mut target[active..] {
            excess = excess.saturating_add(*slot);
            *slot = 0;
        }
        for (s, slot) in target.iter_mut().enumerate().take(active) {
            let cap = stripe_cap(limit, active, s);
            if *slot > cap {
                excess = excess.saturating_add(*slot - cap);
                *slot = cap;
            }
        }
        for (s, slot) in target.iter_mut().enumerate().take(active) {
            if excess == 0 {
                break;
            }
            let cap = stripe_cap(limit, active, s);
            let room = cap.saturating_sub(*slot);
            let take = room.min(excess);
            *slot += take;
            excess -= take;
        }
    } else {
        let mut needed = 0u64;
        for (s, slot) in target.iter_mut().enumerate().take(active) {
            let cap = stripe_cap(limit, active, s);
            if *slot < cap {
                needed = needed.saturating_add(cap - *slot);
                *slot = cap;
            }
        }
        for slot in &mut target[active..] {
            if needed == 0 {
                break;
            }
            let take = (*slot).min(needed);
            *slot -= take;
            needed -= take;
        }
        for (s, slot) in target.iter_mut().enumerate().take(active) {
            if needed == 0 {
                break;
            }
            let cap = stripe_cap(limit, active, s);
            let surplus = slot.saturating_sub(cap);
            let take = surplus.min(needed);
            *slot -= take;
            needed -= take;
        }
    }

    let mut updates = Vec::new();
    for s in 0..COUNTER_STRIPES {
        if target[s] < stripes[s] {
            let dec = i64::try_from(stripes[s] - target[s])
                .map_err(|_| Error::Corruption("authority count overflow".into()))?;
            updates.push(CounterStripeUpdate::adjust(stripe_pk(kind, s), -dec, None));
        } else if target[s] > stripes[s] {
            let inc = target[s] - stripes[s];
            let inc_i64 = i64::try_from(inc)
                .map_err(|_| Error::Corruption("authority count overflow".into()))?;
            let max_pre = (total <= limit).then(|| stripe_cap(limit, active, s) - inc);
            updates.push(CounterStripeUpdate::adjust(
                stripe_pk(kind, s),
                inc_i64,
                max_pre,
            ));
        }
    }
    Ok(updates)
}

fn reconcile_limits(store: &AuthTable, limits: &AuthSessionLimits) -> Result<()> {
    let all_pks: Vec<String> = Kind::ALL.into_iter().flat_map(all_stripe_pks).collect();
    let initial = store.load_counter_stripes(&all_pks)?;
    if initial.is_empty() {
        return Ok(());
    }

    for kind in Kind::ALL {
        let limit = kind.limit(limits);
        for attempt in 0..MAX_RECONCILE_RETRIES {
            let stripes = if attempt == 0 {
                let mut arr = [0u64; COUNTER_STRIPES];
                for (s, slot) in arr.iter_mut().enumerate() {
                    *slot = initial.get(&stripe_pk(kind, s)).copied().unwrap_or(0);
                }
                arr
            } else {
                load_kind_stripes(store, kind)?
            };
            let updates = plan_rebalance(kind, &stripes, limit)?;
            if updates.is_empty() {
                break;
            }
            match store.apply_with_counters(&updates, &[]) {
                Ok(()) => break,
                Err(Error::Conflict(_)) if attempt + 1 < MAX_RECONCILE_RETRIES => continue,
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

/// Credential-authority boot: create the master secret on first start, reconcile striped
/// counter limits across restarts/failovers, then load the master key.
pub(crate) async fn initialize(store: AuthTable, limits: AuthSessionLimits) -> Result<[u8; 32]> {
    tokio::task::spawn_blocking(move || {
        if store.load(MASTER)?.is_none() {
            if !store.list(PREFIX, None, 1)?.keys.is_empty() && store.load(MASTER)?.is_none() {
                return Err(Error::Corruption(
                    "authority master key missing from existing state".into(),
                ));
            }
            let mut key = [0; 32];
            getrandom::fill(&mut key).map_err(Error::backend)?;
            let mut record = model::binary::Magic::AuthMasterKey.as_bytes().to_vec();
            record.extend_from_slice(&key);
            let changes = [AuthRecordMutation::put(
                MASTER,
                RecordCondition::Missing,
                record,
            )];
            if let Err(error) = store.apply(&changes)
                && !matches!(error, Error::Conflict(_))
            {
                return Err(error);
            }
        }
        let master = read_master(&store)?
            .ok_or_else(|| Error::Corruption("authority master key unavailable".into()))?;
        reconcile_limits(&store, &limits)?;
        Ok(master)
    })
    .await
    .map_err(|_| Error::ResourceExhausted("authority initialization worker failed".into()))?
}

/// Stateless-verifier boot: load the master secret without ever writing `_gamja.auth.sessions`.
/// Fails closed (retryable) until the credential authority (id-vault/console) has initialized it.
pub(crate) async fn load_master(store: AuthTable) -> Result<[u8; 32]> {
    tokio::task::spawn_blocking(move || {
        read_master(&store)?.ok_or_else(|| {
            Error::ResourceExhausted(
                "auth state not initialized yet; waiting for the credential authority".into(),
            )
        })
    })
    .await
    .map_err(|_| Error::ResourceExhausted("authority load worker failed".into()))?
}

fn read_master(store: &AuthTable) -> Result<Option<[u8; 32]>> {
    let Some(record) = store.load(MASTER)? else {
        return Ok(None);
    };
    if record.len() != 40 || &record[..8] != model::binary::Magic::AuthMasterKey.as_bytes() {
        return Err(Error::Corruption("unknown authority key format".into()));
    }
    model::binary::read_bytes(&record[8..]).map(Some)
}

pub(crate) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(Error::backend)?;
    if bytes.len() > MAX_RECORD {
        return Err(Error::InvalidArgument(
            "authority record exceeds60KiB".into(),
        ));
    }
    Ok(bytes)
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_RECORD {
        return Err(Error::Corruption("oversized authority record".into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Corruption("invalid authority record".into()))
}

impl Authority {
    pub(crate) async fn json<T: DeserializeOwned>(
        &self,
        key: String,
    ) -> Result<Option<(T, Vec<u8>)>> {
        self.load(key, MAX_RECORD)
            .await?
            .map(|raw| decode(&raw).map(|value| (value, raw)))
            .transpose()
    }

    pub(crate) async fn apply(&self, changes: Vec<AuthRecordMutation>) -> Result<()> {
        self.apply_with_counters(Vec::new(), changes).await
    }

    async fn apply_with_counters(
        &self,
        counters: Vec<CounterStripeUpdate>,
        changes: Vec<AuthRecordMutation>,
    ) -> Result<()> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.apply_with_counters(&counters, &changes)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))?
    }

    async fn load_stripes(&self, kind: Kind) -> Result<[u64; COUNTER_STRIPES]> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            load_kind_stripes(&store, kind)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))?
    }

    pub(crate) async fn create_counted<T: Serialize>(
        &self,
        kind: Kind,
        key: String,
        value: &T,
        limit: u64,
    ) -> Result<()> {
        let bytes = encode(value)?;
        let active = active_stripes(limit);
        if active == 0 {
            return Err(Error::ResourceExhausted(
                "authority record limit reached".into(),
            ));
        }

        let preferred = stripe_for_key(kind, &key, active);
        let mut pruned_expired = false;

        // Fast path: 0-read single-stripe conditional update within static fair-share bounds.
        let fast_cap = stripe_cap(limit, active, preferred);
        match self
            .apply_with_counters(
                vec![CounterStripeUpdate::increment(
                    stripe_pk(kind, preferred),
                    fast_cap - 1,
                )],
                vec![AuthRecordMutation::put(
                    key.clone(),
                    RecordCondition::Missing,
                    bytes.clone(),
                )],
            )
            .await
        {
            Ok(()) => return Ok(()),
            Err(Error::Conflict(_)) => {
                if self.load(key.clone(), MAX_RECORD).await?.is_some() {
                    return Err(Error::Conflict("authority record already exists".into()));
                }
            }
            Err(error @ Error::OutcomeUnknown(_)) => {
                if self.load(key.clone(), MAX_RECORD).await?.as_deref() == Some(bytes.as_slice()) {
                    return Ok(());
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        }

        // Slow/contention path: read all stripes for `kind` in one consistent BatchGet,
        // enforce exact total capacity, prune expired records once if full, and charge a free stripe.
        for attempt in 0..MAX_COUNTER_RETRIES {
            let stripes = self.load_stripes(kind).await?;
            let total = sum_stripes(&stripes)?;
            if total >= limit {
                if !pruned_expired && kind.ttl_prefix().is_some() {
                    pruned_expired = true;
                    if self.prune_expired_for_kind(kind).await? > 0 {
                        continue;
                    }
                }
                return Err(Error::ResourceExhausted(
                    "authority record limit reached".into(),
                ));
            }
            let Some(chosen) = (0..active)
                .map(|offset| (preferred + 1 + attempt + offset) % active)
                .find(|&s| stripes[s] < stripe_cap(limit, active, s))
            else {
                return Err(Error::ResourceExhausted(
                    "authority record limit reached".into(),
                ));
            };
            let cap = stripe_cap(limit, active, chosen);
            match self
                .apply_with_counters(
                    vec![CounterStripeUpdate::increment(
                        stripe_pk(kind, chosen),
                        cap - 1,
                    )],
                    vec![AuthRecordMutation::put(
                        key.clone(),
                        RecordCondition::Missing,
                        bytes.clone(),
                    )],
                )
                .await
            {
                Ok(()) => return Ok(()),
                Err(Error::Conflict(_)) => {
                    if self.load(key.clone(), MAX_RECORD).await?.is_some() {
                        return Err(Error::Conflict("authority record already exists".into()));
                    }
                }
                Err(error @ Error::OutcomeUnknown(_)) => {
                    if self.load(key.clone(), MAX_RECORD).await?.as_deref()
                        == Some(bytes.as_slice())
                    {
                        return Ok(());
                    }
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "authority counter contention".into(),
        ))
    }

    pub(crate) async fn delete_counted(&self, kind: Kind, key: &str, raw: &[u8]) -> Result<()> {
        let active = active_stripes(kind.limit(&self.config.limits));
        let preferred = stripe_for_key(kind, key, active);
        let rev = ChunkId::from_bytes(raw);

        // Fast path: 0-read single-stripe decrement paired atomically with the record delete.
        match self
            .apply_with_counters(
                vec![CounterStripeUpdate::decrement(stripe_pk(kind, preferred))],
                vec![AuthRecordMutation::delete(
                    key,
                    RecordCondition::Revision(rev),
                )],
            )
            .await
        {
            Ok(()) => return Ok(()),
            Err(Error::Conflict(_)) => match self.load(key.into(), MAX_RECORD).await? {
                None => {
                    return Err(Error::Conflict("authority record already consumed".into()));
                }
                Some(current) if current.as_slice() != raw => {
                    return Err(Error::Conflict("authority record modified".into()));
                }
                Some(_) => {}
            },
            Err(error) => return Err(error),
        }

        // Slow path: find any non-zero stripe across all stripes (draining out-of-range stripes first).
        for attempt in 0..MAX_COUNTER_RETRIES {
            let stripes = self.load_stripes(kind).await?;
            let chosen = (active..COUNTER_STRIPES)
                .find(|&s| stripes[s] > 0)
                .or_else(|| {
                    (0..active)
                        .map(|offset| (preferred + 1 + attempt + offset) % active)
                        .find(|&s| stripes[s] > 0)
                });
            let Some(chosen) = chosen else {
                if self.load(key.into(), MAX_RECORD).await?.is_none() {
                    return Err(Error::Conflict("authority record already consumed".into()));
                }
                return Err(Error::Corruption("authority count underflow".into()));
            };
            match self
                .apply_with_counters(
                    vec![CounterStripeUpdate::decrement(stripe_pk(kind, chosen))],
                    vec![AuthRecordMutation::delete(
                        key,
                        RecordCondition::Revision(rev),
                    )],
                )
                .await
            {
                Ok(()) => return Ok(()),
                Err(Error::Conflict(_)) => match self.load(key.into(), MAX_RECORD).await? {
                    None => {
                        return Err(Error::Conflict("authority record already consumed".into()));
                    }
                    Some(current) if current.as_slice() != raw => {
                        return Err(Error::Conflict("authority record modified".into()));
                    }
                    Some(_) => {}
                },
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "authority delete contention".into(),
        ))
    }

    pub(crate) async fn list(
        &self,
        prefix: &str,
        after: Option<String>,
        limit: usize,
    ) -> Result<crate::table_store::AuthKeyPage> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        let prefix = prefix.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.list(&prefix, after.as_deref(), limit)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority list worker failed".into()))?
    }
}

#[cfg(test)]
mod tests;
