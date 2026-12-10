use crate::{
    AuthSessionLimits, Authority,
    table_store::{
        AuthRecordMutation, AuthTable, CounterStripeState, CounterStripeUpdate, RecordCondition,
    },
};
use model::{ChunkId, Error, Result};
use serde::{Serialize, de::DeserializeOwned};

pub(crate) const PREFIX: &str = "auth/v1/";
pub(crate) const MASTER: &str = "auth/v1/master";
pub(crate) const MAX_RECORD: usize = 60 * 1024;
pub(crate) const COUNTER_STRIPES: usize = 16;
const MAX_COUNTER_RETRIES: usize = 16;
const MAX_RECONCILE_RETRIES: usize = 16;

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

fn extract_kind_stripes(
    map: &std::collections::BTreeMap<String, CounterStripeState>,
    kind: Kind,
) -> Result<[CounterStripeState; COUNTER_STRIPES]> {
    let mut out = [CounterStripeState {
        count: 0,
        limit: 0,
        draining: false,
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

fn load_kind_stripes(
    store: &AuthTable,
    kind: Kind,
) -> Result<[CounterStripeState; COUNTER_STRIPES]> {
    let pks = all_stripe_pks(kind);
    let map = store.load_counter_stripes(&pks)?;
    extract_kind_stripes(&map, kind)
}

fn sum_stripes(stripes: &[CounterStripeState; COUNTER_STRIPES]) -> Result<u64> {
    stripes.iter().try_fold(0u64, |acc, stripe| {
        acc.checked_add(stripe.count)
            .ok_or_else(|| Error::Corruption("authority count overflow".into()))
    })
}

fn is_valid_for_limit(
    stripes: &[CounterStripeState; COUNTER_STRIPES],
    limit: u64,
    total: u64,
) -> bool {
    let active = active_stripes(limit);
    if total <= limit {
        stripes.iter().all(|s| s.limit == limit && !s.draining)
            && (0..active).all(|s| stripes[s].count <= stripe_cap(limit, active, s))
            && (active..COUNTER_STRIPES).all(|s| stripes[s].count == 0)
    } else {
        stripes.iter().all(|s| s.limit == limit && s.draining)
    }
}

fn plan_reconcile(
    kind: Kind,
    stripes: &[CounterStripeState; COUNTER_STRIPES],
    limit: u64,
) -> Result<Vec<CounterStripeUpdate>> {
    let total = sum_stripes(stripes)?;
    if is_valid_for_limit(stripes, limit, total) {
        return Ok(Vec::new());
    }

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
        }
    } else {
        // Aggregate exceeds new limit: keep exact per-stripe counts and mark ALL stripes
        // draining so fast-path creates remain fail-closed until total drains below `limit`.
        for slot in &mut target {
            slot.limit = limit;
            slot.draining = true;
        }
    }

    // Verify exact observed `(cnt, lim, draining)` across ALL 16 stripes in one atomic tx
    // so concurrent creates, deletes, or overlapping startups cannot slip past this snapshot.
    Ok((0..COUNTER_STRIPES)
        .map(|s| CounterStripeUpdate::reconcile(stripe_pk(kind, s), stripes[s], target[s]))
        .collect())
}

fn reconcile_kind(
    store: &AuthTable,
    kind: Kind,
    limit: u64,
    mut initial: Option<[CounterStripeState; COUNTER_STRIPES]>,
) -> Result<()> {
    for attempt in 0..MAX_RECONCILE_RETRIES {
        let stripes = match initial.take() {
            Some(arr) => arr,
            None => load_kind_stripes(store, kind)?,
        };
        let updates = plan_reconcile(kind, &stripes, limit)?;
        if updates.is_empty() {
            return Ok(());
        }
        match store.apply_with_counters(&updates, &[]) {
            Ok(()) => return Ok(()),
            Err(Error::Conflict(_)) if attempt + 1 < MAX_RECONCILE_RETRIES => continue,
            Err(error) => return Err(error),
        }
    }
    Err(Error::ResourceExhausted(
        "authority counter reconciliation contention".into(),
    ))
}

fn reconcile_limits(store: &AuthTable, limits: &AuthSessionLimits) -> Result<()> {
    let all_pks: Vec<String> = Kind::ALL.into_iter().flat_map(all_stripe_pks).collect();
    let initial = store.load_counter_stripes(&all_pks)?;
    if initial.len() != all_pks.len() {
        return Err(Error::Corruption(
            "incompatible or incomplete auth counter stripe layout; fresh auth state is required"
                .into(),
        ));
    }

    for kind in Kind::ALL {
        let stripes = extract_kind_stripes(&initial, kind)?;
        reconcile_kind(store, kind, kind.limit(limits), Some(stripes))?;
    }
    Ok(())
}

/// Credential-authority boot: atomically create the master secret and all striped counter rows
/// on first start, or verify the current layout and reconcile quota limits across restarts/failovers.
pub(crate) async fn initialize(store: AuthTable, limits: AuthSessionLimits) -> Result<[u8; 32]> {
    tokio::task::spawn_blocking(move || {
        let all_pks: Vec<String> = Kind::ALL.into_iter().flat_map(all_stripe_pks).collect();
        if store.load(MASTER)?.is_none() {
            if !store.list(PREFIX, None, 1)?.keys.is_empty() && store.load(MASTER)?.is_none() {
                return Err(Error::Corruption(
                    "authority master key missing from existing state".into(),
                ));
            }
            if !store.load_counter_stripes(&all_pks)?.is_empty() && store.load(MASTER)?.is_none() {
                return Err(Error::Corruption(
                    "authority counter stripes present without master key".into(),
                ));
            }
            let mut key = [0; 32];
            getrandom::fill(&mut key).map_err(Error::backend)?;
            let mut record = model::binary::Magic::AuthMasterKey.as_bytes().to_vec();
            record.extend_from_slice(&key);
            let mut init_stripes = Vec::with_capacity(Kind::ALL.len() * COUNTER_STRIPES);
            for kind in Kind::ALL {
                let limit = kind.limit(&limits);
                for stripe in 0..COUNTER_STRIPES {
                    init_stripes.push(CounterStripeUpdate::init(stripe_pk(kind, stripe), limit));
                }
            }
            let changes = [AuthRecordMutation::put(
                MASTER,
                RecordCondition::Missing,
                record,
            )];
            match store.apply_with_counters(&init_stripes, &changes) {
                Ok(()) => return Ok(key),
                Err(Error::Conflict(_)) => {}
                Err(error) => return Err(error),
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

    async fn load_stripes(&self, kind: Kind) -> Result<[CounterStripeState; COUNTER_STRIPES]> {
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

    async fn reconcile_kind_once(
        &self,
        kind: Kind,
        stripes: [CounterStripeState; COUNTER_STRIPES],
        limit: u64,
    ) -> Result<()> {
        let updates = plan_reconcile(kind, &stripes, limit)?;
        if updates.is_empty() {
            return Ok(());
        }
        self.apply_with_counters(updates, Vec::new()).await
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
        // Enforces `cnt <= fast_cap - 1 AND lim = limit AND draining = 0`.
        let fast_cap = stripe_cap(limit, active, preferred);
        match self
            .apply_with_counters(
                vec![CounterStripeUpdate::increment(
                    stripe_pk(kind, preferred),
                    fast_cap - 1,
                    limit,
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

        // Slow/contention/drain-exit path: read all stripes for `kind` in one consistent BatchGet,
        // enforce exact total capacity, prune expired records once if full, atomically exit
        // draining state once total < limit, and charge a free stripe.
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
            if !is_valid_for_limit(&stripes, limit, total) {
                match self.reconcile_kind_once(kind, stripes, limit).await {
                    Ok(()) | Err(Error::Conflict(_)) => continue,
                    Err(error) => return Err(error),
                }
            }
            let Some(chosen) = (0..active)
                .map(|offset| (preferred + 1 + attempt + offset) % active)
                .find(|&s| stripes[s].count < stripe_cap(limit, active, s))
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
                        limit,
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
                .find(|&s| stripes[s].count > 0)
                .or_else(|| {
                    (0..active)
                        .map(|offset| (preferred + 1 + attempt + offset) % active)
                        .find(|&s| stripes[s].count > 0)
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
