//! Bounded 16-shard short-TTL cache for verified STS signing sessions,
//! backed by [`model::cache::ShardedCache`].

use super::{DEFAULT_ACCOUNT_ID, assume};
use crate::{identity::Identity, policy::Policy};
use arc_swap::ArcSwap;
use model::cache::ShardedCache;
#[cfg(test)]
use model::time::Clock;
use parking_lot::RwLock;
#[cfg(test)]
use std::time::Instant;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

/// Default TTL for cached verified STS signing sessions.
const STS_SESSION_CACHE_TTL: Duration = Duration::from_secs(5);
const MIN_STS_SESSION_CACHE_CAPACITY: usize = 64;
pub(super) const MAX_STS_SESSION_CACHE_CAPACITY: usize = 4096;

pub(crate) struct CachedServiceAccountInput {
    pub(crate) access_key: String,
    pub(crate) secret_key: String,
    pub(crate) expires_at: Option<u64>,
    pub(crate) principal: String,
    pub(crate) role_arn: String,
    pub(crate) identity: Identity,
    pub(crate) policy: Arc<Policy>,
    pub(crate) session_policy: Option<Arc<Policy>>,
}

pub(crate) struct CachedSigningSession {
    pub(crate) secret_key: String,
    pub(crate) session_token: Option<String>,
    pub(crate) expires_at: Option<u64>,
    pub(crate) principal: String,
    pub(crate) policy: Arc<Policy>,
    pub(crate) session_policy: Option<Arc<Policy>>,
    pub(crate) session_policy_json: Option<String>,
    pub(crate) identity: Option<Arc<Identity>>,
    pub(crate) authz_principal: Option<contracts::authz::Principal>,
    pub(crate) chain_depth: u8,
    pub(crate) role_arn: String,
    pub(crate) account_id: String,
    pub(crate) user_id: String,
    pub(crate) session_name: Option<String>,
    #[cfg(test)]
    pub(crate) cached_at: Instant,
}

impl CachedSigningSession {
    pub(crate) fn from_service_account(input: CachedServiceAccountInput) -> Self {
        let account_id = assume::parse_role_account_and_name(&input.role_arn)
            .0
            .unwrap_or(DEFAULT_ACCOUNT_ID)
            .to_owned();
        let user_id = input.access_key;
        Self {
            secret_key: input.secret_key,
            session_token: None,
            expires_at: input.expires_at,
            principal: input.principal,
            policy: input.policy,
            session_policy: input.session_policy,
            session_policy_json: None,
            identity: Some(Arc::new(input.identity)),
            authz_principal: None,
            chain_depth: 0,
            role_arn: input.role_arn,
            account_id,
            user_id,
            session_name: None,
            #[cfg(test)]
            cached_at: Instant::now(),
        }
    }
}

#[derive(Clone)]
struct CachedSessionEntry {
    session: Arc<CachedSigningSession>,
    role_gen: u64,
}

/// Bounded 16-shard short-TTL cache of verified STS credentials and pre-compiled policies.
pub(crate) struct StsSessionCache {
    cache: ShardedCache<String, CachedSessionEntry>,
    epoch: AtomicU64,
    /// Per-role invalidation generations read lock-free on the hot `get` path.
    role_epochs: ArcSwap<HashMap<String, u64>>,
    /// Coordinates concurrent `insert_if_epoch` (shared read) against invalidations (exclusive write)
    /// so stale loads cannot land after an invalidation completes; never touched on `get`.
    invalidation_gate: RwLock<()>,
    #[cfg(test)]
    ttl_override_ms: AtomicU64,
}

impl StsSessionCache {
    pub(crate) fn new(max_credentials: u64) -> Self {
        let total_capacity = (max_credentials as usize).clamp(
            MIN_STS_SESSION_CACHE_CAPACITY,
            MAX_STS_SESSION_CACHE_CAPACITY,
        );
        Self {
            cache: ShardedCache::with_ttl(total_capacity, STS_SESSION_CACHE_TTL),
            epoch: AtomicU64::new(0),
            role_epochs: ArcSwap::from_pointee(HashMap::new()),
            invalidation_gate: RwLock::new(()),
            #[cfg(test)]
            ttl_override_ms: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    fn with_ttl_and_clock(max_credentials: u64, ttl: Duration, clock: Arc<dyn Clock>) -> Self {
        let total_capacity = (max_credentials as usize).clamp(
            MIN_STS_SESSION_CACHE_CAPACITY,
            MAX_STS_SESSION_CACHE_CAPACITY,
        );
        Self {
            cache: ShardedCache::with_ttl_and_clock(total_capacity, ttl, clock),
            epoch: AtomicU64::new(0),
            role_epochs: ArcSwap::from_pointee(HashMap::new()),
            invalidation_gate: RwLock::new(()),
            ttl_override_ms: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_ttl(&self, ttl: Duration) {
        self.ttl_override_ms
            .store(ttl.as_millis().max(1) as u64, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.cache.len()
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.cache.capacity()
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub(crate) fn get(&self, access: &str) -> Option<Arc<CachedSigningSession>> {
        let entry = self.cache.get(access)?;
        let role_epochs = self.role_epochs.load();
        if !role_epochs.is_empty()
            && role_epochs
                .get(&entry.session.role_arn)
                .copied()
                .unwrap_or(0)
                != entry.role_gen
        {
            self.cache.remove(access);
            return None;
        }
        #[cfg(test)]
        {
            let override_ms = self.ttl_override_ms.load(Ordering::Acquire);
            if override_ms > 0
                && entry.session.cached_at.elapsed() >= Duration::from_millis(override_ms)
            {
                self.cache.remove(access);
                return None;
            }
        }
        Some(entry.session)
    }

    pub(crate) fn insert_if_epoch(
        &self,
        access: &str,
        session: Arc<CachedSigningSession>,
        expected_epoch: u64,
    ) {
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        let _gate = self.invalidation_gate.read();
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        let role_gen = self
            .role_epochs
            .load()
            .get(&session.role_arn)
            .copied()
            .unwrap_or(0);
        self.cache
            .insert(access.to_owned(), CachedSessionEntry { session, role_gen });
    }

    pub(crate) fn invalidate_access(&self, access: &str) {
        let _gate = self.invalidation_gate.write();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.cache.remove(access);
    }

    pub(crate) fn invalidate_role(&self, role_arn: &str) {
        let _gate = self.invalidation_gate.write();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let current = self.role_epochs.load();
        if current.len() >= MAX_STS_SESSION_CACHE_CAPACITY && !current.contains_key(role_arn) {
            self.cache.clear();
            self.role_epochs.store(Arc::new(HashMap::new()));
            return;
        }
        let mut next = (**current).clone();
        let role_gen = next.entry(role_arn.to_owned()).or_insert(0);
        *role_gen = role_gen.wrapping_add(1);
        self.role_epochs.store(Arc::new(next));
    }

    pub(crate) fn invalidate_all(&self) {
        let _gate = self.invalidation_gate.write();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.cache.clear();
        self.role_epochs.store(Arc::new(HashMap::new()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::cache::DEFAULT_SHARDS;

    struct AtomicClock(AtomicU64);

    impl AtomicClock {
        fn new(ms: u64) -> Arc<Self> {
            Arc::new(Self(AtomicU64::new(ms)))
        }

        fn advance(&self, delta_ms: u64) {
            self.0.fetch_add(delta_ms, Ordering::AcqRel);
        }
    }

    impl Clock for AtomicClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Acquire)
        }
    }

    #[test]
    fn sharded_sts_cache_concurrent_hits_invalidation_epoch_and_ttl() {
        let min = StsSessionCache::new(1);
        assert_eq!(min.capacity(), MIN_STS_SESSION_CACHE_CAPACITY);
        assert_eq!(min.cache.shard_count(), DEFAULT_SHARDS);

        let pol = Arc::new(Policy::parse(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#).unwrap());
        let mk = |ak: &str, role: &str| {
            Arc::new(CachedSigningSession {
                secret_key: format!("s-{ak}"),
                session_token: Some(format!("t-{ak}")),
                expires_at: None,
                principal: format!("p:{ak}"),
                policy: Arc::clone(&pol),
                session_policy: None,
                session_policy_json: None,
                identity: None,
                authz_principal: None,
                chain_depth: 0,
                role_arn: role.into(),
                account_id: DEFAULT_ACCOUNT_ID.into(),
                user_id: ak.into(),
                session_name: None,
                cached_at: Instant::now(),
            })
        };

        let cache = Arc::new(StsSessionCache::new(100));
        let (role_a, role_b) = (
            "arn:aws:iam::123456789012:role/a",
            "arn:aws:iam::123456789012:role/b",
        );
        let (mut ka, mut kb) = (Vec::new(), Vec::new());
        for i in 0..32u8 {
            let ak = format!("GJAS{i:032X}");
            let role = if i % 2 == 0 { role_a } else { role_b };
            cache.insert_if_epoch(&ak, mk(&ak, role), cache.epoch());
            if i % 2 == 0 {
                ka.push(ak);
            } else {
                kb.push(ak);
            }
        }
        let active_shards = (0..cache.cache.shard_count())
            .filter(|&idx| cache.cache.shard_len(idx).unwrap_or(0) > 0)
            .count();
        assert!(active_shards >= 8 && cache.len() == 32);

        std::thread::scope(|s| {
            for t in 0..4 {
                let (c, a, b) = (&cache, &ka, &kb);
                s.spawn(move || {
                    for iter in 0..64 {
                        let ak = if (t + iter) % 2 == 0 {
                            &a[iter % a.len()]
                        } else {
                            &b[iter % b.len()]
                        };
                        assert_eq!(c.get(ak).unwrap().user_id, *ak);
                    }
                });
            }
        });

        let stale = cache.epoch();
        cache.invalidate_access(&ka[0]);
        cache.insert_if_epoch(&ka[0], mk(&ka[0], role_a), stale);
        assert!(cache.get(&ka[0]).is_none() && cache.len() == 31);

        cache.invalidate_role(role_a);
        assert!(
            ka.iter().all(|k| cache.get(k).is_none()) && kb.iter().all(|k| cache.get(k).is_some())
        );

        // Re-inserting under role_a after role invalidation succeeds with the new generation.
        cache.insert_if_epoch(&ka[0], mk(&ka[0], role_a), cache.epoch());
        assert!(cache.get(&ka[0]).is_some());

        for i in 0..250u16 {
            let ak = format!("GJSA{i:032X}");
            cache.insert_if_epoch(&ak, mk(&ak, role_b), cache.epoch());
        }
        assert!(cache.len() <= cache.capacity());

        // Deterministic TTL expiration backed by ShardedCache::with_ttl_and_clock.
        let clock = AtomicClock::new(10_000);
        let ttl_cache =
            StsSessionCache::with_ttl_and_clock(64, Duration::from_millis(500), clock.clone());
        let ak = "GJAS000000000000000000000000000000FF";
        ttl_cache.insert_if_epoch(ak, mk(ak, role_a), ttl_cache.epoch());
        assert!(ttl_cache.get(ak).is_some());
        clock.advance(499);
        assert!(ttl_cache.get(ak).is_some());
        clock.advance(1);
        assert!(ttl_cache.get(ak).is_none());
    }
}
