//! Bounded 16-shard short-TTL cache for verified STS signing sessions.

use super::{DEFAULT_ACCOUNT_ID, assume};
use crate::{identity::Identity, policy::Policy};
use model::{CachePadded, RwLockExt};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Default TTL for cached verified STS signing sessions.
const STS_SESSION_CACHE_TTL: Duration = Duration::from_secs(5);
const STS_SESSION_CACHE_SHARDS: usize = 16;
const MIN_STS_SHARD_CAPACITY: usize = 4;
const MIN_STS_SESSION_CACHE_CAPACITY: usize = 64;
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const MAX_STS_SESSION_CACHE_CAPACITY: usize = 4096;

fn sts_shard_index(access: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in access.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    ((hash ^ (hash >> 16)) as usize) & (STS_SESSION_CACHE_SHARDS - 1)
}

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
    pub(crate) identity: Option<Arc<Identity>>,
    pub(crate) chain_depth: u8,
    pub(crate) role_arn: String,
    pub(crate) account_id: String,
    pub(crate) user_id: String,
    pub(crate) session_name: Option<String>,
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
            identity: Some(Arc::new(input.identity)),
            chain_depth: 0,
            role_arn: input.role_arn,
            account_id,
            user_id,
            session_name: None,
            cached_at: Instant::now(),
        }
    }
}

struct StsCacheEntry {
    session: Arc<CachedSigningSession>,
    seq: u64,
}

struct StsCacheShard {
    entries: HashMap<String, StsCacheEntry>,
    order: VecDeque<(String, u64)>,
    next_seq: u64,
    capacity: usize,
}

impl StsCacheShard {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_seq: 0,
            capacity,
        }
    }

    fn insert(&mut self, access: &str, session: Arc<CachedSigningSession>, ttl: Duration) {
        if !self.entries.contains_key(access) && self.entries.len() >= self.capacity {
            self.entries
                .retain(|_, entry| entry.session.cached_at.elapsed() < ttl);
        }
        while !self.entries.contains_key(access) && self.entries.len() >= self.capacity {
            let Some((old_key, old_seq)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&old_key)
                .is_some_and(|entry| entry.seq == old_seq)
            {
                self.entries.remove(&old_key);
            }
        }
        if self.order.len() > self.capacity.saturating_mul(2) {
            self.order
                .retain(|(k, seq)| self.entries.get(k).is_some_and(|entry| entry.seq == *seq));
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries
            .insert(access.to_owned(), StsCacheEntry { session, seq });
        self.order.push_back((access.to_owned(), seq));
    }

    fn remove(&mut self, access: &str) {
        self.entries.remove(access);
        if self.entries.is_empty() {
            self.order.clear();
        }
    }

    fn retain_other_roles(&mut self, role_arn: &str) {
        self.entries
            .retain(|_, entry| entry.session.role_arn != role_arn);
        if self.entries.is_empty() {
            self.order.clear();
        }
    }
}

/// Bounded 16-shard short-TTL cache of verified STS credentials and pre-compiled policies.
pub(crate) struct StsSessionCache {
    ttl_ms: AtomicU64,
    epoch: AtomicU64,
    shards: [CachePadded<RwLock<StsCacheShard>>; STS_SESSION_CACHE_SHARDS],
}

impl StsSessionCache {
    pub(crate) fn new(max_credentials: u64) -> Self {
        let total_capacity = (max_credentials as usize).clamp(
            MIN_STS_SESSION_CACHE_CAPACITY,
            MAX_STS_SESSION_CACHE_CAPACITY,
        );
        let base = total_capacity / STS_SESSION_CACHE_SHARDS;
        let rem = total_capacity % STS_SESSION_CACHE_SHARDS;
        Self {
            ttl_ms: AtomicU64::new(STS_SESSION_CACHE_TTL.as_millis() as u64),
            epoch: AtomicU64::new(0),
            shards: std::array::from_fn(|idx| {
                let shard_cap = (base + usize::from(idx < rem)).max(MIN_STS_SHARD_CAPACITY);
                CachePadded::new(RwLock::new(StsCacheShard::new(shard_cap)))
            }),
        }
    }

    fn shard(&self, access: &str) -> &CachePadded<RwLock<StsCacheShard>> {
        &self.shards[sts_shard_index(access)]
    }

    fn ttl(&self) -> Duration {
        Duration::from_millis(self.ttl_ms.load(Ordering::Acquire))
    }

    #[cfg(test)]
    pub(crate) fn set_ttl(&self, ttl: Duration) {
        self.ttl_ms
            .store(ttl.as_millis().max(1) as u64, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.read_or_recover().entries.len())
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.read_or_recover().capacity)
            .sum()
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub(crate) fn get(&self, access: &str) -> Option<Arc<CachedSigningSession>> {
        let ttl = self.ttl();
        let shard_lock = self.shard(access);
        let expired = {
            let shard = shard_lock.read_or_recover();
            match shard.entries.get(access) {
                Some(entry) if entry.session.cached_at.elapsed() < ttl => {
                    return Some(Arc::clone(&entry.session));
                }
                Some(_) => true,
                None => false,
            }
        };
        if expired {
            let mut shard = shard_lock.write_or_recover();
            if let Some(entry) = shard.entries.get(access)
                && entry.session.cached_at.elapsed() >= ttl
            {
                shard.remove(access);
            }
        }
        None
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
        let ttl = self.ttl();
        let mut shard = self.shard(access).write_or_recover();
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        shard.insert(access, session, ttl);
    }

    pub(crate) fn invalidate_access(&self, access: &str) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.shard(access).write_or_recover().remove(access);
    }

    pub(crate) fn invalidate_role(&self, role_arn: &str) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        for shard in &self.shards {
            shard.write_or_recover().retain_other_roles(role_arn);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharded_sts_cache_concurrent_hits_invalidation_epoch_and_padding() {
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<StsCacheShard>>>(),
            model::CACHE_LINE_ALIGN
        );
        let min = StsSessionCache::new(1);
        assert_eq!(min.capacity(), MIN_STS_SESSION_CACHE_CAPACITY);
        assert!(
            min.shards
                .iter()
                .all(|s| s.read_or_recover().capacity >= MIN_STS_SHARD_CAPACITY)
        );

        let pol = Arc::new(Policy::parse(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#).unwrap());
        let mk = |ak: &str, role: &str| {
            Arc::new(CachedSigningSession {
                secret_key: format!("s-{ak}"),
                session_token: Some(format!("t-{ak}")),
                expires_at: None,
                principal: format!("p:{ak}"),
                policy: Arc::clone(&pol),
                session_policy: None,
                identity: None,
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
        let (mut ka, mut kb, mut hits) =
            (Vec::new(), Vec::new(), [false; STS_SESSION_CACHE_SHARDS]);
        for i in 0..32u8 {
            let ak = format!("GJAS{i:032X}");
            hits[sts_shard_index(&ak)] = true;
            let role = if i % 2 == 0 { role_a } else { role_b };
            cache.insert_if_epoch(&ak, mk(&ak, role), cache.epoch());
            if i % 2 == 0 {
                ka.push(ak);
            } else {
                kb.push(ak);
            }
        }
        assert!(hits.iter().filter(|&&h| h).count() >= 8 && cache.len() == 32);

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

        for i in 0..250u16 {
            let ak = format!("GJSA{i:032X}");
            cache.insert_if_epoch(&ak, mk(&ak, role_b), cache.epoch());
        }
        assert!(cache.len() <= cache.capacity());
    }
}
