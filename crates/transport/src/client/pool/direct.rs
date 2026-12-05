//! Bounded direct-address mTLS peer client cache (`AgentClient` / `StateClient`).
//!
//! Designed for control-plane callers (such as `gamja-controller`) that target
//! arbitrary peer `SocketAddr`s directly instead of routing through a single
//! primary-leader `AgentPool`. Parses mTLS PEM material once into a flyweight
//! [`pki::tls::ClientTlsConfig`] and caches keep-alive clients in bounded
//! [`model::cache::ClockCache`] tables keyed by endpoint, namespace, and timeout.

use crate::client::{AgentClient, ClientConfig, StateClient};
use arc_swap::ArcSwap;
use model::{Error, Result, cache::ClockCache};
use parking_lot::Mutex;
use pki::tls::ClientTlsConfig;
use std::{net::SocketAddr, sync::Arc, time::Duration};

const DEFAULT_PEER_CACHE_CAPACITY: usize = 256;

/// Loopback-only bearer token applied when [`DirectPeerPool::new_plaintext`] constructs
/// plaintext [`ClientConfig`] instances (non-loopback peers still fail closed in `Connection`).
const PLAINTEXT_LOOPBACK_TOKEN: &str = "gamja-direct-peer-pool-plaintext";

struct TlsGeneration {
    generation: u64,
    config: Option<ClientTlsConfig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct AgentCacheKey {
    addr: SocketAddr,
    timeout_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct StateCacheKey {
    addr: SocketAddr,
    namespace: String,
    timeout_ms: u64,
}

#[derive(Clone)]
struct CachedEntry<C> {
    generation: u64,
    client: C,
}

struct DirectPeerPoolInner {
    tls: ArcSwap<TlsGeneration>,
    reload_lock: Mutex<()>,
    agent_cache: Mutex<ClockCache<AgentCacheKey, CachedEntry<AgentClient>>>,
    state_cache: Mutex<ClockCache<StateCacheKey, CachedEntry<StateClient>>>,
}

/// Thread-safe, bounded direct-peer client cache reusing pre-parsed mTLS config
/// and `Arc`-shared keep-alive [`AgentClient`] / [`StateClient`] connections.
#[derive(Clone)]
pub struct DirectPeerPool {
    inner: Arc<DirectPeerPoolInner>,
}

impl DirectPeerPool {
    /// Construct an mTLS peer pool, parsing PEM material once into a flyweight [`ClientTlsConfig`].
    pub fn new_mtls(ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Result<Self> {
        let config = pki::tls::client(ca_pem, cert_pem, key_pem)?;
        Ok(Self::with_capacity(
            DEFAULT_PEER_CACHE_CAPACITY,
            Some(config),
        ))
    }

    /// Construct a loopback-only plaintext peer pool for local and unit tests.
    pub fn new_plaintext() -> Self {
        Self::with_capacity(DEFAULT_PEER_CACHE_CAPACITY, None)
    }

    fn with_capacity(capacity: usize, config: Option<ClientTlsConfig>) -> Self {
        Self {
            inner: Arc::new(DirectPeerPoolInner {
                tls: ArcSwap::from_pointee(TlsGeneration {
                    generation: 1,
                    config,
                }),
                reload_lock: Mutex::new(()),
                agent_cache: Mutex::new(ClockCache::new(capacity)),
                state_cache: Mutex::new(ClockCache::new(capacity)),
            }),
        }
    }

    /// Monotonic TLS credential generation (starts at `1` and increments on every [`Self::reload_mtls`]).
    pub fn generation(&self) -> u64 {
        self.inner.tls.load().generation
    }

    /// Atomically parse and install updated mTLS credentials, bumping the pool generation
    /// and evicting stale cached clients.
    ///
    /// Fails closed if the supplied PEMs are invalid, leaving the active generation and cache intact.
    pub fn reload_mtls(&self, ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Result<()> {
        let next_config = pki::tls::client(ca_pem, cert_pem, key_pem)?;
        let _guard = self.inner.reload_lock.lock();
        let next_gen = self.inner.tls.load().generation.saturating_add(1);
        self.inner.tls.store(Arc::new(TlsGeneration {
            generation: next_gen,
            config: Some(next_config),
        }));
        self.inner.agent_cache.lock().clear();
        self.inner.state_cache.lock().clear();
        Ok(())
    }

    /// Return a pooled keep-alive [`AgentClient`] for `(addr, timeout)`.
    ///
    /// O(1) cache hits clone the existing `Arc`-shared transport without re-parsing PEMs
    /// or opening a new TCP/mTLS connection.
    pub fn agent_client(&self, addr: SocketAddr, timeout: Duration) -> Result<AgentClient> {
        let timeout_ms = validated_timeout_ms(timeout)?;
        let tls_gen = self.inner.tls.load();
        let key = AgentCacheKey { addr, timeout_ms };
        {
            let cache = self.inner.agent_cache.lock();
            if let Some(entry) = cache.get(&key)
                && entry.generation == tls_gen.generation
            {
                return Ok(entry.client.clone());
            }
        }
        let cfg = client_config_for(addr, timeout, tls_gen.config.is_some());
        let client = AgentClient::with_tls_config(cfg, tls_gen.config.clone())?;
        let mut cache = self.inner.agent_cache.lock();
        if let Some(existing) = cache.get(&key)
            && existing.generation == tls_gen.generation
        {
            return Ok(existing.client.clone());
        }
        if self.inner.tls.load().generation == tls_gen.generation {
            cache.insert(
                key,
                CachedEntry {
                    generation: tls_gen.generation,
                    client: client.clone(),
                },
            );
        }
        Ok(client)
    }

    /// Return a pooled keep-alive [`StateClient`] for `(addr, namespace, timeout)`.
    ///
    /// O(1) cache hits clone the existing `Arc`-shared transport without re-parsing PEMs
    /// or opening a new TCP/mTLS connection.
    pub fn state_client(
        &self,
        addr: SocketAddr,
        namespace: &str,
        timeout: Duration,
    ) -> Result<StateClient> {
        let timeout_ms = validated_timeout_ms(timeout)?;
        let tls_gen = self.inner.tls.load();
        let key = StateCacheKey {
            addr,
            namespace: namespace.to_owned(),
            timeout_ms,
        };
        {
            let cache = self.inner.state_cache.lock();
            if let Some(entry) = cache.get(&key)
                && entry.generation == tls_gen.generation
            {
                return Ok(entry.client.clone());
            }
        }
        let cfg = client_config_for(addr, timeout, tls_gen.config.is_some());
        let client = StateClient::with_tls_config(cfg, namespace, tls_gen.config.clone())?;
        let mut cache = self.inner.state_cache.lock();
        if let Some(existing) = cache.get(&key)
            && existing.generation == tls_gen.generation
        {
            return Ok(existing.client.clone());
        }
        if self.inner.tls.load().generation == tls_gen.generation {
            cache.insert(
                key,
                CachedEntry {
                    generation: tls_gen.generation,
                    client: client.clone(),
                },
            );
        }
        Ok(client)
    }

    /// Evict all cached [`AgentClient`] and [`StateClient`] handles associated with `addr`.
    pub fn evict_endpoint(&self, addr: SocketAddr) {
        self.inner
            .agent_cache
            .lock()
            .retain(|key, _| key.addr != addr);
        self.inner
            .state_cache
            .lock()
            .retain(|key, _| key.addr != addr);
    }

    #[cfg(test)]
    fn cached_counts(&self) -> (usize, usize) {
        (
            self.inner.agent_cache.lock().len(),
            self.inner.state_cache.lock().len(),
        )
    }
}

fn validated_timeout_ms(timeout: Duration) -> Result<u64> {
    if timeout.is_zero() {
        return Err(Error::InvalidArgument(
            "invalid RPC client timeout or stream limit".into(),
        ));
    }
    Ok(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX))
}

fn client_config_for(addr: SocketAddr, timeout: Duration, has_tls: bool) -> ClientConfig {
    let mut cfg = if has_tls {
        ClientConfig::mtls(addr)
    } else {
        ClientConfig::new(addr, PLAINTEXT_LOOPBACK_TOKEN)
    };
    cfg.timeout = timeout;
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::mtls_pair;
    use pki::PeerRole;
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::Barrier,
        thread,
    };

    fn loopback(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    #[test]
    fn cache_hit_reuses_identical_underlying_connection_for_agent_and_state() -> Result<()> {
        let pool = DirectPeerPool::new_plaintext();
        let addr_a = loopback(17_001);
        let addr_b = loopback(17_002);
        let t5 = Duration::from_secs(5);
        let t15 = Duration::from_secs(15);

        let a1 = pool.agent_client(addr_a, t5)?;
        let a2 = pool.agent_client(addr_a, t5)?;
        let a_diff_timeout = pool.agent_client(addr_a, t15)?;
        let a_diff_addr = pool.agent_client(addr_b, t5)?;

        assert!(a1.shares_connection(&a2));
        assert!(!a1.shares_connection(&a_diff_timeout));
        assert!(!a1.shares_connection(&a_diff_addr));

        let s1 = pool.state_client(addr_a, "branch", t5)?;
        let s2 = pool.state_client(addr_a, "branch", t5)?;
        let s_diff_ns = pool.state_client(addr_a, "shield", t5)?;
        let s_diff_timeout = pool.state_client(addr_a, "branch", t15)?;
        let s_diff_addr = pool.state_client(addr_b, "branch", t5)?;

        assert!(s1.shares_connection(&s2));
        assert!(!s1.shares_connection(&s_diff_ns));
        assert!(!s1.shares_connection(&s_diff_timeout));
        assert!(!s1.shares_connection(&s_diff_addr));
        assert_eq!(pool.cached_counts(), (3, 4));
        Ok(())
    }

    #[test]
    fn reload_mtls_bumps_generation_replaces_cached_clients_and_fails_closed_on_bad_pem()
    -> Result<()> {
        let pair1 = mtls_pair("direct-pool-1", PeerRole::Agent, PeerRole::Controller)?;
        let pair2 = mtls_pair("direct-pool-2", PeerRole::Agent, PeerRole::Controller)?;
        let pool = DirectPeerPool::new_mtls(&pair1.ca_pem, &pair1.cli_cert, &pair1.cli_key)?;
        assert_eq!(pool.generation(), 1);

        let addr = loopback(17_100);
        let timeout = Duration::from_secs(10);
        let agent_v1 = pool.agent_client(addr, timeout)?;
        let agent_v1_hit = pool.agent_client(addr, timeout)?;
        let state_v1 = pool.state_client(addr, "autorag", timeout)?;
        let state_v1_hit = pool.state_client(addr, "autorag", timeout)?;
        assert!(agent_v1.shares_connection(&agent_v1_hit));
        assert!(state_v1.shares_connection(&state_v1_hit));
        assert_eq!(pool.cached_counts(), (1, 1));

        // Invalid PEMs must fail closed without bumping generation or clearing existing entries.
        assert!(
            pool.reload_mtls(b"bad-ca", b"bad-cert", b"bad-key")
                .is_err()
        );
        assert_eq!(pool.generation(), 1);
        assert!(agent_v1.shares_connection(&pool.agent_client(addr, timeout)?));

        // Valid reload bumps generation, clears stale clients, and serves fresh pooled handles.
        pool.reload_mtls(&pair2.ca_pem, &pair2.cli_cert, &pair2.cli_key)?;
        assert_eq!(pool.generation(), 2);
        assert_eq!(pool.cached_counts(), (0, 0));

        let agent_v2 = pool.agent_client(addr, timeout)?;
        let agent_v2_hit = pool.agent_client(addr, timeout)?;
        let state_v2 = pool.state_client(addr, "autorag", timeout)?;
        let state_v2_hit = pool.state_client(addr, "autorag", timeout)?;

        assert!(!agent_v1.shares_connection(&agent_v2));
        assert!(agent_v2.shares_connection(&agent_v2_hit));
        assert!(!state_v1.shares_connection(&state_v2));
        assert!(state_v2.shares_connection(&state_v2_hit));
        Ok(())
    }

    #[test]
    fn bounded_eviction_respects_clock_cache_capacity() -> Result<()> {
        let small = DirectPeerPool::with_capacity(2, None);
        let timeout = Duration::from_secs(5);
        let a1 = loopback(17_201);
        let a2 = loopback(17_202);
        let a3 = loopback(17_203);

        let c1 = small.agent_client(a1, timeout)?;
        let c2 = small.agent_client(a2, timeout)?;
        // Touch a1 so CLOCK second-chance retains a1 and evicts cold a2.
        assert!(c1.shares_connection(&small.agent_client(a1, timeout)?));
        let _c3 = small.agent_client(a3, timeout)?;
        assert_eq!(small.cached_counts().0, 2);
        assert!(c1.shares_connection(&small.agent_client(a1, timeout)?));
        let c2_rebuilt = small.agent_client(a2, timeout)?;
        assert!(!c2.shares_connection(&c2_rebuilt));

        // Verify default pool never grows past DEFAULT_PEER_CACHE_CAPACITY (256).
        let default_pool = DirectPeerPool::new_plaintext();
        for offset in 0..300u16 {
            let addr = loopback(18_000 + offset);
            let _ = default_pool.agent_client(addr, timeout)?;
            let _ = default_pool.state_client(addr, "projection", timeout)?;
        }
        assert_eq!(
            default_pool.cached_counts(),
            (DEFAULT_PEER_CACHE_CAPACITY, DEFAULT_PEER_CACHE_CAPACITY)
        );
        Ok(())
    }

    #[test]
    fn evict_endpoint_removes_only_matching_socket_addr() -> Result<()> {
        let pool = DirectPeerPool::new_plaintext();
        let target = loopback(17_301);
        let other = loopback(17_302);
        let t5 = Duration::from_secs(5);
        let t10 = Duration::from_secs(10);

        let target_a5 = pool.agent_client(target, t5)?;
        let target_a10 = pool.agent_client(target, t10)?;
        let target_s_br = pool.state_client(target, "branch", t5)?;
        let target_s_sh = pool.state_client(target, "shield", t10)?;
        let other_a5 = pool.agent_client(other, t5)?;
        let other_s_br = pool.state_client(other, "branch", t5)?;
        assert_eq!(pool.cached_counts(), (3, 3));

        pool.evict_endpoint(target);
        assert_eq!(pool.cached_counts(), (1, 1));

        // Other endpoint remains pooled and untouched.
        assert!(other_a5.shares_connection(&pool.agent_client(other, t5)?));
        assert!(other_s_br.shares_connection(&pool.state_client(other, "branch", t5)?));

        // Evicted target entries are rebuilt cleanly.
        assert!(!target_a5.shares_connection(&pool.agent_client(target, t5)?));
        assert!(!target_a10.shares_connection(&pool.agent_client(target, t10)?));
        assert!(!target_s_br.shares_connection(&pool.state_client(target, "branch", t5)?));
        assert!(!target_s_sh.shares_connection(&pool.state_client(target, "shield", t10)?));
        Ok(())
    }

    #[test]
    fn validation_fails_closed_for_zero_timeout_invalid_ns_and_non_loopback_plaintext() {
        let pool = DirectPeerPool::new_plaintext();
        let local = loopback(17_401);
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 7000);

        assert!(pool.agent_client(local, Duration::ZERO).is_err());
        assert!(pool.state_client(local, "branch", Duration::ZERO).is_err());
        assert!(
            pool.state_client(local, "bad/namespace!", Duration::from_secs(5))
                .is_err()
        );
        assert!(pool.agent_client(remote, Duration::from_secs(5)).is_err());
        assert!(
            pool.state_client(remote, "branch", Duration::from_secs(5))
                .is_err()
        );
        assert_eq!(pool.cached_counts(), (0, 0));
    }

    #[test]
    fn concurrent_lookups_converge_to_single_pooled_client() -> Result<()> {
        let pool = DirectPeerPool::new_plaintext();
        let addr = loopback(17_501);
        let timeout = Duration::from_secs(5);
        let barrier = Arc::new(Barrier::new(8));

        let agents: Vec<AgentClient> = thread::scope(|scope| {
            (0..8)
                .map(|_| {
                    let (p, b) = (pool.clone(), Arc::clone(&barrier));
                    scope.spawn(move || {
                        b.wait();
                        p.agent_client(addr, timeout).unwrap()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        assert!(agents.iter().all(|c| agents[0].shares_connection(c)));
        assert_eq!(pool.cached_counts().0, 1);
        Ok(())
    }
}
