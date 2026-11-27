//! Thread-safe hot-swappable `:7000` agent client pool.
//!
//! Supports both:
//! - Direct single-node bypass (`GAMJA_AGENT=<host:port>`), and
//! - Dynamic topology/TLS updates pushed by the Slice 5B `gamja-controller` discovery watcher
//!   and background certificate renewal loop without restarting gateways or `gamja-console`.
//!
//! Also provides [`PooledObjectClient`], [`PooledStateClient`], [`PooledFilesClient`],
//! [`PooledCatalogClient`], [`PooledAgentClient`], and [`PooledTableClient`] wrappers that
//! cache active HTTP/1.1 keep-alive clients per pool generation and transparently rebuild on
//! endpoint failover, partition split, or live mTLS certificate renewal.

use super::{
    AgentClient, CatalogClient, ClientConfig, FilesClient, ObjectClient, PooledTableClient,
    StateClient, TableClient,
};
use crate::{control::ControllerClient, server::rbac};
use contracts::{
    controller::ReplicaGroupRecord,
    replication::{ReplicaGroupId, ReplicaId},
};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    num::NonZeroU64,
    sync::{Arc, Condvar, Mutex, RwLock},
    time::{Duration, Instant},
};

pub use super::pool_wrappers::{
    PooledAgentClient, PooledCatalogClient, PooledFilesClient, PooledObjectClient,
    PooledStateClient,
};

/// Discovered or statically pinned `gamja-agent:7000` endpoint descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentEndpoint {
    pub node_id: String,
    pub replica_id: Option<ReplicaId>,
    pub address: SocketAddr,
    pub is_primary: bool,
    pub ready: bool,
}

impl AgentEndpoint {
    pub fn direct(address: SocketAddr) -> Self {
        Self {
            node_id: "direct".to_owned(),
            replica_id: None,
            address,
            is_primary: true,
            ready: true,
        }
    }
}

/// Shared transport parameters applied to every client constructed by [`AgentPool`].
#[derive(Clone)]
pub struct AgentPoolConfig {
    pub token: String,
    pub timeout: Duration,
    pub max_stream_bytes: u64,
    pub(crate) tls: Option<crate::tls::ClientTlsConfig>,
}

impl AgentPoolConfig {
    pub fn loopback(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            timeout: Duration::from_secs(30),
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            tls: None,
        }
    }

    pub fn mtls(
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = crate::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Ok(Self {
            token: String::new(),
            timeout: Duration::from_secs(30),
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            tls: Some(tls),
        })
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
        self
    }

    fn client_config(&self, address: SocketAddr) -> ClientConfig {
        ClientConfig {
            address,
            token: self.token.clone(),
            timeout: self.timeout,
            max_stream_bytes: self.max_stream_bytes,
        }
    }
}

struct PoolState {
    revision: u64,
    generation: u64,
    endpoints: Vec<AgentEndpoint>,
    group_leaders: BTreeMap<ReplicaGroupId, ReplicaId>,
    config: AgentPoolConfig,
}

struct PoolInner {
    state: RwLock<PoolState>,
    changed_lock: Mutex<u64>,
    changed: Condvar,
}

/// Thread-safe, hot-swappable client factory for one or more `gamja-agent:7000` endpoints.
#[derive(Clone)]
pub struct AgentPool {
    inner: Arc<PoolInner>,
}

impl AgentPool {
    /// Pin the pool to a single `GAMJA_AGENT` endpoint (no controller discovery required).
    pub fn direct(endpoint: AgentEndpoint, config: AgentPoolConfig) -> Result<Self> {
        Self::new(vec![endpoint], config)
    }

    /// Initialize the pool from a seed list of agent endpoints.
    pub fn new(endpoints: Vec<AgentEndpoint>, config: AgentPoolConfig) -> Result<Self> {
        validate_endpoints(&endpoints, config.tls.is_some())?;
        Ok(Self {
            inner: Arc::new(PoolInner {
                state: RwLock::new(PoolState {
                    revision: 0,
                    generation: 1,
                    endpoints,
                    group_leaders: BTreeMap::new(),
                    config,
                }),
                changed_lock: Mutex::new(1),
                changed: Condvar::new(),
            }),
        })
    }

    fn notify_generation(&self, generation: u64) {
        if let Ok(mut guard) = self.inner.changed_lock.lock() {
            *guard = generation;
            self.inner.changed.notify_all();
        }
    }

    /// Atomically replace the discovered agent set when `revision` advances.
    pub fn replace_endpoints(&self, revision: u64, endpoints: Vec<AgentEndpoint>) -> Result<()> {
        self.replace_topology_inner(revision, Some(endpoints), None)
    }

    /// Atomically replace group leader mappings from discovered `ReplicaGroupRecord`s.
    pub fn replace_group_leaders(
        &self,
        revision: u64,
        replica_groups: &[ReplicaGroupRecord],
    ) -> Result<()> {
        self.replace_topology_inner(revision, None, Some(replica_groups))
    }

    /// Atomically replace both discovered endpoints and group leader mappings when `revision` advances.
    pub fn replace_topology(
        &self,
        revision: u64,
        endpoints: Vec<AgentEndpoint>,
        replica_groups: &[ReplicaGroupRecord],
    ) -> Result<()> {
        self.replace_topology_inner(revision, Some(endpoints), Some(replica_groups))
    }

    fn replace_topology_inner(
        &self,
        revision: u64,
        endpoints: Option<Vec<AgentEndpoint>>,
        replica_groups: Option<&[ReplicaGroupRecord]>,
    ) -> Result<()> {
        let next_gen = {
            let mut guard = self
                .inner
                .state
                .write()
                .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
            if let Some(ref eps) = endpoints {
                validate_endpoints(eps, guard.config.tls.is_some())?;
            }
            if revision < guard.revision {
                return Ok(());
            }
            let mut changed = false;
            guard.revision = revision;
            if let Some(eps) = endpoints
                && guard.endpoints != eps
            {
                guard.endpoints = eps;
                changed = true;
            }
            if let Some(groups) = replica_groups {
                let next_leaders: BTreeMap<ReplicaGroupId, ReplicaId> = groups
                    .iter()
                    .filter(|g| !g.sub_quorum_fail_closed)
                    .map(|g| (g.group_id, g.leader_replica))
                    .collect();
                if guard.group_leaders != next_leaders {
                    guard.group_leaders = next_leaders;
                    changed = true;
                }
            }
            if changed {
                guard.generation = guard.generation.saturating_add(1);
                Some(guard.generation)
            } else {
                None
            }
        };
        if let Some(generation) = next_gen {
            self.notify_generation(generation);
        }
        Ok(())
    }

    /// Atomically swap client mTLS credentials after a certificate renewal without restart.
    pub fn reload_tls(
        &self,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<()> {
        let next_tls = crate::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        let next_gen = {
            let mut guard = self
                .inner
                .state
                .write()
                .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
            guard.config.tls = Some(next_tls);
            guard.generation = guard.generation.saturating_add(1);
            guard.generation
        };
        self.notify_generation(next_gen);
        Ok(())
    }

    pub fn revision(&self) -> u64 {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .revision
    }

    /// Monotonic generation bumped on every endpoint set change or live mTLS reload.
    pub fn generation(&self) -> u64 {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .generation
    }

    pub fn endpoints(&self) -> Vec<AgentEndpoint> {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .endpoints
            .clone()
    }

    /// Wait up to `timeout` for at least one agent endpoint to become available.
    pub fn wait_ready(&self, timeout: Duration) -> Result<AgentEndpoint> {
        if let Ok(ep) = self.primary_endpoint() {
            return Ok(ep);
        }
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .changed_lock
            .lock()
            .map_err(|_| Error::ResourceExhausted("agent pool condvar poisoned".into()))?;
        loop {
            if let Ok(ep) = self.primary_endpoint() {
                return Ok(ep);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::ResourceExhausted(
                    "timed out waiting for a ready gamja-agent endpoint".into(),
                ));
            }
            let (next, _) = self
                .inner
                .changed
                .wait_timeout(guard, remaining.min(Duration::from_millis(200)))
                .map_err(|_| Error::ResourceExhausted("agent pool condvar poisoned".into()))?;
            guard = next;
        }
    }

    /// Select the preferred ready Primary endpoint (falling back to any ready endpoint).
    pub fn primary_endpoint(&self) -> Result<AgentEndpoint> {
        let guard = self
            .inner
            .state
            .read()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
        select_primary(&guard.endpoints).cloned()
    }

    /// Resolve the leader endpoint for `group_id` (falling back to primary endpoint if unmapped).
    pub fn group_endpoint(&self, group_id: ReplicaGroupId) -> Result<AgentEndpoint> {
        let guard = self
            .inner
            .state
            .read()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
        if let Some(&leader) = guard.group_leaders.get(&group_id)
            && let Some(ep) = guard
                .endpoints
                .iter()
                .find(|ep| ep.replica_id == Some(leader) && ep.ready)
        {
            return Ok(ep.clone());
        }
        select_primary(&guard.endpoints).cloned()
    }

    pub fn object_client(
        &self,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<ObjectClient> {
        let (addr, cfg) = self.primary_target()?;
        ObjectClient::with_tls_config(cfg.client_config(addr), epoch, scope, cfg.tls)
    }

    pub fn state_client(&self, namespace: &str) -> Result<StateClient> {
        let (addr, cfg) = self.primary_target()?;
        StateClient::with_tls_config(cfg.client_config(addr), namespace, cfg.tls)
    }

    pub fn files_client(&self, dataset: Option<DatasetId>) -> Result<FilesClient> {
        let (addr, cfg) = self.primary_target()?;
        FilesClient::with_tls_config(cfg.client_config(addr), dataset, cfg.tls)
    }

    pub fn catalog_client(&self) -> Result<CatalogClient> {
        let (addr, cfg) = self.primary_target()?;
        CatalogClient::with_tls_config(cfg.client_config(addr), cfg.tls)
    }

    pub fn agent_client(&self) -> Result<AgentClient> {
        let (addr, cfg) = self.primary_target()?;
        AgentClient::with_tls_config(cfg.client_config(addr), cfg.tls)
    }

    pub fn agent_client_for(&self, node_id: &str) -> Result<AgentClient> {
        let (addr, cfg) = self.node_target(node_id)?;
        AgentClient::with_tls_config(cfg.client_config(addr), cfg.tls)
    }

    pub fn table_client(&self) -> Result<TableClient> {
        let (addr, cfg) = self.primary_target()?;
        TableClient::with_tls_config(cfg.client_config(addr), cfg.tls)
    }

    pub fn table_client_for(&self, node_id: &str) -> Result<TableClient> {
        let (addr, cfg) = self.node_target(node_id)?;
        TableClient::with_tls_config(cfg.client_config(addr), cfg.tls)
    }

    pub fn table_client_for_group(&self, group_id: ReplicaGroupId) -> Result<TableClient> {
        let ep = self.group_endpoint(group_id)?;
        self.table_client_at(ep.address)
    }

    pub fn table_client_at(&self, address: SocketAddr) -> Result<TableClient> {
        let cfg = self
            .inner
            .state
            .read()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?
            .config
            .clone();
        if cfg.tls.is_none() && !address.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "non-loopback table client endpoint requires mTLS",
            ));
        }
        TableClient::with_tls_config(cfg.client_config(address), cfg.tls)
    }

    /// Build a live hot-swapping [`PooledObjectClient`] bound to this pool.
    pub fn pooled_objects(
        &self,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<PooledObjectClient> {
        if let Some(s) = scope {
            rbac::validate_object_scope(s)?;
        }
        Ok(PooledObjectClient {
            pool: self.clone(),
            epoch,
            scope: scope.map(str::to_owned),
            cached: Arc::new(RwLock::new(None)),
        })
    }

    /// Build a live hot-swapping [`PooledStateClient`] bound to `namespace`.
    pub fn pooled_state(&self, namespace: &str) -> Result<PooledStateClient> {
        rbac::validate_state_namespace(namespace)?;
        Ok(PooledStateClient {
            pool: self.clone(),
            namespace: namespace.to_owned(),
            cached: Arc::new(RwLock::new(None)),
        })
    }

    /// Build a live hot-swapping [`PooledFilesClient`] scoped to `dataset`.
    pub fn pooled_files(&self, dataset: Option<DatasetId>) -> PooledFilesClient {
        PooledFilesClient {
            pool: self.clone(),
            dataset,
            cached: Arc::new(RwLock::new(None)),
        }
    }

    /// Build a live hot-swapping [`PooledCatalogClient`] bound to this pool.
    pub fn pooled_catalog(&self) -> PooledCatalogClient {
        PooledCatalogClient {
            pool: self.clone(),
            cached: Arc::new(RwLock::new(None)),
        }
    }

    /// Build a live hot-swapping [`PooledAgentClient`] bound to this pool.
    pub fn pooled_agent(&self) -> PooledAgentClient {
        PooledAgentClient {
            pool: self.clone(),
            cached: Arc::new(RwLock::new(None)),
        }
    }

    /// Build a partition-routed, directory-caching [`PooledTableClient`] bound to this pool.
    pub fn pooled_table(&self) -> PooledTableClient {
        PooledTableClient::new(self.clone(), None)
    }

    /// Build a partition-routed [`PooledTableClient`] backed by [`ControllerClient`] directory refreshes.
    pub fn pooled_table_with_controller(&self, controller: ControllerClient) -> PooledTableClient {
        PooledTableClient::new(self.clone(), Some(controller))
    }

    fn primary_target(&self) -> Result<(SocketAddr, AgentPoolConfig)> {
        let guard = self
            .inner
            .state
            .read()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
        let ep = select_primary(&guard.endpoints)?;
        Ok((ep.address, guard.config.clone()))
    }

    fn node_target(&self, node_id: &str) -> Result<(SocketAddr, AgentPoolConfig)> {
        let guard = self
            .inner
            .state
            .read()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
        let ep = guard
            .endpoints
            .iter()
            .find(|ep| ep.node_id == node_id)
            .ok_or(Error::NotFound)?;
        Ok((ep.address, guard.config.clone()))
    }
}

fn select_primary(endpoints: &[AgentEndpoint]) -> Result<&AgentEndpoint> {
    endpoints
        .iter()
        .find(|ep| ep.is_primary && ep.ready)
        .or_else(|| endpoints.iter().find(|ep| ep.ready))
        .or_else(|| endpoints.first())
        .ok_or_else(|| Error::ResourceExhausted("no gamja-agent endpoints available".into()))
}

fn validate_endpoints(endpoints: &[AgentEndpoint], has_tls: bool) -> Result<()> {
    for ep in endpoints {
        if ep.node_id.is_empty() || ep.address.port() == 0 {
            return Err(Error::InvalidArgument("invalid agent pool endpoint"));
        }
        if !has_tls && !ep.address.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "non-loopback agent pool endpoint requires mTLS",
            ));
        }
    }
    Ok(())
}

pub(super) type CachedClient<C> = Arc<RwLock<Option<(u64, Arc<C>)>>>;

pub(super) fn resolve_cached<C>(
    pool: &AgentPool,
    cache: &CachedClient<C>,
    build: impl FnOnce() -> Result<C>,
) -> Result<Arc<C>> {
    let generation = pool.generation();
    if let Ok(guard) = cache.read()
        && let Some((cached_gen, client)) = guard.as_ref()
        && *cached_gen == generation
    {
        return Ok(client.clone());
    }
    let client = Arc::new(build()?);
    if let Ok(mut guard) = cache.write() {
        *guard = Some((generation, client.clone()));
    }
    Ok(client)
}
