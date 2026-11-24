//! Thread-safe hot-swappable `:7000` agent client pool.
//!
//! Supports both:
//! - Direct single-node bypass (`GAMJA_AGENT=<host:port>`), and
//! - Dynamic topology/TLS updates pushed by the Slice 5B `gamja-controller` discovery watcher
//!   and background certificate renewal loop without restarting gateways or `gamja-console`.

use super::{AgentClient, CatalogClient, ClientConfig, FilesClient, ObjectClient, StateClient};
use contracts::replication::ReplicaId;
use model::{DatasetId, Error, Result};
use std::{
    net::SocketAddr,
    num::NonZeroU64,
    sync::{Arc, RwLock},
    time::Duration,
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
    pub tls: Option<ureq::tls::TlsConfig>,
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
    endpoints: Vec<AgentEndpoint>,
    config: AgentPoolConfig,
}

/// Thread-safe, hot-swappable client factory for one or more `gamja-agent:7000` endpoints.
#[derive(Clone)]
pub struct AgentPool {
    inner: Arc<RwLock<PoolState>>,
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
            inner: Arc::new(RwLock::new(PoolState {
                revision: 0,
                endpoints,
                config,
            })),
        })
    }

    /// Atomically replace the discovered agent set when `revision` advances.
    pub fn replace_endpoints(&self, revision: u64, endpoints: Vec<AgentEndpoint>) -> Result<()> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
        validate_endpoints(&endpoints, guard.config.tls.is_some())?;
        if revision < guard.revision {
            return Ok(());
        }
        guard.revision = revision;
        guard.endpoints = endpoints;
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
        let mut guard = self
            .inner
            .write()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
        guard.config.tls = Some(next_tls);
        Ok(())
    }

    pub fn revision(&self) -> u64 {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .revision
    }

    pub fn endpoints(&self) -> Vec<AgentEndpoint> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .endpoints
            .clone()
    }

    /// Select the preferred ready Primary endpoint (falling back to any ready endpoint).
    pub fn primary_endpoint(&self) -> Result<AgentEndpoint> {
        let guard = self
            .inner
            .read()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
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
        let guard = self
            .inner
            .read()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
        let ep = guard
            .endpoints
            .iter()
            .find(|ep| ep.node_id == node_id)
            .ok_or(Error::NotFound)?;
        let cfg = guard.config.clone();
        AgentClient::with_tls_config(cfg.client_config(ep.address), cfg.tls)
    }

    fn primary_target(&self) -> Result<(SocketAddr, AgentPoolConfig)> {
        let guard = self
            .inner
            .read()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
        let ep = select_primary(&guard.endpoints)?;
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
