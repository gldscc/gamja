//! Mode-specific bootstrap strategies (`DirectAgentStrategy` and `ClusterStrategy`).

use super::{
    ActiveBootstrapMode, BootstrapHandle, BootstrapMode, PkiMaterial, TlsReloadCallback,
    agents_to_endpoints_with_groups, parse_direct_agent_endpoint, pki_files::load_existing_pki,
    renew_and_reload, resolve_first_addr, sleep_interruptible, write_pki_files_atomic,
};
use crate::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    control::{ControllerClient, read_file},
};
use constant_time_eq::constant_time_eq_32;
use contracts::controller::{DiscoverRequest, MAX_DISCOVER_WAIT_MS};
use model::{Error, Result};
use parking_lot::RwLock;
use pki::{JoinToken, cert_pem_sha256_pin, now_secs};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use zeroize::Zeroizing;

/// Strategy interface implemented by each concrete [`BootstrapMode`].
pub(super) trait BootstrapStrategy {
    fn execute(self, on_tls_reload: Option<TlsReloadCallback>) -> Result<BootstrapHandle>;
}

/// Strategy for direct single-node `GAMJA_AGENT` mode without a controller dependency.
pub(super) struct DirectAgentStrategy {
    agent_addr: String,
    tls_dir: Option<PathBuf>,
    bearer_token: Option<Zeroizing<String>>,
}

/// Strategy for controller-managed `GAMJA_CONTROLLER` cluster mode with PKI enrollment,
/// background discovery, and automated certificate renewal.
pub(super) struct ClusterStrategy {
    controller_seeds: Vec<String>,
    join_token: Option<Zeroizing<String>>,
    pki_dir: PathBuf,
    node_id: String,
    dns_names: Vec<String>,
    ip_addrs: Vec<String>,
    renew_before_secs: u64,
    discover_wait_ms: u64,
    background_poll_interval: Duration,
}

pub(super) fn execute_mode(
    mode: BootstrapMode,
    on_tls_reload: Option<TlsReloadCallback>,
) -> Result<BootstrapHandle> {
    match mode {
        BootstrapMode::DirectAgent {
            agent_addr,
            tls_dir,
            bearer_token,
        } => DirectAgentStrategy {
            agent_addr,
            tls_dir,
            bearer_token,
        }
        .execute(on_tls_reload),
        BootstrapMode::Cluster {
            controller_seeds,
            join_token,
            pki_dir,
            node_id,
            dns_names,
            ip_addrs,
            renew_before_secs,
            discover_wait_ms,
            background_poll_interval,
        } => ClusterStrategy {
            controller_seeds,
            join_token,
            pki_dir,
            node_id,
            dns_names,
            ip_addrs,
            renew_before_secs,
            discover_wait_ms,
            background_poll_interval,
        }
        .execute(on_tls_reload),
    }
}

impl BootstrapStrategy for DirectAgentStrategy {
    fn execute(self, _on_tls_reload: Option<TlsReloadCallback>) -> Result<BootstrapHandle> {
        let resolved_addr = self.resolve_agent_addr()?;
        let pool_cfg = self.build_pool_config()?;
        let agent_pool = AgentPool::direct(AgentEndpoint::direct(resolved_addr), pool_cfg)?;
        Ok(BootstrapHandle {
            mode: ActiveBootstrapMode::DirectAgent,
            agent_pool,
            controller: None,
            pki: None,
            dns_names: Vec::new(),
            ip_addrs: Vec::new(),
            on_tls_reload: None,
            stop: Arc::new(AtomicBool::new(false)),
            workers: Vec::new(),
        })
    }
}

impl DirectAgentStrategy {
    fn resolve_agent_addr(&self) -> Result<SocketAddr> {
        if let Ok(addr) = self.agent_addr.parse::<SocketAddr>() {
            return Ok(addr);
        }
        let (host, port) = parse_direct_agent_endpoint(&self.agent_addr)?;
        resolve_first_addr(&host, port)
    }

    fn build_pool_config(&self) -> Result<AgentPoolConfig> {
        let Some(dir) = &self.tls_dir else {
            let token = self.bearer_token.as_ref().ok_or(Error::InvalidArgument(
                "loopback GAMJA_AGENT without GAMJA_TLS_DIR requires GAMJA_AGENT_TOKEN".into(),
            ))?;
            return Ok(AgentPoolConfig::loopback(token.as_str()));
        };
        use contracts::validation::MAX_PEM_BYTES;
        let ca = read_file(&dir.join("ca.crt"), MAX_PEM_BYTES)?;
        let cert = read_file(&dir.join("tls.crt"), MAX_PEM_BYTES)?;
        let key = read_file(&dir.join("tls.key"), MAX_PEM_BYTES)?;
        let mut cfg = AgentPoolConfig::mtls(&ca, &cert, &key)?;
        if let Some(tok) = &self.bearer_token {
            cfg = cfg.with_token(tok.as_str());
        }
        Ok(cfg)
    }
}

impl BootstrapStrategy for ClusterStrategy {
    fn execute(self, on_tls_reload: Option<TlsReloadCallback>) -> Result<BootstrapHandle> {
        let pki_material = self.load_or_enroll_pki()?;
        let controller = ControllerClient::connect_mtls(
            self.controller_seeds,
            &pki_material.ca_pem,
            &pki_material.cert_pem,
            &pki_material.key_pem,
        )?;
        let pool_cfg = AgentPoolConfig::mtls(
            &pki_material.ca_pem,
            &pki_material.cert_pem,
            &pki_material.key_pem,
        )?;
        let (agent_pool, initial_revision) = init_discovery_pool(&controller, pool_cfg)?;

        let pki_slot = Arc::new(RwLock::new(pki_material));
        let stop = Arc::new(AtomicBool::new(false));
        let workers = vec![
            spawn_discovery_worker(
                stop.clone(),
                controller.clone(),
                agent_pool.clone(),
                initial_revision,
                self.discover_wait_ms,
            )?,
            spawn_renewal_worker(RenewalWorkerConfig {
                stop: stop.clone(),
                controller: controller.clone(),
                agent_pool: agent_pool.clone(),
                pki: pki_slot.clone(),
                dns_names: self.dns_names.clone(),
                ip_addrs: self.ip_addrs.clone(),
                on_tls_reload: on_tls_reload.clone(),
                renew_before_secs: self.renew_before_secs,
                poll_interval: self.background_poll_interval,
            })?,
        ];

        Ok(BootstrapHandle {
            mode: ActiveBootstrapMode::Cluster,
            agent_pool,
            controller: Some(controller),
            pki: Some(pki_slot),
            dns_names: self.dns_names,
            ip_addrs: self.ip_addrs,
            on_tls_reload,
            stop,
            workers,
        })
    }
}

impl ClusterStrategy {
    fn load_or_enroll_pki(&self) -> Result<PkiMaterial> {
        if let Some(existing) = load_existing_pki(&self.pki_dir)? {
            return Ok(existing);
        }
        let raw_token = self.join_token.as_ref().ok_or(Error::InvalidArgument(
            "missing persisted PKI files in GAMJA_PKI_DIR and no GAMJA_JOIN_TOKEN provided".into(),
        ))?;
        let parsed = JoinToken::parse(raw_token)?;
        let (reply, keypair) = ControllerClient::enroll_with_token(
            &self.controller_seeds,
            &parsed,
            &self.node_id,
            self.dns_names.clone(),
            self.ip_addrs.clone(),
        )?;
        // Double-check returned CA bundle matches the token's SHA-256 pin before persisting.
        let returned_pin = cert_pem_sha256_pin(reply.ca_cert_pem.as_bytes())?;
        if !constant_time_eq_32(&returned_pin, &parsed.ca_sha256_pin) {
            return Err(Error::Unauthorized);
        }
        write_pki_files_atomic(
            &self.pki_dir,
            reply.ca_cert_pem.as_bytes(),
            reply.cert_pem.as_bytes(),
            keypair.key_pem.as_bytes(),
        )?;
        Ok(PkiMaterial {
            pki_dir: self.pki_dir.clone(),
            ca_pem: reply.ca_cert_pem.into_bytes(),
            cert_pem: reply.cert_pem.into_bytes(),
            key_pem: Zeroizing::new(keypair.key_pem.as_bytes().to_vec()),
            expires_at_secs: reply.expires_at_ms / 1_000,
        })
    }
}

fn init_discovery_pool(
    controller: &ControllerClient,
    pool_cfg: AgentPoolConfig,
) -> Result<(AgentPool, u64)> {
    // Initial non-blocking discovery snapshot to populate AgentPool immediately.
    let initial_reply = controller.discover(&DiscoverRequest {
        since_revision: 0,
        wait_timeout_ms: 0,
    })?;
    let initial_endpoints =
        agents_to_endpoints_with_groups(&initial_reply.agents, &initial_reply.replica_groups);
    let agent_pool = AgentPool::new(initial_endpoints.clone(), pool_cfg)?;
    if initial_reply.revision > 0 || !initial_reply.replica_groups.is_empty() {
        let _ = agent_pool.replace_topology(
            initial_reply.revision,
            initial_endpoints,
            &initial_reply.replica_groups,
        );
    }
    Ok((agent_pool, initial_reply.revision))
}

fn spawn_discovery_worker(
    stop: Arc<AtomicBool>,
    controller: ControllerClient,
    pool: AgentPool,
    initial_rev: u64,
    discover_wait_ms: u64,
) -> Result<thread::JoinHandle<()>> {
    let step_wait = discover_wait_ms.min(MAX_DISCOVER_WAIT_MS).min(500);
    let handle = thread::Builder::new()
        .name("gamja-discover".into())
        .spawn(move || {
            let mut rev = initial_rev;
            // Acquire pairs with `BootstrapHandle::stop_workers`'s Release store.
            while !stop.load(Ordering::Acquire) {
                poll_discovery_once(&stop, &controller, &pool, &mut rev, step_wait);
            }
        })?;
    Ok(handle)
}

fn poll_discovery_once(
    stop: &AtomicBool,
    controller: &ControllerClient,
    pool: &AgentPool,
    rev: &mut u64,
    step_wait: u64,
) {
    let Ok(reply) = controller.discover(&DiscoverRequest {
        since_revision: *rev,
        wait_timeout_ms: step_wait,
    }) else {
        sleep_interruptible(stop, Duration::from_millis(250));
        return;
    };
    if reply.revision <= *rev {
        return;
    }
    *rev = reply.revision;
    let eps = agents_to_endpoints_with_groups(&reply.agents, &reply.replica_groups);
    let _ = pool.replace_topology(*rev, eps, &reply.replica_groups);
}

struct RenewalWorkerConfig {
    stop: Arc<AtomicBool>,
    controller: ControllerClient,
    agent_pool: AgentPool,
    pki: Arc<RwLock<PkiMaterial>>,
    dns_names: Vec<String>,
    ip_addrs: Vec<String>,
    on_tls_reload: Option<TlsReloadCallback>,
    renew_before_secs: u64,
    poll_interval: Duration,
}

fn spawn_renewal_worker(cfg: RenewalWorkerConfig) -> Result<thread::JoinHandle<()>> {
    let poll = cfg.poll_interval.max(Duration::from_millis(100));
    let handle = thread::Builder::new()
        .name("gamja-pki-renew".into())
        .spawn(move || {
            // Acquire pairs with `BootstrapHandle::stop_workers`'s Release store.
            while !cfg.stop.load(Ordering::Acquire) {
                if cert_needs_renewal(&cfg.pki, cfg.renew_before_secs) {
                    let _ = renew_and_reload(
                        &cfg.controller,
                        &cfg.pki,
                        &cfg.agent_pool,
                        &cfg.dns_names,
                        &cfg.ip_addrs,
                        cfg.on_tls_reload.as_ref(),
                    );
                }
                sleep_interruptible(&cfg.stop, poll);
            }
        })?;
    Ok(handle)
}

fn cert_needs_renewal(pki: &RwLock<PkiMaterial>, renew_before_secs: u64) -> bool {
    let expires_at = pki.read().expires_at_secs;
    expires_at.saturating_sub(now_secs()) <= renew_before_secs
}
