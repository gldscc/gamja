//! Mode-specific bootstrap strategies (`DirectAgentStrategy` and `ClusterStrategy`).

use super::{
    ActiveBootstrapMode, BootstrapHandle, BootstrapMode, BootstrapWorkers, ClusterMapState,
    DEFAULT_K8S_SA_TOKEN_FILE, ENV_K8S_SA_TOKEN_FILE, PkiMaterial, SharedClusterMap,
    TlsReloadCallback, config::resolve_ca_pin_with, parse_direct_agent_endpoint,
    pki_files::load_existing_pki, renew_and_reload, resolve_first_addr, sleep_interruptible,
    write_pki_files_atomic,
};
use crate::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    control::{ControllerClient, read_file},
};
use contracts::controller::MAX_DISCOVER_WAIT_MS;
use model::{Error, JitterSchedule, Result, crypto::ct_eq_32, env, fs::read_text};
use parking_lot::RwLock;
use pki::{JoinToken, cert_pem_sha256_pin, now_secs};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use zeroize::Zeroizing;

/// Maximum bounded byte length accepted when reading a projected K8s ServiceAccount JWT file.
const MAX_K8S_SA_TOKEN_BYTES: usize = 16 * 1024;

/// Strategy interface implemented by each concrete [`BootstrapMode`].
pub(super) trait BootstrapStrategy {
    fn execute(self, on_tls_reload: Option<TlsReloadCallback>) -> Result<BootstrapHandle>;
}

/// Strategy for direct single-node mTLS `GAMJA_AGENT` mode without a controller dependency.
pub(super) struct DirectAgentStrategy {
    agent_addr: String,
    tls_dir: PathBuf,
}

/// Strategy for controller-managed `GAMJA_CONTROLLER` cluster mode with PKI enrollment,
/// background discovery, and automated certificate renewal.
pub(super) struct ClusterStrategy {
    controller_seeds: Vec<String>,
    join_token: Option<Zeroizing<String>>,
    k8s_sa_token_file: Option<PathBuf>,
    ca_sha256_pin: Option<[u8; 32]>,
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
        } => DirectAgentStrategy {
            agent_addr,
            tls_dir,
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
            k8s_sa_token_file: None,
            ca_sha256_pin: None,
            pki_dir,
            node_id,
            dns_names,
            ip_addrs,
            renew_before_secs,
            discover_wait_ms,
            background_poll_interval,
        }
        .execute(on_tls_reload),
        BootstrapMode::ClusterK8s {
            controller_seeds,
            k8s_sa_token_file,
            ca_sha256_pin,
            pki_dir,
            node_id,
            dns_names,
            ip_addrs,
            renew_before_secs,
            discover_wait_ms,
            background_poll_interval,
        } => ClusterStrategy {
            controller_seeds,
            join_token: None,
            k8s_sa_token_file: Some(k8s_sa_token_file),
            ca_sha256_pin: Some(ca_sha256_pin),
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
        let (pool_cfg, pki_material) = self.load_tls_and_pool_config()?;
        let agent_pool = AgentPool::direct(AgentEndpoint::direct(resolved_addr), pool_cfg)?;
        Ok(BootstrapHandle {
            _workers: BootstrapWorkers::default(),
            mode: ActiveBootstrapMode::DirectAgent,
            agent_pool,
            controller: None,
            cluster_map: SharedClusterMap::default(),
            pki: Some(Arc::new(RwLock::new(pki_material))),
            dns_names: Vec::new(),
            ip_addrs: Vec::new(),
            on_tls_reload: None,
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

    fn load_tls_and_pool_config(&self) -> Result<(AgentPoolConfig, PkiMaterial)> {
        use contracts::validation::MAX_PEM_BYTES;
        let ca_pem = read_file(&self.tls_dir.join("ca.crt"), MAX_PEM_BYTES)?;
        let cert_pem = read_file(&self.tls_dir.join("tls.crt"), MAX_PEM_BYTES)?;
        let key_pem = read_file(&self.tls_dir.join("tls.key"), MAX_PEM_BYTES)?;
        let pool_cfg = AgentPoolConfig::mtls(&ca_pem, &cert_pem, &key_pem)?;
        let pki = PkiMaterial {
            pki_dir: self.tls_dir.clone(),
            ca_pem: ca_pem.to_vec(),
            cert_pem: cert_pem.to_vec(),
            key_pem,
            expires_at_secs: 0,
        };
        Ok((pool_cfg, pki))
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
        let cluster_map = SharedClusterMap::default();
        let agent_pool = init_discovery_pool(&controller, &cluster_map, pool_cfg)?;

        let pki_slot = Arc::new(RwLock::new(pki_material));
        let workers = BootstrapWorkers::start(
            |stop| {
                spawn_discovery_worker(
                    stop,
                    controller.clone(),
                    agent_pool.clone(),
                    cluster_map.clone(),
                    self.discover_wait_ms,
                )
            },
            |stop| {
                spawn_renewal_worker(RenewalWorkerConfig {
                    stop,
                    controller: controller.clone(),
                    agent_pool: agent_pool.clone(),
                    pki: pki_slot.clone(),
                    dns_names: self.dns_names.clone(),
                    ip_addrs: self.ip_addrs.clone(),
                    on_tls_reload: on_tls_reload.clone(),
                    renew_before_secs: self.renew_before_secs,
                    poll_interval: self.background_poll_interval,
                })
            },
        )?;

        Ok(BootstrapHandle {
            _workers: workers,
            mode: ActiveBootstrapMode::Cluster,
            agent_pool,
            controller: Some(controller),
            cluster_map,
            pki: Some(pki_slot),
            dns_names: self.dns_names,
            ip_addrs: self.ip_addrs,
            on_tls_reload,
        })
    }
}

impl ClusterStrategy {
    fn load_or_enroll_pki(&self) -> Result<PkiMaterial> {
        if let Some(existing) = load_existing_pki(&self.pki_dir)? {
            return Ok(existing);
        }
        if let Some(raw_token) = self.join_token.as_ref() {
            return self.enroll_with_join_token(raw_token);
        }
        if let Some(token_path) = self.resolve_k8s_sa_token_file()? {
            return self.enroll_with_k8s_sa_token(&token_path);
        }
        Err(Error::InvalidArgument(
            "missing persisted PKI files in GAMJA_PKI_DIR and neither K8s SA token nor GAMJA_JOIN_TOKEN provided"
                .into(),
        ))
    }

    fn enroll_with_join_token(&self, raw_token: &str) -> Result<PkiMaterial> {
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
        if !ct_eq_32(&returned_pin, &parsed.ca_sha256_pin) {
            return Err(Error::Unauthorized);
        }
        self.persist_enrolled_pki(reply, keypair)
    }

    fn enroll_with_k8s_sa_token(&self, token_path: &Path) -> Result<PkiMaterial> {
        let ca_pin = match self.ca_sha256_pin {
            Some(pin) => pin,
            None => resolve_ca_pin_with(&self.pki_dir, &|k| std::env::var(k).ok())?.ok_or(
                Error::InvalidArgument(
                    "K8s SA enrollment requires GAMJA_CA_SHA256_PIN, GAMJA_CA_CERT_FILE, or ca.crt in GAMJA_PKI_DIR"
                        .into(),
                ),
            )?,
        };
        let jwt = Zeroizing::new(read_text(token_path, MAX_K8S_SA_TOKEN_BYTES)?);
        let (reply, keypair) = ControllerClient::enroll_with_k8s_sa(
            &self.controller_seeds,
            ca_pin,
            jwt.trim(),
            &self.node_id,
            self.dns_names.clone(),
            self.ip_addrs.clone(),
        )?;
        self.persist_enrolled_pki(reply, keypair)
    }

    fn resolve_k8s_sa_token_file(&self) -> Result<Option<PathBuf>> {
        if let Some(path) = &self.k8s_sa_token_file {
            if !path.is_absolute() {
                return Err(Error::InvalidArgument(
                    "k8s_sa_token_file must be an absolute path".into(),
                ));
            }
            return Ok(Some(path.clone()));
        }
        if let Some(raw) = std::env::var(ENV_K8S_SA_TOKEN_FILE)
            .ok()
            .or_else(|| std::env::var(env::K8S_ENROLL_TOKEN_FILE).ok())
            .filter(|v| !v.trim().is_empty())
        {
            let path = PathBuf::from(raw.trim());
            if !path.is_absolute() {
                return Err(Error::InvalidArgument(
                    "GAMJA_K8S_SA_TOKEN_FILE must be an absolute path".into(),
                ));
            }
            return Ok(Some(path));
        }
        let default_path = Path::new(DEFAULT_K8S_SA_TOKEN_FILE);
        Ok(default_path.is_file().then(|| default_path.to_path_buf()))
    }

    fn persist_enrolled_pki(
        &self,
        reply: contracts::controller::EnrollReply,
        keypair: pki::GeneratedKeypair,
    ) -> Result<PkiMaterial> {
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
    cluster_map: &SharedClusterMap,
    pool_cfg: AgentPoolConfig,
) -> Result<AgentPool> {
    // Initial non-blocking full-resync watch to populate AgentPool immediately.
    cluster_map.sync(controller, 0)?;
    cluster_map.read(|state| {
        let agent_pool = AgentPool::new(state.endpoints(), pool_cfg)?;
        if state.revision() > 0 || state.replica_groups().len() > 0 {
            state.publish_to_pool(&agent_pool)?;
        }
        Ok(agent_pool)
    })
}

fn spawn_discovery_worker(
    stop: Arc<AtomicBool>,
    controller: ControllerClient,
    pool: AgentPool,
    cluster_map: SharedClusterMap,
    discover_wait_ms: u64,
) -> Result<thread::JoinHandle<()>> {
    let step_wait = discover_wait_ms.min(MAX_DISCOVER_WAIT_MS).min(500);
    let mut wait_schedule = JitterSchedule::new_default(Duration::from_millis(step_wait));
    let mut retry_schedule = JitterSchedule::new_default(Duration::from_millis(250));
    let handle = thread::Builder::new()
        .name("gamja-discover".into())
        .spawn(move || {
            let mut published = cluster_map.read(ClusterMapState::revision);
            sleep_interruptible(&stop, wait_schedule.initial_phase());
            // Acquire pairs with the Release store in `BootstrapWorkers::drop`.
            while !stop.load(Ordering::Acquire) {
                let wait_ms = next_discover_wait_ms(&mut wait_schedule);
                watch_topology_once(
                    &stop,
                    &controller,
                    &pool,
                    &cluster_map,
                    (wait_ms, &mut published),
                    &mut retry_schedule,
                );
            }
        })?;
    Ok(handle)
}

pub(super) fn next_discover_wait_ms(schedule: &mut JitterSchedule) -> u64 {
    if schedule.base().is_zero() {
        return 0;
    }
    let ms = schedule.next_interval().as_millis();
    u64::try_from(ms)
        .unwrap_or(MAX_DISCOVER_WAIT_MS)
        .clamp(1, MAX_DISCOVER_WAIT_MS)
}

/// One incremental `/v1/ctrl/watch-delta` step. Publishes to `pool` whenever the shared map's
/// revision moved past `published`, including advances applied by other local consumers.
fn watch_topology_once(
    stop: &AtomicBool,
    controller: &ControllerClient,
    pool: &AgentPool,
    cluster_map: &SharedClusterMap,
    (step_wait, published): (u64, &mut u64),
    retry_schedule: &mut JitterSchedule,
) {
    if cluster_map.sync(controller, step_wait).is_err() {
        sleep_interruptible(stop, retry_schedule.next_interval());
        return;
    }
    cluster_map.read(|state| {
        if state.is_loaded()
            && state.revision() != *published
            && state.publish_to_pool(pool).is_ok()
        {
            *published = state.revision();
        }
    });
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
    let mut schedule = JitterSchedule::new_default(poll);
    let handle = thread::Builder::new()
        .name("gamja-pki-renew".into())
        .spawn(move || {
            let mut first_wait = true;
            // Acquire pairs with the Release store in `BootstrapWorkers::drop`.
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
                let expires_at_secs = cfg.pki.read().expires_at_secs;
                let wait_dur = next_renewal_wait(
                    &mut schedule,
                    &mut first_wait,
                    expires_at_secs,
                    cfg.renew_before_secs,
                    now_secs(),
                );
                sleep_interruptible(&cfg.stop, wait_dur);
            }
        })?;
    Ok(handle)
}

pub(super) fn next_renewal_wait(
    schedule: &mut JitterSchedule,
    first_wait: &mut bool,
    expires_at_secs: u64,
    renew_before_secs: u64,
    now_secs: u64,
) -> Duration {
    let raw_wait = if *first_wait {
        *first_wait = false;
        schedule.initial_phase()
    } else {
        schedule.next_bounded_interval()
    };
    let renew_at_secs = expires_at_secs.saturating_sub(renew_before_secs);
    let until_renewal_secs = renew_at_secs.saturating_sub(now_secs);
    if until_renewal_secs > 0 {
        raw_wait.min(Duration::from_secs(until_renewal_secs))
    } else {
        raw_wait
    }
}

fn cert_needs_renewal(pki: &RwLock<PkiMaterial>, renew_before_secs: u64) -> bool {
    let expires_at = pki.read().expires_at_secs;
    expires_at.saturating_sub(now_secs()) <= renew_before_secs
}
