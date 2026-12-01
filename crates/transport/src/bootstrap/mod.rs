//! Unified node bootstrap (`GAMJA_CONTROLLER` + `GAMJA_JOIN_TOKEN` Cluster Mode vs
//! `GAMJA_AGENT` Direct Single-Node Mode), [`PinnedCaVerifier`] anti-MITM TLS verifier,
//! atomic `0600` PKI persistence, background cert renewal, and dynamic [`AgentPool`] discovery.

mod config;
mod pinned_tls;
mod pki_files;
mod settings;

#[cfg(test)]
mod tests;

pub use crate::tls::{
    https_client_config_with_ca, https_client_config_with_verifier, parse_cert_chain,
    parse_root_cert_store, parse_server_name, ring_crypto_provider,
};
pub use config::{BootstrapConfig, BootstrapMode};
pub use pinned_tls::{PinnedCaVerifier, parse_direct_agent_endpoint, pinned_tls_client_config};
pub(crate) use pinned_tls::{parse_https_origin, pinned_https_post_json, resolve_first_addr};
use pki_files::load_existing_pki;
pub use pki_files::{PkiMaterial, write_pki_files_atomic};
pub use settings::BootstrapSettings;

use crate::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    control::{ControllerClient, read_file},
    pki::{JoinToken, cert_pem_sha256_pin, unix_now_secs},
};
use constant_time_eq::constant_time_eq_32;
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, DiscoverRequest, MAX_DISCOVER_WAIT_MS, ReplicaGroupRecord},
    replication::ReplicaRole,
};
use model::{Error, Result, RwLockExt};
use std::{
    net::{SocketAddr, ToSocketAddrs},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use zeroize::Zeroizing;

/// Default PKI directory for cluster-enrolled mTLS materials.
pub const DEFAULT_PKI_DIR: &str = "/run/gamja/pki";

/// Optional callback invoked whenever background mTLS renewal writes fresh certificates,
/// allowing servers (`gamja-agent`, `gamja-controller`) to call `ServerHandle::reload_tls`.
pub type TlsReloadCallback = Arc<dyn Fn(&[u8], &[u8], &[u8]) -> Result<()> + Send + Sync>;

/// Which mode is active on a running [`BootstrapHandle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveBootstrapMode {
    Cluster,
    DirectAgent,
}

/// Active bootstrap runtime holding the hot-updated [`AgentPool`], optional [`ControllerClient`],
/// live PKI material, and background discovery + cert renewal workers.
pub struct BootstrapHandle {
    mode: ActiveBootstrapMode,
    agent_pool: AgentPool,
    controller: Option<ControllerClient>,
    pki: Option<Arc<RwLock<PkiMaterial>>>,
    dns_names: Vec<String>,
    ip_addrs: Vec<String>,
    on_tls_reload: Option<TlsReloadCallback>,
    stop: Arc<AtomicBool>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl BootstrapHandle {
    pub fn mode(&self) -> ActiveBootstrapMode {
        self.mode
    }

    pub fn agent_pool(&self) -> &AgentPool {
        &self.agent_pool
    }

    pub fn controller(&self) -> Option<&ControllerClient> {
        self.controller.as_ref()
    }

    pub fn pki(&self) -> Option<PkiMaterial> {
        self.pki.as_ref().map(|lock| lock.read_or_recover().clone())
    }

    /// Force an immediate discovery poll against `gamja-controller` and update `AgentPool`.
    pub fn sync_discovery_now(&self) -> Result<u64> {
        let Some(ctrl) = &self.controller else {
            return Ok(self.agent_pool.revision());
        };
        let reply = ctrl.discover(&DiscoverRequest {
            since_revision: 0,
            wait_timeout_ms: 0,
        })?;
        let endpoints = agents_to_endpoints_with_groups(&reply.agents, &reply.replica_groups);
        self.agent_pool
            .replace_endpoints(reply.revision, endpoints)?;
        Ok(reply.revision)
    }

    /// Force an immediate live mTLS certificate renewal, atomic disk write, and hot TLS reload.
    pub fn renew_now(&self) -> Result<PkiMaterial> {
        let Some(ctrl) = &self.controller else {
            return Err(Error::InvalidArgument(
                "certificate renewal is only available in cluster mode",
            ));
        };
        let Some(pki_slot) = &self.pki else {
            return Err(Error::InvalidArgument("no PKI material loaded"));
        };
        renew_and_reload(
            ctrl,
            pki_slot,
            &self.agent_pool,
            &self.dns_names,
            &self.ip_addrs,
            self.on_tls_reload.as_ref(),
        )
    }

    /// Stop background discovery and certificate renewal threads cleanly.
    pub fn shutdown(mut self) {
        self.stop_workers();
    }

    fn stop_workers(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for BootstrapHandle {
    fn drop(&mut self) {
        self.stop_workers();
    }
}

/// Bootstrap a Gamja workload (`gamja-agent`, gateway, `gamja-console`, `gamja-csi`) in either
/// **Cluster Mode** (`GAMJA_CONTROLLER`) or **Direct Single-Node Mode** (`GAMJA_AGENT`).
pub fn bootstrap(
    config: BootstrapConfig,
    on_tls_reload: Option<TlsReloadCallback>,
) -> Result<BootstrapHandle> {
    match config.mode {
        BootstrapMode::DirectAgent {
            agent_addr,
            tls_dir,
            bearer_token,
        } => {
            let resolved_addr = if let Ok(addr) = agent_addr.parse::<SocketAddr>() {
                addr
            } else {
                let (h, p) = parse_direct_agent_endpoint(&agent_addr)?;
                resolve_first_addr(&h, p)?
            };
            let pool_cfg = if let Some(dir) = tls_dir {
                let ca = read_file(&dir.join("ca.crt"), 128 * 1024)?;
                let cert = read_file(&dir.join("tls.crt"), 128 * 1024)?;
                let key = read_file(&dir.join("tls.key"), 128 * 1024)?;
                let mut cfg = AgentPoolConfig::mtls(&ca, &cert, &key)?;
                if let Some(tok) = bearer_token {
                    cfg = cfg.with_token(tok.as_str());
                }
                cfg
            } else {
                let token = bearer_token.ok_or(Error::InvalidArgument(
                    "loopback GAMJA_AGENT without GAMJA_TLS_DIR requires GAMJA_AGENT_TOKEN",
                ))?;
                AgentPoolConfig::loopback(token.as_str())
            };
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
        } => {
            let pki_material = match load_existing_pki(&pki_dir)? {
                Some(existing) => existing,
                None => {
                    let raw_token = join_token.ok_or(Error::InvalidArgument(
                        "missing persisted PKI files in GAMJA_PKI_DIR and no GAMJA_JOIN_TOKEN provided",
                    ))?;
                    let parsed = JoinToken::parse(&raw_token)?;
                    let (reply, keypair) = ControllerClient::enroll_with_token(
                        &controller_seeds,
                        &parsed,
                        &node_id,
                        dns_names.clone(),
                        ip_addrs.clone(),
                    )?;
                    // Double-check returned CA bundle matches the token's SHA-256 pin before persisting.
                    let returned_pin = cert_pem_sha256_pin(reply.ca_cert_pem.as_bytes())?;
                    if !constant_time_eq_32(&returned_pin, &parsed.ca_sha256_pin) {
                        return Err(Error::Unauthorized);
                    }
                    write_pki_files_atomic(
                        &pki_dir,
                        reply.ca_cert_pem.as_bytes(),
                        reply.cert_pem.as_bytes(),
                        keypair.key_pem.as_bytes(),
                    )?;
                    PkiMaterial {
                        pki_dir: pki_dir.clone(),
                        ca_pem: reply.ca_cert_pem.into_bytes(),
                        cert_pem: reply.cert_pem.into_bytes(),
                        key_pem: Zeroizing::new(keypair.key_pem.as_bytes().to_vec()),
                        expires_at_secs: reply.expires_at_ms / 1_000,
                    }
                }
            };

            let controller = ControllerClient::connect_mtls(
                controller_seeds,
                &pki_material.ca_pem,
                &pki_material.cert_pem,
                &pki_material.key_pem,
            )?;
            let pool_cfg = AgentPoolConfig::mtls(
                &pki_material.ca_pem,
                &pki_material.cert_pem,
                &pki_material.key_pem,
            )?;

            // Initial non-blocking discovery snapshot to populate AgentPool immediately.
            let initial_reply = controller.discover(&DiscoverRequest {
                since_revision: 0,
                wait_timeout_ms: 0,
            })?;
            let initial_endpoints = agents_to_endpoints_with_groups(
                &initial_reply.agents,
                &initial_reply.replica_groups,
            );
            let agent_pool = AgentPool::new(initial_endpoints.clone(), pool_cfg)?;
            if initial_reply.revision > 0 || !initial_reply.replica_groups.is_empty() {
                let _ = agent_pool.replace_topology(
                    initial_reply.revision,
                    initial_endpoints,
                    &initial_reply.replica_groups,
                );
            }

            let pki_slot = Arc::new(RwLock::new(pki_material));
            let stop = Arc::new(AtomicBool::new(false));
            let mut workers = Vec::with_capacity(2);

            // Background dynamic discovery watcher thread.
            {
                let stop = stop.clone();
                let ctrl = controller.clone();
                let pool = agent_pool.clone();
                let mut rev = initial_reply.revision;
                let wait_ms = discover_wait_ms.min(MAX_DISCOVER_WAIT_MS);
                let handle =
                    thread::Builder::new()
                        .name("gamja-discover".into())
                        .spawn(move || {
                            while !stop.load(Ordering::Relaxed) {
                                let step_wait = wait_ms.min(500);
                                match ctrl.discover(&DiscoverRequest {
                                    since_revision: rev,
                                    wait_timeout_ms: step_wait,
                                }) {
                                    Ok(reply) => {
                                        if reply.revision > rev {
                                            rev = reply.revision;
                                            let eps = agents_to_endpoints_with_groups(
                                                &reply.agents,
                                                &reply.replica_groups,
                                            );
                                            let _ = pool.replace_topology(
                                                rev,
                                                eps,
                                                &reply.replica_groups,
                                            );
                                        }
                                    }
                                    Err(_) => {
                                        sleep_interruptible(&stop, Duration::from_millis(250));
                                    }
                                }
                            }
                        })?;
                workers.push(handle);
            }

            // Background certificate renewal thread.
            {
                let stop = stop.clone();
                let ctrl = controller.clone();
                let pool = agent_pool.clone();
                let pki = pki_slot.clone();
                let dns = dns_names.clone();
                let ips = ip_addrs.clone();
                let cb = on_tls_reload.clone();
                let poll = background_poll_interval.max(Duration::from_millis(100));
                let handle = thread::Builder::new()
                    .name("gamja-pki-renew".into())
                    .spawn(move || {
                        while !stop.load(Ordering::Relaxed) {
                            let needs_renew = {
                                let guard = pki.read_or_recover();
                                let now = unix_now_secs();
                                guard.expires_at_secs.saturating_sub(now) <= renew_before_secs
                            };
                            if needs_renew {
                                let _ =
                                    renew_and_reload(&ctrl, &pki, &pool, &dns, &ips, cb.as_ref());
                            }
                            sleep_interruptible(&stop, poll);
                        }
                    })?;
                workers.push(handle);
            }

            Ok(BootstrapHandle {
                mode: ActiveBootstrapMode::Cluster,
                agent_pool,
                controller: Some(controller),
                pki: Some(pki_slot),
                dns_names,
                ip_addrs,
                on_tls_reload,
                stop,
                workers,
            })
        }
    }
}

fn renew_and_reload(
    controller: &ControllerClient,
    pki_slot: &Arc<RwLock<PkiMaterial>>,
    agent_pool: &AgentPool,
    dns_names: &[String],
    ip_addrs: &[String],
    on_tls_reload: Option<&TlsReloadCallback>,
) -> Result<PkiMaterial> {
    let (reply, keypair) = controller.renew(dns_names.to_vec(), ip_addrs.to_vec())?;
    let pki_dir = pki_slot.read_or_recover().pki_dir.clone();
    write_pki_files_atomic(
        &pki_dir,
        reply.ca_cert_pem.as_bytes(),
        reply.cert_pem.as_bytes(),
        keypair.key_pem.as_bytes(),
    )?;
    let next = PkiMaterial {
        pki_dir,
        ca_pem: reply.ca_cert_pem.into_bytes(),
        cert_pem: reply.cert_pem.into_bytes(),
        key_pem: Zeroizing::new(keypair.key_pem.as_bytes().to_vec()),
        expires_at_secs: reply.expires_at_ms / 1_000,
    };
    controller.reload_tls(&next.ca_pem, &next.cert_pem, &next.key_pem)?;
    agent_pool.reload_tls(&next.ca_pem, &next.cert_pem, &next.key_pem)?;
    if let Some(callback) = on_tls_reload {
        callback(&next.cert_pem, &next.key_pem, &next.ca_pem)?;
    }
    let mut guard = pki_slot.write_or_recover();
    *guard = next.clone();
    Ok(next)
}

fn sleep_interruptible(stop: &AtomicBool, total: Duration) {
    let step = Duration::from_millis(50);
    let mut remaining = total;
    while !remaining.is_zero() && !stop.load(Ordering::Relaxed) {
        let nap = remaining.min(step);
        // Dedicated OS-thread TLS bootstrap/rotation backoff loop.
        #[allow(clippy::disallowed_methods)]
        thread::sleep(nap);
        remaining = remaining.saturating_sub(nap);
    }
}

/// Convert controller `AgentRecord`s into deterministic [`AgentEndpoint`] entries for [`AgentPool`].
pub fn agents_to_endpoints(agents: &[AgentRecord]) -> Vec<AgentEndpoint> {
    agents_to_endpoints_with_groups(agents, &[])
}

/// Convert controller `AgentRecord`s + authoritative `ReplicaGroupRecord`s into deterministic
/// [`AgentEndpoint`] entries for [`AgentPool`], prioritizing the current group leader Primary
/// and deprioritizing stale/fenced or sub-quorum fail-closed endpoints.
pub fn agents_to_endpoints_with_groups(
    agents: &[AgentRecord],
    replica_groups: &[ReplicaGroupRecord],
) -> Vec<AgentEndpoint> {
    let mut endpoints = Vec::with_capacity(agents.len());
    for rec in agents {
        let addr = rec.rpc_addr.parse::<SocketAddr>().ok().or_else(|| {
            rec.rpc_addr
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
        });
        let Some(address) = addr else {
            continue;
        };
        let group = replica_groups
            .iter()
            .find(|g| g.members.contains(&rec.replica_id));
        let is_primary = match group {
            Some(g) => !g.sub_quorum_fail_closed && g.leader_replica == rec.replica_id,
            None => !matches!(rec.role, ReplicaRole::Follower),
        };
        let ready = matches!(rec.node_state, NodeState::Active | NodeState::Cordoned);
        endpoints.push(AgentEndpoint {
            node_id: rec.node_id.clone(),
            replica_id: Some(rec.replica_id),
            address,
            is_primary,
            ready,
        });
    }
    endpoints.sort_by(|a, b| {
        (!a.is_primary)
            .cmp(&(!b.is_primary))
            .then_with(|| (!a.ready).cmp(&(!b.ready)))
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    endpoints
}
