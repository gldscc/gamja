//! Configuration for `gamja-gw-nfs` (TOML + environment overrides + explicit CIDR allowlist).

use ipnet::IpNet;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{BootstrapConfig, BootstrapMode, pki::DEFAULT_RENEW_BEFORE_SECS};
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: usize = 128 * 1024;

/// Parsed allowed peer lists: exact IP addresses and `(network, prefix_len)` CIDRs.
pub type AllowedPeers = (Vec<IpAddr>, Vec<(IpAddr, u8)>);

fn default_bind() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 2049))
}
fn default_metrics_bind() -> Option<SocketAddr> {
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9090)))
}
fn default_allowed_peers() -> Vec<String> {
    vec!["127.0.0.1/32".to_owned(), "::1/128".to_owned()]
}
const fn default_dataset() -> u64 {
    1
}
const fn default_true() -> bool {
    true
}
const fn default_connections() -> usize {
    32
}
const fn default_clients() -> usize {
    128
}
const fn default_states() -> usize {
    1024
}
const fn default_io_bytes() -> u32 {
    64 * 1024
}
const fn default_replay_bytes() -> usize {
    4 * 1024 * 1024
}
const fn default_lease_secs() -> u64 {
    90
}
const fn default_drain_secs() -> u64 {
    30
}
const fn default_agent_wait_secs() -> u64 {
    30
}

/// Optional TOML bootstrap settings (`GAMJA_CONTROLLER` / `GAMJA_AGENT` env takes precedence).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapSettings {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controller_seeds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pki_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_file: Option<PathBuf>,
}

/// Top-level configuration for `gamja-gw-nfs`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NfsGatewayConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    /// Dataset ID used for NFS persistent lease/client state (`nfs-<dataset>`).
    #[serde(default = "default_dataset")]
    pub state_dataset: u64,
    /// Optional root export dataset served at `/` alongside catalog shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_dataset: Option<u64>,
    /// Explicit peer IP or CIDR allowlist (e.g. `["127.0.0.1/32", "10.0.0.0/8"]`).
    #[serde(default = "default_allowed_peers")]
    pub allowed_peers: Vec<String>,
    #[serde(default = "default_true")]
    pub root_squash: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub cross_inode_write_groups: bool,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_clients")]
    pub max_clients: usize,
    #[serde(default = "default_states")]
    pub max_states: usize,
    #[serde(default = "default_io_bytes")]
    pub max_io_bytes: u32,
    #[serde(default = "default_replay_bytes")]
    pub max_replay_bytes: usize,
    #[serde(default = "default_lease_secs")]
    pub lease_seconds: u64,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
}

impl Default for NfsGatewayConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            metrics_bind: default_metrics_bind(),
            state_dataset: default_dataset(),
            root_dataset: None,
            allowed_peers: default_allowed_peers(),
            root_squash: true,
            read_only: false,
            cross_inode_write_groups: false,
            max_connections: default_connections(),
            max_clients: default_clients(),
            max_states: default_states(),
            max_io_bytes: default_io_bytes(),
            max_replay_bytes: default_replay_bytes(),
            lease_seconds: default_lease_secs(),
            drain_timeout_seconds: default_drain_secs(),
            agent_wait_seconds: default_agent_wait_secs(),
            bootstrap: None,
        }
    }
}

impl NfsGatewayConfig {
    pub fn read(path: &Path) -> Result<Self> {
        let mut raw = Vec::new();
        File::open(path)?
            .take((MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(Error::InvalidArgument(
                "gamja-gw-nfs config exceeds 128 KiB",
            ));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::InvalidArgument("gamja-gw-nfs config must be UTF-8"))?;
        let mut cfg: Self = toml::from_str(text)
            .map_err(|_| Error::InvalidArgument("invalid gamja-gw-nfs TOML config"))?;
        cfg.apply_env_with(|k| std::env::var(k).ok())?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut cfg = Self::default();
        cfg.apply_env_with(get)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        if let Some(v) = non_empty(&get, "GAMJA_NFS_BIND") {
            self.bind = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_NFS_BIND"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_METRICS_BIND") {
            if matches!(v.as_str(), "off" | "none" | "disabled") {
                self.metrics_bind = None;
            } else {
                self.metrics_bind = Some(
                    v.parse()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_METRICS_BIND"))?,
                );
            }
        }
        if let Some(v) = non_empty(&get, "GAMJA_NFS_DATASET") {
            let ds = v
                .parse::<u64>()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_NFS_DATASET"))?;
            self.state_dataset = ds;
            self.root_dataset = Some(ds);
        }
        if let Some(v) = non_empty(&get, "GAMJA_NFS_STATE_DATASET") {
            self.state_dataset = v
                .parse::<u64>()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_NFS_STATE_DATASET"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_NFS_ALLOWED_PEERS") {
            self.allowed_peers = v
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(v) = non_empty(&get, "GAMJA_NFS_ROOT_SQUASH") {
            self.root_squash = parse_bool(&v)?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_NFS_READ_ONLY") {
            self.read_only = parse_bool(&v)?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_NFS_LEASE_SECS") {
            self.lease_seconds = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_NFS_LEASE_SECS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_DRAIN_TIMEOUT_SECS") {
            self.drain_timeout_seconds = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_DRAIN_TIMEOUT_SECS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_AGENT_WAIT_SECS") {
            self.agent_wait_seconds = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_AGENT_WAIT_SECS"))?;
        }
        if non_empty(&get, "GAMJA_CONTROLLER").is_some() || non_empty(&get, "GAMJA_AGENT").is_some()
        {
            let boot = BootstrapConfig::from_env_with(&get)?;
            self.bootstrap = Some(from_bootstrap_config(boot));
        }
        Ok(())
    }

    pub fn parse_allowed_peers(&self) -> Result<AllowedPeers> {
        if self.allowed_peers.is_empty() || self.allowed_peers.len() > 256 {
            return Err(Error::InvalidArgument(
                "gamja-gw-nfs requires 1..=256 allowed_peers entries",
            ));
        }
        let mut exact = Vec::new();
        let mut cidrs = Vec::new();
        for entry in &self.allowed_peers {
            if let Ok(ip) = entry.parse::<IpAddr>() {
                exact.push(ip);
            } else if let Ok(net) = entry.parse::<IpNet>() {
                cidrs.push((net.network(), net.prefix_len()));
            } else {
                return Err(Error::InvalidArgument(
                    "allowed_peers entries must be valid IP addresses or CIDRs",
                ));
            }
        }
        Ok((exact, cidrs))
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        let Some(boot) = &self.bootstrap else {
            return BootstrapConfig::from_env();
        };
        let has_ctrl = !boot.controller_seeds.is_empty();
        let has_agent = boot.agent_addr.is_some();
        match (has_ctrl, has_agent) {
            (true, true) => Err(Error::InvalidArgument(
                "controller_seeds and agent_addr are mutually exclusive",
            )),
            (false, false) => Err(Error::InvalidArgument(
                "must configure either GAMJA_CONTROLLER or GAMJA_AGENT",
            )),
            (true, false) => Ok(BootstrapConfig {
                mode: BootstrapMode::Cluster {
                    controller_seeds: boot.controller_seeds.clone(),
                    join_token: boot.join_token.as_ref().map(|t| Zeroizing::new(t.clone())),
                    pki_dir: boot
                        .pki_dir
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(transport::DEFAULT_PKI_DIR)),
                    node_id: boot
                        .node_id
                        .clone()
                        .unwrap_or_else(|| "gamja-gw-nfs".to_owned()),
                    dns_names: Vec::new(),
                    ip_addrs: Vec::new(),
                    renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
                    discover_wait_ms: 10_000,
                    background_poll_interval: Duration::from_secs(5),
                },
            }),
            (false, true) => {
                let agent_addr = boot.agent_addr.clone().expect("checked");
                let _ = transport::bootstrap::parse_direct_agent_endpoint(&agent_addr)?;
                let bearer_token = if let Some(tok) = &boot.agent_token {
                    Some(Zeroizing::new(tok.clone()))
                } else if let Some(file) = &boot.agent_token_file {
                    Some(Zeroizing::new(transport::control::read_token(file)?))
                } else {
                    None
                };
                Ok(BootstrapConfig {
                    mode: BootstrapMode::DirectAgent {
                        agent_addr,
                        tls_dir: boot.tls_dir.clone(),
                        bearer_token,
                    },
                })
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.parse_allowed_peers()?;
        if self.state_dataset == u64::MAX
            || self.root_dataset.is_some_and(|d| d == u64::MAX)
            || self.max_connections == 0
            || self.max_connections > 128
            || self.max_clients == 0
            || self.max_clients > 4096
            || self.max_states == 0
            || self.max_states > 16384
            || self.max_io_bytes == 0
            || self.max_io_bytes > 1024 * 1024
            || self.max_replay_bytes > 16 * 1024 * 1024
            || self.lease_seconds == 0
            || self.lease_seconds > 3600
            || !(5..=600).contains(&self.drain_timeout_seconds)
        {
            return Err(Error::InvalidArgument("invalid gamja-gw-nfs limits"));
        }
        if let Some(metrics) = self.metrics_bind
            && metrics.port() != 0
            && self.bind.port() != 0
            && metrics.port() == self.bind.port()
            && (metrics.ip() == self.bind.ip()
                || metrics.ip().is_unspecified()
                || self.bind.ip().is_unspecified())
        {
            return Err(Error::InvalidArgument(
                "NFS bind and metrics_bind cannot share a port",
            ));
        }
        if self.bootstrap.is_some() {
            let _ = self.build_bootstrap_config()?;
        }
        Ok(())
    }
}

fn from_bootstrap_config(boot: BootstrapConfig) -> BootstrapSettings {
    match boot.mode {
        BootstrapMode::Cluster {
            controller_seeds,
            join_token,
            pki_dir,
            node_id,
            ..
        } => BootstrapSettings {
            controller_seeds,
            join_token: join_token.map(|t| t.to_string()),
            pki_dir: Some(pki_dir),
            node_id: Some(node_id),
            agent_addr: None,
            tls_dir: None,
            agent_token: None,
            agent_token_file: None,
        },
        BootstrapMode::DirectAgent {
            agent_addr,
            tls_dir,
            bearer_token,
        } => BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent_addr),
            tls_dir,
            agent_token: bearer_token.map(|t| t.to_string()),
            agent_token_file: None,
        },
    }
}

fn non_empty(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_bool(raw: &str) -> Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(Error::InvalidArgument("invalid boolean env value")),
    }
}
