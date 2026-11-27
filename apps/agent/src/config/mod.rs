//! `gamja-agent` configuration: TOML + typed environment overrides (zero implicit formatting).

mod env;
mod helpers;
mod replication;
mod settings;
mod zero_knob;

pub use helpers::{derive_replica_id, encode_hex, parse_hex16};
pub use replication::{ReplicationConfig, ReplicationPeer, ReplicationRole};
pub use settings::{
    BlockConfig, ClusterConfig, EcSettings, GcSettings, MemoryLimits, MicroStoreDiskSettings,
    NfsRootConfig, StaticTlsPem, StorageSettings,
};
pub use zero_knob::{
    ZeroKnobRuntimeTuning, resolve_zero_knob_limits, resolve_zero_knob_limits_from,
};

use contracts::replication::ReplicaId;
use helpers::{
    MAX_CONFIG_BYTES, default_true, read_pem_file, read_token_file, resolve, valid_domain_id,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{BootstrapConfig, BootstrapMode};
use zeroize::Zeroizing;

pub(super) fn default_node_id() -> String {
    "gamja-agent".to_owned()
}
pub(super) fn default_rpc_bind() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 7000))
}
pub(super) fn default_metrics_bind() -> Option<SocketAddr> {
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9090)))
}
pub(super) const fn default_workers() -> usize {
    4
}
pub(super) const fn default_drain_secs() -> u64 {
    30
}
pub(super) const fn default_heartbeat_ms() -> u64 {
    5_000
}

/// Top-level `gamja-agent` configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default)]
    pub rack: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replica_id: Option<ReplicaId>,
    pub devices: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_directory: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pool_id: Option<String>,
    #[serde(default = "default_rpc_bind")]
    pub rpc_bind: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise_addr: Option<String>,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_heartbeat_ms")]
    pub heartbeat_interval_ms: u64,
    #[serde(default)]
    pub limits: MemoryLimits,
    #[serde(default)]
    pub storage: StorageSettings,
    #[serde(default)]
    pub gc: GcSettings,
    #[serde(default)]
    pub ec: EcSettings,
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default)]
    pub join_candidates: Vec<PathBuf>,
    /// Optional Cluster Mode (`GAMJA_CONTROLLER` + `GAMJA_JOIN_TOKEN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<ClusterConfig>,
    /// Optional standalone static mTLS directory (`ca.crt`, `tls.crt`, `tls.key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    /// Optional loopback bearer token (standalone single-node dev / direct mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Optional path to a file holding the loopback bearer token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    /// Allow `PeerRole::Console` to invoke `/v1/agent/admin` in direct standalone mode.
    #[serde(default)]
    pub allow_console_admin: bool,
    #[serde(default = "default_true")]
    pub buckets_enabled: bool,
    #[serde(default = "default_true")]
    pub shares_enabled: bool,
    #[serde(default)]
    pub buckets: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nfs_root: Option<NfsRootConfig>,
    #[serde(default)]
    pub block: Option<BlockConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication: Option<ReplicationConfig>,
}

impl AgentConfig {
    /// Load TOML config from `path`, resolve relative paths, apply env overrides, and validate.
    pub fn read(path: &Path) -> Result<Self> {
        let mut raw = Vec::new();
        File::open(path)?
            .take((MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(Error::InvalidArgument("agent config exceeds 256 KiB"));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::InvalidArgument("agent config must be valid UTF-8"))?;
        let mut cfg: Self = toml::from_str(text)
            .map_err(|_| Error::InvalidArgument("invalid gamja-agent TOML configuration"))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        cfg.resolve_paths(base);
        cfg.apply_env_with(|k| std::env::var(k).ok())?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn resolve_paths(&mut self, base: &Path) {
        for dev in &mut self.devices {
            *dev = resolve(base, dev);
        }
        if let Some(dir) = &mut self.approval_directory {
            *dir = resolve(base, dir);
        }
        for candidate in &mut self.join_candidates {
            *candidate = resolve(base, candidate);
        }
        if let Some(dir) = &mut self.tls_dir {
            *dir = resolve(base, dir);
        }
        if let Some(tok) = &mut self.token_file {
            *tok = resolve(base, tok);
        }
        if let Some(cluster) = &mut self.cluster {
            cluster.pki_dir = resolve(base, &cluster.pki_dir);
        }
        if let Some(repl) = &mut self.replication {
            repl.resolve_paths(base);
        }
    }

    pub fn has_tls(&self) -> bool {
        self.cluster.is_some() || self.tls_dir.is_some()
    }

    pub fn expected_group(&self) -> Result<Option<[u8; 16]>> {
        self.expected_pool_id
            .as_deref()
            .map(parse_hex16)
            .transpose()
    }

    pub fn read_bearer_token(&self) -> Result<Option<Zeroizing<String>>> {
        if let Some(token) = &self.token {
            return Ok(Some(Zeroizing::new(token.clone())));
        }
        if let Some(path) = &self.token_file {
            return Ok(Some(read_token_file(path)?));
        }
        Ok(None)
    }

    pub fn read_static_tls(&self) -> Result<Option<StaticTlsPem>> {
        let Some(dir) = &self.tls_dir else {
            return Ok(None);
        };
        Ok(Some(StaticTlsPem {
            ca: read_pem_file(&dir.join("ca.crt"))?,
            cert: read_pem_file(&dir.join("tls.crt"))?,
            key: read_pem_file(&dir.join("tls.key"))?,
        }))
    }

    pub fn build_bootstrap_config(&self) -> Result<Option<BootstrapConfig>> {
        let Some(cluster) = &self.cluster else {
            return Ok(None);
        };
        let mut ip_addrs = cluster.ip_addrs.clone();
        if !self.rpc_bind.ip().is_unspecified() {
            let ip_str = self.rpc_bind.ip().to_string();
            if !ip_addrs.contains(&ip_str) {
                ip_addrs.push(ip_str);
            }
        }
        if ip_addrs.is_empty() {
            ip_addrs.push("127.0.0.1".to_owned());
        }
        Ok(Some(BootstrapConfig {
            mode: BootstrapMode::Cluster {
                controller_seeds: cluster.controller_seeds.clone(),
                join_token: cluster
                    .join_token
                    .as_ref()
                    .map(|t| Zeroizing::new(t.clone())),
                pki_dir: cluster.pki_dir.clone(),
                node_id: self.node_id.clone(),
                dns_names: cluster.dns_names.clone(),
                ip_addrs,
                renew_before_secs: cluster.renew_before_secs,
                discover_wait_ms: 5_000,
                background_poll_interval: Duration::from_secs(5),
            },
        }))
    }

    pub fn validate(&self) -> Result<()> {
        transport::pki::validate_node_id(&self.node_id)?;
        if !self.rack.is_empty() && !valid_domain_id(&self.rack) {
            return Err(Error::InvalidArgument("invalid rack identifier"));
        }
        if let Some(id) = self.replica_id {
            id.validate()?;
        }
        self.expected_group()?;
        self.limits.build()?;
        self.gc.validate()?;
        self.ec.validate()?;
        self.storage.validate()?;
        if self.devices.is_empty()
            || self.devices.len() > 32
            || self.devices.iter().collect::<BTreeSet<_>>().len() != self.devices.len()
        {
            return Err(Error::InvalidArgument(
                "gamja-agent requires 1..=32 distinct device/image paths",
            ));
        }
        if self.max_blocking_workers == 0
            || self.max_blocking_workers > 16
            || !(5..=600).contains(&self.drain_timeout_seconds)
            || !(100..=60_000).contains(&self.heartbeat_interval_ms)
            || self.storage.small_object_threshold_bytes > pool::blob::MAX_SMALL_BYTES
            || self.storage.journal_wait_ms > 2000
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent worker, drain, heartbeat, or storage settings",
            ));
        }
        if self.cluster.is_some() && self.tls_dir.is_some() {
            return Err(Error::InvalidArgument(
                "cluster mode (GAMJA_CONTROLLER) and static tls_dir are mutually exclusive",
            ));
        }
        if self.rpc_bind.ip().is_multicast() {
            return Err(Error::InvalidArgument("rpc_bind cannot be multicast"));
        }
        if !self.has_tls() {
            if !self.rpc_bind.ip().is_loopback() {
                return Err(Error::InvalidArgument(
                    "non-loopback gamja-agent rpc_bind requires mTLS (GAMJA_CONTROLLER or GAMJA_TLS_DIR)",
                ));
            }
            if self.token.is_none() && self.token_file.is_none() {
                return Err(Error::InvalidArgument(
                    "loopback plaintext gamja-agent requires token or token_file (GAMJA_AGENT_TOKEN)",
                ));
            }
        }
        if let Some(cluster) = &self.cluster {
            if cluster.controller_seeds.is_empty() {
                return Err(Error::InvalidArgument(
                    "cluster.controller_seeds must not be empty",
                ));
            }
            if !cluster.pki_dir.is_absolute() {
                return Err(Error::InvalidArgument(
                    "cluster.pki_dir must be an absolute path",
                ));
            }
            for ip in &cluster.ip_addrs {
                ip.parse::<IpAddr>()
                    .map_err(|_| Error::InvalidArgument("invalid IP in cluster.ip_addrs"))?;
            }
        }
        if let Some(dir) = &self.tls_dir
            && !dir.is_absolute()
        {
            return Err(Error::InvalidArgument("tls_dir must be an absolute path"));
        }
        if self.buckets.len() > 128 || self.buckets.values().any(|&d| d == u64::MAX) {
            return Err(Error::InvalidArgument("invalid seeded bucket table"));
        }
        if let Some(nfs) = &self.nfs_root
            && (nfs.dataset == u64::MAX || nfs.root_mode.is_some_and(|m| m > 0o7777))
        {
            return Err(Error::InvalidArgument("invalid nfs_root settings"));
        }
        if let Some(block) = &self.block {
            if let Some(writer) = &block.local_writer {
                parse_hex16(writer)?;
            }
            if let Some(admin) = &block.admin_identity {
                parse_hex16(admin)?;
            }
            if let Some(cold) = &block.cold {
                cold.resolve()?;
            }
        }
        if let Some(repl) = &self.replication {
            repl.validate(&self.node_id, &self.rack, self.has_tls(), &self.devices)?;
        }
        if let Some(metrics_bind) = self.metrics_bind
            && metrics_bind.port() != 0
            && self.rpc_bind.port() != 0
            && metrics_bind.port() == self.rpc_bind.port()
            && (metrics_bind.ip() == self.rpc_bind.ip()
                || metrics_bind.ip().is_unspecified()
                || self.rpc_bind.ip().is_unspecified())
        {
            return Err(Error::InvalidArgument(
                "rpc_bind and metrics_bind cannot share a port",
            ));
        }
        if self.join_candidates.len() > 32
            || self.join_candidates.iter().collect::<BTreeSet<_>>().len()
                != self.join_candidates.len()
        {
            return Err(Error::InvalidArgument("invalid join_candidates list"));
        }
        Ok(())
    }
}
