//! `gamja-agent` configuration: TOML + typed environment overrides (zero implicit formatting).

mod domains;
mod env;
mod helpers;
mod replication;
mod settings;
mod zero_knob;

pub use domains::{
    AgentDatasetConfig, AgentIdentityConfig, AgentNetworkConfig, AgentSecurityConfig,
    StoragePlacementSettings, StorageZeroKnobOverrides,
};
pub use helpers::{derive_replica_id, encode_hex, parse_hex16};
pub use replication::{ReplicationConfig, ReplicationPeer, ReplicationRole};
pub use settings::{
    BlockConfig, ClusterConfig, EcSettings, GcSettings, MemoryLimits, MicroStoreDiskSettings,
    NfsRootConfig, StaticTlsPem, StorageSettings,
};
pub use zero_knob::{
    ZeroKnobRuntimeTuning, resolve_zero_knob_limits, resolve_zero_knob_limits_from,
};

use contracts::{replication::ReplicaId, secret::REDACTED, validation::MAX_CONFIG_BYTES};
use domains::{
    validate_agent_datasets, validate_agent_identity, validate_agent_network,
    validate_agent_security,
};
use gateway_kit::{
    default_drain_secs, default_metrics_bind, default_true, default_workers, loopback_addr,
    read_bounded_utf8_config,
};
use helpers::{read_pem_file, read_token_file, resolve};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{BootstrapConfig, BootstrapMode};
use zeroize::Zeroizing;

pub(super) fn default_node_id() -> String {
    "gamja-agent".to_owned()
}
pub(super) const fn default_rpc_bind() -> SocketAddr {
    loopback_addr(7000)
}
pub(super) const fn default_heartbeat_ms() -> u64 {
    5_000
}

/// Top-level `gamja-agent` configuration.
#[derive(Clone, Deserialize, Serialize)]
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
        let text = read_bounded_utf8_config(
            path,
            MAX_CONFIG_BYTES,
            "agent config exceeds 256 KiB",
            "agent config must be valid UTF-8",
        )?;
        let mut cfg: Self = toml::from_str(&text)
            .map_err(|e| Error::invalid_input("invalid gamja-agent TOML configuration", e))?;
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

    /// Snapshot the node identity, rack, replica ID, and expected pool settings.
    pub fn identity(&self) -> AgentIdentityConfig {
        AgentIdentityConfig {
            node_id: self.node_id.clone(),
            rack: self.rack.clone(),
            replica_id: self.replica_id,
            expected_pool_id: self.expected_pool_id.clone(),
        }
    }

    /// Apply a cohesive [`AgentIdentityConfig`] block.
    pub fn with_identity(mut self, identity: AgentIdentityConfig) -> Self {
        self.node_id = identity.node_id;
        self.rack = identity.rack;
        self.replica_id = identity.replica_id;
        self.expected_pool_id = identity.expected_pool_id;
        self
    }

    /// Snapshot the RPC/metrics bind, heartbeat, and worker/drain runtime bounds.
    pub fn network(&self) -> AgentNetworkConfig {
        AgentNetworkConfig {
            rpc_bind: self.rpc_bind,
            advertise_addr: self.advertise_addr.clone(),
            metrics_bind: self.metrics_bind,
            heartbeat_interval_ms: self.heartbeat_interval_ms,
            max_blocking_workers: self.max_blocking_workers,
            drain_timeout_seconds: self.drain_timeout_seconds,
        }
    }

    /// Apply a cohesive [`AgentNetworkConfig`] block.
    pub fn with_network(mut self, network: AgentNetworkConfig) -> Self {
        self.rpc_bind = network.rpc_bind;
        self.advertise_addr = network.advertise_addr;
        self.metrics_bind = network.metrics_bind;
        self.heartbeat_interval_ms = network.heartbeat_interval_ms;
        self.max_blocking_workers = network.max_blocking_workers;
        self.drain_timeout_seconds = network.drain_timeout_seconds;
        self
    }

    /// Snapshot the standalone TLS/bearer-token and console admin settings.
    pub fn security(&self) -> AgentSecurityConfig {
        AgentSecurityConfig {
            tls_dir: self.tls_dir.clone(),
            token: self.token.clone(),
            token_file: self.token_file.clone(),
            allow_console_admin: self.allow_console_admin,
        }
    }

    /// Apply a cohesive [`AgentSecurityConfig`] block.
    pub fn with_security(mut self, security: AgentSecurityConfig) -> Self {
        self.tls_dir = security.tls_dir;
        self.token = security.token;
        self.token_file = security.token_file;
        self.allow_console_admin = security.allow_console_admin;
        self
    }

    /// Snapshot the devices, approval directory, join candidates, and bucket/share settings.
    pub fn datasets(&self) -> AgentDatasetConfig {
        AgentDatasetConfig {
            devices: self.devices.clone(),
            approval_directory: self.approval_directory.clone(),
            join_candidates: self.join_candidates.clone(),
            buckets_enabled: self.buckets_enabled,
            shares_enabled: self.shares_enabled,
            buckets: self.buckets.clone(),
        }
    }

    /// Apply a cohesive [`AgentDatasetConfig`] block.
    pub fn with_datasets(mut self, datasets: AgentDatasetConfig) -> Self {
        self.devices = datasets.devices;
        self.approval_directory = datasets.approval_directory;
        self.join_candidates = datasets.join_candidates;
        self.buckets_enabled = datasets.buckets_enabled;
        self.shares_enabled = datasets.shares_enabled;
        self.buckets = datasets.buckets;
        self
    }

    pub fn validate(&self) -> Result<()> {
        validate_agent_identity(
            &self.node_id,
            &self.rack,
            self.replica_id,
            self.expected_pool_id.as_deref(),
        )?;
        self.limits.build()?;
        self.gc.validate()?;
        self.ec.validate()?;
        self.storage.validate()?;
        if self.storage.small_object_threshold_bytes > pool::blob::MAX_SMALL_BYTES
            || self.storage.journal_wait_ms > 2000
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent worker, drain, heartbeat, or storage settings",
            ));
        }
        validate_agent_datasets(&self.devices, &self.join_candidates, &self.buckets)?;
        validate_agent_network(
            self.rpc_bind,
            self.metrics_bind,
            self.heartbeat_interval_ms,
            self.max_blocking_workers,
            self.drain_timeout_seconds,
        )?;
        validate_agent_security(
            self.rpc_bind,
            self.cluster.is_some(),
            self.tls_dir.as_deref(),
            self.token.is_some(),
            self.token_file.is_some(),
        )?;
        if let Some(cluster) = &self.cluster {
            cluster.validate()?;
        }
        if let Some(nfs) = &self.nfs_root {
            nfs.validate()?;
        }
        if let Some(block) = &self.block {
            block.validate()?;
        }
        if let Some(repl) = &self.replication {
            repl.validate(&self.node_id, &self.rack, self.has_tls(), &self.devices)?;
        }
        Ok(())
    }
}

impl fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentConfig")
            .field("node_id", &self.node_id)
            .field("rack", &self.rack)
            .field("replica_id", &self.replica_id)
            .field("devices", &self.devices)
            .field("approval_directory", &self.approval_directory)
            .field("expected_pool_id", &self.expected_pool_id)
            .field("rpc_bind", &self.rpc_bind)
            .field("advertise_addr", &self.advertise_addr)
            .field("metrics_bind", &self.metrics_bind)
            .field("heartbeat_interval_ms", &self.heartbeat_interval_ms)
            .field("limits", &self.limits)
            .field("storage", &self.storage)
            .field("gc", &self.gc)
            .field("ec", &self.ec)
            .field("max_blocking_workers", &self.max_blocking_workers)
            .field("drain_timeout_seconds", &self.drain_timeout_seconds)
            .field("join_candidates", &self.join_candidates)
            .field("cluster", &self.cluster)
            .field("tls_dir", &self.tls_dir)
            .field("token", &self.token.as_ref().map(|_| REDACTED))
            .field("token_file", &self.token_file)
            .field("allow_console_admin", &self.allow_console_admin)
            .field("buckets_enabled", &self.buckets_enabled)
            .field("shares_enabled", &self.shares_enabled)
            .field("buckets", &self.buckets)
            .field("nfs_root", &self.nfs_root)
            .field("block", &self.block)
            .field("replication", &self.replication)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_config_debug_redacts_token_and_cluster_join_token() {
        let mut cfg: AgentConfig = toml::from_str("devices = [\"/tmp/dev0.img\"]\n").unwrap();
        cfg.token = Some("agent-loopback-bearer-secret-7777".into());
        cfg.cluster = Some(ClusterConfig {
            controller_seeds: vec!["https://127.0.0.1:7443".into()],
            join_token: Some("gjt1.agent.join.secret.8888".into()),
            pki_dir: PathBuf::from("/var/lib/gamja/pki"),
            dns_names: Vec::new(),
            ip_addrs: Vec::new(),
            renew_before_secs: 3600,
        });
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("agent-loopback-bearer-secret-7777"));
        assert!(!dbg.contains("gjt1.agent.join.secret.8888"));
    }

    #[test]
    fn agent_config_read_preserves_toml_parse_context() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("agent.toml");
        std::fs::write(
            &cfg_path,
            "devices = [\"/tmp/a.img\"]\nunknown_field = 42\n",
        )
        .unwrap();
        let err = AgentConfig::read(&cfg_path).unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("invalid gamja-agent TOML configuration"),
            "{msg}"
        );
        assert!(msg.contains("unknown_field"), "{msg}");
    }
}
