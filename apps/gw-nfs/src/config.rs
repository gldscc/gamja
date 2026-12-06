//! Configuration for `gamja-gw-nfs` (TOML + environment overrides + explicit CIDR allowlist).

use gateway_kit::{
    BaseConfig, BaseSpec, BaseView, BaseViewMut, EnvReader, default_agent_wait_secs,
    default_connections, default_drain_secs, default_metrics_bind, default_true, load_env,
    loopback_addr, read_config,
};
use ipnet::IpNet;
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
};
use transport::BootstrapConfig;

const BASE_SPEC: BaseSpec = BaseSpec {
    service_name: "gamja-gw-nfs",
    bind_env_key: gamja_env::NFS_BIND,
    invalid_bind_err: "invalid GAMJA_NFS_BIND",
    config_too_large_err: "gamja-gw-nfs config exceeds 128 KiB",
    config_utf8_err: "gamja-gw-nfs config must be UTF-8",
    invalid_toml_err: "invalid gamja-gw-nfs TOML config",
    invalid_limits_err: "invalid gamja-gw-nfs limits",
    port_collision_err: "NFS bind and metrics_bind cannot share a port",
};

/// Parsed allowed peer lists: exact IP addresses and `(network, prefix_len)` CIDRs.
pub type AllowedPeers = (Vec<IpAddr>, Vec<(IpAddr, u8)>);

const fn default_bind() -> SocketAddr {
    loopback_addr(2049)
}
fn default_allowed_peers() -> Vec<String> {
    vec!["127.0.0.1/32".to_owned(), "::1/128".to_owned()]
}
const fn default_dataset() -> u64 {
    1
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
const fn default_security_max_staleness_secs() -> u64 {
    120
}

/// Unified authorization settings (`[authz]` TOML / `GAMJA_AUTHZ_*` + `GAMJA_SECURITY_MAX_STALENESS_SECS`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_file: Option<String>,
    #[serde(default = "default_security_max_staleness_secs")]
    pub security_max_staleness_secs: u64,
}

impl Default for AuthzSettings {
    fn default() -> Self {
        Self {
            bootstrap_file: None,
            security_max_staleness_secs: default_security_max_staleness_secs(),
        }
    }
}

/// Optional TOML bootstrap settings (`GAMJA_CONTROLLER` / `GAMJA_AGENT` env takes precedence).
pub type BootstrapSettings = transport::BootstrapSettings;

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
    /// Optional gateway principal identity enforced against Ransomware Shield quarantine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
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
    #[serde(default)]
    pub authz: AuthzSettings,
}

impl Default for NfsGatewayConfig {
    fn default() -> Self {
        let base = BaseConfig::with_bind(default_bind());
        Self {
            bind: base.bind,
            metrics_bind: base.metrics_bind,
            state_dataset: default_dataset(),
            root_dataset: None,
            principal: None,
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
            drain_timeout_seconds: base.drain_timeout_seconds,
            agent_wait_seconds: base.agent_wait_seconds,
            bootstrap: base.bootstrap,
            authz: AuthzSettings::default(),
        }
    }
}

impl NfsGatewayConfig {
    /// Borrow the shared base gateway settings (`bind`, metrics, drain, agent wait, bootstrap).
    pub fn base(&self) -> BaseView<'_> {
        BaseView {
            bind: self.bind,
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds,
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap.as_ref(),
        }
    }

    /// Materialize an owned [`BaseConfig`] snapshot of the shared base fields.
    pub fn to_base_config(&self) -> BaseConfig {
        self.base().to_owned_config()
    }

    fn base_mut(&mut self) -> BaseViewMut<'_> {
        BaseViewMut {
            bind: &mut self.bind,
            metrics_bind: &mut self.metrics_bind,
            drain_timeout_seconds: &mut self.drain_timeout_seconds,
            agent_wait_seconds: &mut self.agent_wait_seconds,
            bootstrap: &mut self.bootstrap,
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BASE_SPEC,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BASE_SPEC.invalid_toml_err.into()))
            },
            |_, _| {},
            |cfg| cfg.apply_env_with(|k| std::env::var(k).ok()),
            Self::validate,
        )
    }

    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        load_env(get, Self::apply_env_with, Self::validate)
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.base_mut().apply_env(&env, &BASE_SPEC)?;
        if let Some(ds) = env.parse::<u64>(gamja_env::NFS_DATASET, "invalid GAMJA_NFS_DATASET")? {
            self.state_dataset = ds;
            self.root_dataset = Some(ds);
        }
        env.set_parsed(
            "GAMJA_NFS_STATE_DATASET",
            &mut self.state_dataset,
            "invalid GAMJA_NFS_STATE_DATASET",
        )?;
        env.set_csv("GAMJA_NFS_ALLOWED_PEERS", &mut self.allowed_peers);
        env.set_bool("GAMJA_NFS_ROOT_SQUASH", &mut self.root_squash)?;
        env.set_bool("GAMJA_NFS_READ_ONLY", &mut self.read_only)?;
        if let Some(principal) = env.get("GAMJA_NFS_PRINCIPAL") {
            self.principal = Some(principal);
        }
        env.set_parsed(
            "GAMJA_NFS_LEASE_SECS",
            &mut self.lease_seconds,
            "invalid GAMJA_NFS_LEASE_SECS",
        )?;
        if let Some(path) = env.get("GAMJA_AUTHZ_BOOTSTRAP_FILE") {
            self.authz.bootstrap_file = Some(path);
        }
        env.set_parsed(
            "GAMJA_SECURITY_MAX_STALENESS_SECS",
            &mut self.authz.security_max_staleness_secs,
            "invalid GAMJA_SECURITY_MAX_STALENESS_SECS",
        )
    }

    pub fn parse_allowed_peers(&self) -> Result<AllowedPeers> {
        if self.allowed_peers.is_empty() || self.allowed_peers.len() > 256 {
            return Err(Error::InvalidArgument(
                "gamja-gw-nfs requires 1..=256 allowed_peers entries".into(),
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
                    "allowed_peers entries must be valid IP addresses or CIDRs".into(),
                ));
            }
        }
        Ok((exact, cidrs))
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base().build_bootstrap_config(BASE_SPEC.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        self.parse_allowed_peers()?;
        if let Some(principal) = &self.principal {
            contracts::security_shield::validate_non_empty_text(
                principal,
                contracts::security_shield::MAX_SHIELD_ID_BYTES,
                "invalid gamja-gw-nfs principal",
            )?;
        }
        if self.state_dataset == model::DatasetId::SYSTEM.0
            || self
                .root_dataset
                .is_some_and(|d| d == model::DatasetId::SYSTEM.0)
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
            || self.authz.security_max_staleness_secs == 0
            || self.authz.security_max_staleness_secs > 86_400
        {
            return Err(Error::InvalidArgument(BASE_SPEC.invalid_limits_err.into()));
        }
        self.base().validate(&BASE_SPEC)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_defaults_env_overrides_and_base_validation() {
        let legacy: NfsGatewayConfig = toml::from_str("").unwrap();
        assert_eq!(legacy.bind, loopback_addr(2049));
        assert_eq!(legacy.to_base_config().drain_timeout_seconds, 30);
        legacy.validate().unwrap();
        assert!(toml::from_str::<NfsGatewayConfig>("unknown_key = 1\n").is_err());

        let from_env = NfsGatewayConfig::from_env_with(|k| match k {
            gamja_env::NFS_BIND => Some("127.0.0.1:2050".into()),
            gamja_env::METRICS_BIND => Some("off".into()),
            gamja_env::DRAIN_TIMEOUT_SECS => Some("60".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(from_env.bind, loopback_addr(2050));
        assert_eq!(from_env.metrics_bind, None);
        assert_eq!(from_env.drain_timeout_seconds, 60);
    }
}
