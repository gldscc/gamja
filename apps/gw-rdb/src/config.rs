//! Configuration for stateless `gamja-gw-rdb` (`:5432` PostgreSQL v3 + `:8086` RDS Data API + `:9090` probes).

use gateway_kit::{
    BaseConfig, BaseSpec, BaseView, BaseViewMut, EnvReader, RuntimeLimits, check_distinct_port,
    default_agent_wait_secs, default_connections, default_drain_secs, default_metrics_bind,
    default_timeout_secs, load_env, loopback_addr, read_config, resolve_relative_path,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};
use transport::BootstrapConfig;

/// Optional TOML bootstrap block (`GAMJA_CONTROLLER` / `GAMJA_AGENT` overrides).
pub type BootstrapSettings = transport::BootstrapSettings;
/// Minimal identity authority settings for SigV4/STS/IAM verification.
pub type AuthSettings = auth::OriginAuthFileSettings;

const fn default_pg_bind() -> SocketAddr {
    loopback_addr(5432)
}
const fn default_data_api_bind() -> SocketAddr {
    loopback_addr(8086)
}
fn default_region() -> String {
    "us-east-1".to_owned()
}
fn default_cluster() -> String {
    "default".to_owned()
}
const fn default_active_requests() -> usize {
    64
}
const fn default_blocking_workers() -> usize {
    32
}
const fn default_max_body_bytes() -> usize {
    20 * 1024 * 1024
}
const DEFAULT_MAX_INFLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_INFLIGHT_BODY_BYTES_CEILING: usize = 256 * 1024 * 1024;
const DEFAULT_BODY_READ_TIMEOUT_SECS: u64 = 10;
const fn default_clock_skew_secs() -> u64 {
    300
}

/// Optional declarative authz bootstrap & staleness settings for `gamja-gw-rdb`.
pub type AuthzSettings = gateway_kit::AuthzSettings;

/// Client authentication mode for `:5432` PostgreSQL `SSLRequest` TLS upgrades.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PgTlsMode {
    /// Standard direct pgwire TLS (server cert + key; no client certificate required).
    #[default]
    Direct,
    /// Upstream mTLS behind `gamja-edge` (requires cluster CA and `PeerRole::Edge` client cert).
    EdgeMtls,
}

impl std::str::FromStr for PgTlsMode {
    type Err = &'static str;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "direct" => Ok(Self::Direct),
            "edge_mtls" | "edge-mtls" => Ok(Self::EdgeMtls),
            _ => Err("expected \"direct\" or \"edge_mtls\""),
        }
    }
}

/// Optional TLS / Edge mTLS configuration for `:5432` PostgreSQL `SSLRequest` upgrade.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PgTlsSettings {
    #[serde(default)]
    pub mode: PgTlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
}

impl PgTlsSettings {
    /// Validate that TLS files match the configured [`PgTlsMode`] fail-closed.
    pub fn validate(&self) -> Result<()> {
        match self.mode {
            PgTlsMode::Direct => {
                if self.ca_file.is_some() {
                    return Err(Error::InvalidArgument(
                        "pg_tls.ca_file requires pg_tls.mode = \"edge_mtls\"".into(),
                    ));
                }
                if self.cert_file.is_some() != self.key_file.is_some() {
                    return Err(Error::InvalidArgument(
                        "pg_tls.cert_file and pg_tls.key_file must both be set or both omitted"
                            .into(),
                    ));
                }
                Ok(())
            }
            PgTlsMode::EdgeMtls => {
                if self.cert_file.is_none() || self.key_file.is_none() || self.ca_file.is_none() {
                    return Err(Error::InvalidArgument(
                        "pg_tls.mode = \"edge_mtls\" requires pg_tls.cert_file, pg_tls.key_file, and pg_tls.ca_file"
                            .into(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Top-level configuration for `gamja-gw-rdb`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RdbGatewayConfig {
    /// `:5432` PostgreSQL v3 `pgwire` TCP listener address.
    #[serde(default = "default_pg_bind", alias = "pg_addr")]
    pub bind: SocketAddr,
    /// `:8086` AWS RDS Data API (`RDSDataService`) HTTP/1.1 listener address.
    #[serde(default = "default_data_api_bind", alias = "data_api_addr")]
    pub data_api_bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_cluster")]
    pub cluster: String,
    /// Optional `gamja-id` Secrets Manager endpoint URL for resolving RDS Data API `secretArn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_vault_url: Option<String>,
    #[serde(default)]
    pub pg_tls: PgTlsSettings,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default)]
    pub authz: AuthzSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_active_requests")]
    pub max_active_requests: usize,
    #[serde(default = "default_blocking_workers")]
    pub max_blocking_workers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_inflight_body_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_read_timeout_seconds: Option<u64>,
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default = "default_clock_skew_secs")]
    pub max_clock_skew_seconds: u64,
}

impl Default for RdbGatewayConfig {
    fn default() -> Self {
        let base = BaseConfig::with_bind(default_pg_bind());
        let runtime = RuntimeLimits::with_blocking_workers(default_blocking_workers());
        Self {
            bind: base.bind,
            data_api_bind: default_data_api_bind(),
            metrics_bind: base.metrics_bind,
            region: default_region(),
            cluster: default_cluster(),
            id_vault_url: None,
            pg_tls: PgTlsSettings::default(),
            auth: AuthSettings::default(),
            authz: AuthzSettings::default(),
            bootstrap: base.bootstrap,
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            max_body_bytes: default_max_body_bytes(),
            max_inflight_body_bytes: None,
            body_read_timeout_seconds: None,
            request_timeout_seconds: default_timeout_secs(),
            drain_timeout_seconds: base.drain_timeout_seconds,
            agent_wait_seconds: base.agent_wait_seconds,
            max_clock_skew_seconds: default_clock_skew_secs(),
        }
    }
}

impl RdbGatewayConfig {
    pub fn base(&self) -> BaseView<'_> {
        BaseView {
            bind: self.bind,
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds,
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap.as_ref(),
        }
    }

    pub const fn runtime_limits(&self) -> RuntimeLimits {
        RuntimeLimits::new(self.max_blocking_workers, self.io_worker_threads)
    }

    pub const fn effective_max_inflight_body_bytes(&self) -> usize {
        match self.max_inflight_body_bytes {
            Some(v) => v,
            None => {
                if self.max_body_bytes > DEFAULT_MAX_INFLIGHT_BODY_BYTES {
                    self.max_body_bytes
                } else {
                    DEFAULT_MAX_INFLIGHT_BODY_BYTES
                }
            }
        }
    }

    pub const fn effective_body_read_timeout_seconds(&self) -> u64 {
        match self.body_read_timeout_seconds {
            Some(v) => v,
            None => {
                if self.request_timeout_seconds < DEFAULT_BODY_READ_TIMEOUT_SECS {
                    self.request_timeout_seconds
                } else {
                    DEFAULT_BODY_READ_TIMEOUT_SECS
                }
            }
        }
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
            &BaseSpec::RDB,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::RDB.invalid_toml_err.into()))
            },
            |base, cfg| {
                cfg.authz.resolve_paths(base);
                if let Some(ref mut cert) = cfg.pg_tls.cert_file {
                    resolve_relative_path(base, cert);
                }
                if let Some(ref mut key) = cfg.pg_tls.key_file {
                    resolve_relative_path(base, key);
                }
                if let Some(ref mut ca) = cfg.pg_tls.ca_file {
                    resolve_relative_path(base, ca);
                }
            },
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
        self.base_mut().apply_env(&env, &BaseSpec::RDB)?;
        env.set_parsed(
            gamja_env::RDB_ADDR,
            &mut self.bind,
            "invalid GAMJA_RDB_ADDR",
        )?;
        env.set_parsed(
            gamja_env::RDB_DATA_API_BIND,
            &mut self.data_api_bind,
            "invalid GAMJA_RDB_DATA_API_BIND",
        )?;
        env.set_parsed(
            gamja_env::RDB_DATA_API_ADDR,
            &mut self.data_api_bind,
            "invalid GAMJA_RDB_DATA_API_ADDR",
        )?;
        env.set_str(gamja_env::RDB_REGION, &mut self.region);
        env.set_str(gamja_env::RDB_CLUSTER, &mut self.cluster);
        env.set_opt_str(gamja_env::ID_VAULT_URL, &mut self.id_vault_url);
        env.set_parsed(
            "GAMJA_RDB_TLS_MODE",
            &mut self.pg_tls.mode,
            "invalid GAMJA_RDB_TLS_MODE (expected \"direct\" or \"edge_mtls\")",
        )?;
        if let Some(cert) = env.get("GAMJA_RDB_TLS_CERT") {
            self.pg_tls.cert_file = Some(PathBuf::from(cert));
        }
        if let Some(key) = env.get("GAMJA_RDB_TLS_KEY") {
            self.pg_tls.key_file = Some(PathBuf::from(key));
        }
        if let Some(ca) = env.get("GAMJA_RDB_TLS_CA") {
            self.pg_tls.ca_file = Some(PathBuf::from(ca));
        }
        self.authz.apply_env(&env)?;
        env.apply_origin_security_env(
            &[gamja_env::PUBLIC_ORIGIN],
            &mut self.auth.public_origin,
            &mut self.auth.allow_insecure_loopback,
            &mut self.auth.trusted_proxy_ips,
            &mut self.auth.trusted_proxy_cidrs,
        )?;
        env.set_parsed(
            "GAMJA_RDB_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_RDB_MAX_CONNECTIONS",
        )?;
        env.set_parsed(
            "GAMJA_RDB_MAX_BLOCKING_WORKERS",
            &mut self.max_blocking_workers,
            "invalid GAMJA_RDB_MAX_BLOCKING_WORKERS",
        )?;
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base()
            .build_bootstrap_config(BaseSpec::RDB.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        if self.region.is_empty() || self.region.len() > 64 {
            return Err(Error::InvalidArgument("invalid AWS region".into()));
        }
        if self.cluster.is_empty()
            || self.cluster.len() > 128
            || self.cluster.contains('/')
            || self.cluster.contains(':')
        {
            return Err(Error::InvalidArgument("invalid RDB cluster name".into()));
        }
        if let Some(ref url) = self.id_vault_url {
            transport::http_client::parse_http_url(url)?;
        }
        self.pg_tls.validate()?;
        self.authz.validate()?;
        self.auth.to_auth_config()?;
        if self.max_connections == 0
            || self.max_connections > 512
            || self.max_active_requests == 0
            || self.max_active_requests > 512
            || !(4096..=64 * 1024 * 1024).contains(&self.max_body_bytes)
            || self.request_timeout_seconds == 0
            || self.effective_max_inflight_body_bytes() < self.max_body_bytes
            || self.effective_max_inflight_body_bytes() > MAX_INFLIGHT_BODY_BYTES_CEILING
            || self.effective_body_read_timeout_seconds() == 0
            || self.effective_body_read_timeout_seconds() > self.request_timeout_seconds
        {
            return Err(Error::InvalidArgument(
                BaseSpec::RDB.invalid_limits_err.into(),
            ));
        }
        check_distinct_port(
            self.bind,
            Some(self.data_api_bind),
            "RDB pgwire bind and data_api_bind cannot share a port",
        )?;
        check_distinct_port(
            self.data_api_bind,
            self.metrics_bind,
            "RDB data_api_bind and metrics_bind cannot share a port",
        )?;
        self.runtime_limits()
            .validate(128, BaseSpec::RDB.invalid_limits_err)?;
        self.base().validate(&BaseSpec::RDB)
    }
}
