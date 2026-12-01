//! Configuration for stateless `gamja-gw-table` (TOML + environment overrides).

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use transport::{
    BootstrapConfig, DEFAULT_CONFIG_BYTES, EnvReader, default_agent_wait_secs, default_connections,
    default_drain_secs, default_metrics_bind, default_timeout_secs, default_true, loopback_addr,
    read_bounded_utf8_config, resolve_relative_path, split_csv_entries,
    validate_distinct_metrics_port,
};

/// Optional TOML bootstrap block (env `GAMJA_CONTROLLER` / `GAMJA_AGENT` takes precedence).
pub type BootstrapSettings = transport::BootstrapSettings;

const fn default_bind() -> SocketAddr {
    loopback_addr(8000)
}
fn default_work_dir() -> PathBuf {
    std::env::temp_dir().join("gamja-gw-table-spool")
}
fn default_region() -> String {
    "us-east-1".to_owned()
}
const fn default_active_requests() -> usize {
    32
}
const fn default_blocking_workers() -> usize {
    16
}
const fn default_max_body_bytes() -> usize {
    16 * 1024 * 1024
}
const fn default_clock_skew_secs() -> u64 {
    300
}
const fn default_burst_secs() -> u64 {
    5
}
const fn default_directory_cache_capacity() -> usize {
    crate::gateway::gateway_backend::DEFAULT_LRU_CAP
}

/// Optional static SigV4 credential for direct/dev setups (in addition to `auth::Authority`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaticTableCredential {
    pub access_key: String,
    pub secret_key: String,
    #[serde(default)]
    pub tables: Vec<String>,
    #[serde(default = "default_true")]
    pub read: bool,
    #[serde(default = "default_true")]
    pub write: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_json: Option<String>,
}

/// Minimal authority settings so `gamja-gw-table` can verify STS/OIDC/local-admin credentials.
pub type AuthSettings = auth::OriginAuthFileSettings;

/// Top-level configuration for `gamja-gw-table`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TableGatewayConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_work_dir")]
    pub work_directory: PathBuf,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_true")]
    pub require_sigv4: bool,
    #[serde(default)]
    pub static_credentials: Vec<StaticTableCredential>,
    #[serde(default)]
    pub iam_policies: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub use_identity_authority: bool,
    #[serde(default)]
    pub auth: AuthSettings,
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
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default = "default_clock_skew_secs")]
    pub max_clock_skew_seconds: u64,
    #[serde(default)]
    pub default_rcu: u64,
    #[serde(default)]
    pub default_wcu: u64,
    #[serde(default = "default_burst_secs")]
    pub burst_seconds: u64,
    #[serde(default = "default_directory_cache_capacity")]
    pub directory_cache_capacity: usize,
}

impl Default for TableGatewayConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            metrics_bind: default_metrics_bind(),
            work_directory: default_work_dir(),
            region: default_region(),
            require_sigv4: true,
            static_credentials: Vec::new(),
            iam_policies: BTreeMap::new(),
            use_identity_authority: true,
            auth: AuthSettings::default(),
            bootstrap: None,
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            max_blocking_workers: default_blocking_workers(),
            io_worker_threads: None,
            max_body_bytes: default_max_body_bytes(),
            request_timeout_seconds: default_timeout_secs(),
            drain_timeout_seconds: default_drain_secs(),
            agent_wait_seconds: default_agent_wait_secs(),
            max_clock_skew_seconds: default_clock_skew_secs(),
            default_rcu: 0,
            default_wcu: 0,
            burst_seconds: default_burst_secs(),
            directory_cache_capacity: default_directory_cache_capacity(),
        }
    }
}

impl TableGatewayConfig {
    pub fn read(path: &Path) -> Result<Self> {
        let text = read_bounded_utf8_config(
            path,
            DEFAULT_CONFIG_BYTES,
            "gamja-gw-table config exceeds 128 KiB",
            "gamja-gw-table config must be UTF-8",
        )?;
        let mut cfg: Self = toml::from_str(&text)
            .map_err(|_| Error::InvalidArgument("invalid gamja-gw-table TOML config"))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        resolve_relative_path(base, &mut cfg.work_directory);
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
        let env = EnvReader::new(get);
        env.set_parsed(
            "GAMJA_TABLE_BIND",
            &mut self.bind,
            "invalid GAMJA_TABLE_BIND",
        )?;
        env.set_metrics_bind(&mut self.metrics_bind)?;
        env.set_path("GAMJA_TABLE_WORK_DIR", &mut self.work_directory);
        env.set_str("GAMJA_TABLE_REGION", &mut self.region);
        env.apply_origin_security_env(
            &["GAMJA_PUBLIC_ORIGIN"],
            &mut self.auth.public_origin,
            &mut self.auth.allow_insecure_loopback,
            &mut self.auth.trusted_proxy_ips,
            &mut self.auth.trusted_proxy_cidrs,
        )?;
        env.set_parsed(
            "GAMJA_TABLE_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_TABLE_MAX_CONNECTIONS",
        )?;
        env.set_parsed(
            "GAMJA_TABLE_MAX_BLOCKING_WORKERS",
            &mut self.max_blocking_workers,
            "invalid GAMJA_TABLE_MAX_BLOCKING_WORKERS",
        )?;
        env.apply_drain_and_agent_wait(
            &mut self.drain_timeout_seconds,
            &mut self.agent_wait_seconds,
        )?;
        env.set_bool("GAMJA_TABLE_USE_IDENTITY", &mut self.use_identity_authority)?;
        env.set_bool("GAMJA_TABLE_REQUIRE_SIGV4", &mut self.require_sigv4)?;
        env.set_parsed(
            "GAMJA_TABLE_LRU_CAP",
            &mut self.directory_cache_capacity,
            "invalid GAMJA_TABLE_LRU_CAP",
        )?;
        if let (Some(ak), Some(sk)) = (
            env.get("GAMJA_TABLE_ACCESS_KEY"),
            env.get("GAMJA_TABLE_SECRET_KEY"),
        ) {
            let tables = env
                .get("GAMJA_TABLE_STATIC_TABLES")
                .map(|b| split_csv_entries(&b))
                .unwrap_or_else(|| vec!["*".to_owned()]);
            self.static_credentials.push(StaticTableCredential {
                access_key: ak,
                secret_key: sk,
                tables,
                read: true,
                write: true,
                policy_json: None,
            });
        }
        env.apply_bootstrap_settings(&mut self.bootstrap)
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        BootstrapSettings::resolve(self.bootstrap.as_ref(), "gamja-gw-table")
    }

    pub fn validate(&self) -> Result<()> {
        if self.region.is_empty() || self.region.len() > 64 {
            return Err(Error::InvalidArgument("invalid AWS region"));
        }
        if self.use_identity_authority {
            self.auth.to_auth_config()?;
        }
        if self.require_sigv4 && !self.use_identity_authority && self.static_credentials.is_empty()
        {
            return Err(Error::InvalidArgument(
                "gamja-gw-table requires use_identity_authority or static_credentials",
            ));
        }
        if self.max_connections == 0
            || self.max_connections > 512
            || self.max_active_requests == 0
            || self.max_active_requests > 256
            || self.max_blocking_workers == 0
            || self.max_blocking_workers > 128
            || self.io_worker_threads.is_some_and(|w| w == 0 || w > 64)
            || !(4096..=64 * 1024 * 1024).contains(&self.max_body_bytes)
            || self.request_timeout_seconds == 0
            || !(5..=600).contains(&self.drain_timeout_seconds)
            || self.burst_seconds == 0
            || self.burst_seconds > 300
            || self.directory_cache_capacity == 0
            || self.directory_cache_capacity > 1_048_576
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-gw-table resource limits",
            ));
        }
        validate_distinct_metrics_port(
            self.bind,
            self.metrics_bind,
            "table gateway bind and metrics_bind cannot share a port",
        )?;
        if self.bootstrap.is_some() {
            let _ = self.build_bootstrap_config()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_worker_threads_is_backward_compatible_and_validated() {
        let legacy: TableGatewayConfig = toml::from_str("").expect("empty legacy TOML");
        assert!(legacy.io_worker_threads.is_none());
        legacy.validate().expect("default table config validates");

        let from_json: TableGatewayConfig = serde_json::from_str("{}").expect("empty JSON");
        assert!(from_json.io_worker_threads.is_none());

        let with_override: TableGatewayConfig =
            toml::from_str("io_worker_threads = 6\n").expect("TOML with io_worker_threads");
        assert_eq!(with_override.io_worker_threads, Some(6));
        with_override.validate().expect("override validates");

        let json_override: TableGatewayConfig =
            serde_json::from_str(r#"{"io_worker_threads": 4}"#).expect("JSON with override");
        assert_eq!(json_override.io_worker_threads, Some(4));

        for invalid in [0, 65] {
            let bad = TableGatewayConfig {
                io_worker_threads: Some(invalid),
                ..TableGatewayConfig::default()
            };
            assert!(bad.validate().is_err());
        }
    }
}
