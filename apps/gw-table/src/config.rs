//! Configuration for stateless `gamja-gw-table` (TOML + environment overrides).

use contracts::secret::REDACTED;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use transport::{
    BootstrapConfig, EnvReader, default_agent_wait_secs, default_connections, default_drain_secs,
    default_metrics_bind, default_timeout_secs, default_true,
    gateway::{
        GatewayBaseConfig, GatewayBaseSpec, GatewayBaseView, GatewayBaseViewMut,
        GatewayRuntimeLimits, load_gateway_config_from_env, read_gateway_config_file,
    },
    loopback_addr, resolve_relative_path, split_csv_entries,
};

const BASE_SPEC: GatewayBaseSpec = GatewayBaseSpec {
    service_name: "gamja-gw-table",
    bind_env_key: "GAMJA_TABLE_BIND",
    invalid_bind_err: "invalid GAMJA_TABLE_BIND",
    config_too_large_err: "gamja-gw-table config exceeds 128 KiB",
    config_utf8_err: "gamja-gw-table config must be UTF-8",
    invalid_toml_err: "invalid gamja-gw-table TOML config",
    invalid_limits_err: "invalid gamja-gw-table resource limits",
    port_collision_err: "table gateway bind and metrics_bind cannot share a port",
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
#[derive(Clone, Deserialize, Serialize)]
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

impl fmt::Debug for StaticTableCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticTableCredential")
            .field("access_key", &self.access_key)
            .field("secret_key", &REDACTED)
            .field("tables", &self.tables)
            .field("read", &self.read)
            .field("write", &self.write)
            .field("policy_json", &self.policy_json)
            .finish()
    }
}

/// Minimal authority settings so `gamja-gw-table` can verify STS/OIDC/local-admin credentials.
pub type AuthSettings = auth::OriginAuthFileSettings;

/// Region, SigV4, IAM policy, and identity-authority domain settings for `gamja-gw-table`.
#[derive(Clone, Debug)]
pub struct TableAuthConfig {
    pub region: String,
    pub require_sigv4: bool,
    pub static_credentials: Vec<StaticTableCredential>,
    pub iam_policies: BTreeMap<String, String>,
    pub use_identity_authority: bool,
    pub auth: AuthSettings,
    pub max_clock_skew_seconds: u64,
}

impl Default for TableAuthConfig {
    fn default() -> Self {
        Self {
            region: default_region(),
            require_sigv4: true,
            static_credentials: Vec::new(),
            iam_policies: BTreeMap::new(),
            use_identity_authority: true,
            auth: AuthSettings::default(),
            max_clock_skew_seconds: default_clock_skew_secs(),
        }
    }
}

impl TableAuthConfig {
    pub fn validate(&self) -> Result<()> {
        validate_table_auth(
            &self.region,
            self.require_sigv4,
            self.use_identity_authority,
            &self.auth,
            &self.static_credentials,
        )
    }
}

/// Connection, admission, body-size, RCU/WCU, burst, and directory-cache limits for `gamja-gw-table`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableThroughputLimits {
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub max_body_bytes: usize,
    pub request_timeout_seconds: u64,
    pub default_rcu: u64,
    pub default_wcu: u64,
    pub burst_seconds: u64,
    pub directory_cache_capacity: usize,
}

impl Default for TableThroughputLimits {
    fn default() -> Self {
        Self {
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            max_body_bytes: default_max_body_bytes(),
            request_timeout_seconds: default_timeout_secs(),
            default_rcu: 0,
            default_wcu: 0,
            burst_seconds: default_burst_secs(),
            directory_cache_capacity: default_directory_cache_capacity(),
        }
    }
}

impl TableThroughputLimits {
    pub fn validate(&self, err_msg: &'static str) -> Result<()> {
        if self.max_connections == 0
            || self.max_connections > 512
            || self.max_active_requests == 0
            || self.max_active_requests > 256
            || !(4096..=64 * 1024 * 1024).contains(&self.max_body_bytes)
            || self.request_timeout_seconds == 0
            || self.burst_seconds == 0
            || self.burst_seconds > 300
            || self.directory_cache_capacity == 0
            || self.directory_cache_capacity > 1_048_576
        {
            return Err(Error::InvalidArgument(err_msg));
        }
        Ok(())
    }
}

fn validate_table_auth(
    region: &str,
    require_sigv4: bool,
    use_identity_authority: bool,
    auth: &AuthSettings,
    static_credentials: &[StaticTableCredential],
) -> Result<()> {
    if region.is_empty() || region.len() > 64 {
        return Err(Error::InvalidArgument("invalid AWS region"));
    }
    if use_identity_authority {
        auth.to_auth_config()?;
    }
    if require_sigv4 && !use_identity_authority && static_credentials.is_empty() {
        return Err(Error::InvalidArgument(
            "gamja-gw-table requires use_identity_authority or static_credentials",
        ));
    }
    Ok(())
}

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
        let base = GatewayBaseConfig::with_bind(default_bind());
        let runtime = GatewayRuntimeLimits::with_blocking_workers(default_blocking_workers());
        let auth_cfg = TableAuthConfig::default();
        let throughput = TableThroughputLimits::default();
        Self {
            bind: base.bind,
            metrics_bind: base.metrics_bind,
            work_directory: default_work_dir(),
            region: auth_cfg.region,
            require_sigv4: auth_cfg.require_sigv4,
            static_credentials: auth_cfg.static_credentials,
            iam_policies: auth_cfg.iam_policies,
            use_identity_authority: auth_cfg.use_identity_authority,
            auth: auth_cfg.auth,
            bootstrap: base.bootstrap,
            max_connections: throughput.max_connections,
            max_active_requests: throughput.max_active_requests,
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            max_body_bytes: throughput.max_body_bytes,
            request_timeout_seconds: throughput.request_timeout_seconds,
            drain_timeout_seconds: base.drain_timeout_seconds,
            agent_wait_seconds: base.agent_wait_seconds,
            max_clock_skew_seconds: auth_cfg.max_clock_skew_seconds,
            default_rcu: throughput.default_rcu,
            default_wcu: throughput.default_wcu,
            burst_seconds: throughput.burst_seconds,
            directory_cache_capacity: throughput.directory_cache_capacity,
        }
    }
}

impl TableGatewayConfig {
    /// Borrow the shared base gateway settings (`bind`, metrics, drain, agent wait, bootstrap).
    pub fn base(&self) -> GatewayBaseView<'_> {
        GatewayBaseView {
            bind: self.bind,
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds,
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap.as_ref(),
        }
    }

    /// Materialize an owned [`GatewayBaseConfig`] snapshot of the shared base fields.
    pub fn to_base_config(&self) -> GatewayBaseConfig {
        self.base().to_owned_config()
    }

    /// Return the shared async runtime worker limits.
    pub const fn runtime_limits(&self) -> GatewayRuntimeLimits {
        GatewayRuntimeLimits::new(self.max_blocking_workers, self.io_worker_threads)
    }

    /// Snapshot the region, SigV4, IAM policy, and identity-authority settings.
    pub fn auth_config(&self) -> TableAuthConfig {
        TableAuthConfig {
            region: self.region.clone(),
            require_sigv4: self.require_sigv4,
            static_credentials: self.static_credentials.clone(),
            iam_policies: self.iam_policies.clone(),
            use_identity_authority: self.use_identity_authority,
            auth: self.auth.clone(),
            max_clock_skew_seconds: self.max_clock_skew_seconds,
        }
    }

    /// Apply a cohesive [`TableAuthConfig`] block.
    pub fn with_auth_config(mut self, auth_cfg: TableAuthConfig) -> Self {
        self.region = auth_cfg.region;
        self.require_sigv4 = auth_cfg.require_sigv4;
        self.static_credentials = auth_cfg.static_credentials;
        self.iam_policies = auth_cfg.iam_policies;
        self.use_identity_authority = auth_cfg.use_identity_authority;
        self.auth = auth_cfg.auth;
        self.max_clock_skew_seconds = auth_cfg.max_clock_skew_seconds;
        self
    }

    /// Snapshot the connection, body-size, RCU/WCU, burst, and cache-capacity limits.
    pub const fn throughput_limits(&self) -> TableThroughputLimits {
        TableThroughputLimits {
            max_connections: self.max_connections,
            max_active_requests: self.max_active_requests,
            max_body_bytes: self.max_body_bytes,
            request_timeout_seconds: self.request_timeout_seconds,
            default_rcu: self.default_rcu,
            default_wcu: self.default_wcu,
            burst_seconds: self.burst_seconds,
            directory_cache_capacity: self.directory_cache_capacity,
        }
    }

    /// Apply a cohesive [`TableThroughputLimits`] block.
    pub const fn with_throughput_limits(mut self, limits: TableThroughputLimits) -> Self {
        self.max_connections = limits.max_connections;
        self.max_active_requests = limits.max_active_requests;
        self.max_body_bytes = limits.max_body_bytes;
        self.request_timeout_seconds = limits.request_timeout_seconds;
        self.default_rcu = limits.default_rcu;
        self.default_wcu = limits.default_wcu;
        self.burst_seconds = limits.burst_seconds;
        self.directory_cache_capacity = limits.directory_cache_capacity;
        self
    }

    fn base_mut(&mut self) -> GatewayBaseViewMut<'_> {
        GatewayBaseViewMut {
            bind: &mut self.bind,
            metrics_bind: &mut self.metrics_bind,
            drain_timeout_seconds: &mut self.drain_timeout_seconds,
            agent_wait_seconds: &mut self.agent_wait_seconds,
            bootstrap: &mut self.bootstrap,
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_gateway_config_file(
            path,
            &BASE_SPEC,
            |text| {
                toml::from_str(text).map_err(|_| Error::InvalidArgument(BASE_SPEC.invalid_toml_err))
            },
            |base, cfg| resolve_relative_path(base, &mut cfg.work_directory),
            |cfg| cfg.apply_env_with(|k| std::env::var(k).ok()),
            Self::validate,
        )
    }

    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        load_gateway_config_from_env(get, Self::apply_env_with, Self::validate)
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.base_mut().apply_env(&env, &BASE_SPEC)?;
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
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base().build_bootstrap_config(BASE_SPEC.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        validate_table_auth(
            &self.region,
            self.require_sigv4,
            self.use_identity_authority,
            &self.auth,
            &self.static_credentials,
        )?;
        self.throughput_limits()
            .validate(BASE_SPEC.invalid_limits_err)?;
        self.runtime_limits()
            .validate(128, BASE_SPEC.invalid_limits_err)?;
        self.base().validate(&BASE_SPEC)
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

    #[test]
    fn table_domain_sub_configs_validate_and_round_trip() {
        let mut limits = TableThroughputLimits::default();
        limits.validate("bad").unwrap();
        limits.burst_seconds = 0;
        assert!(limits.validate("bad").is_err());

        let custom = TableThroughputLimits {
            max_connections: 64,
            default_rcu: 100,
            default_wcu: 50,
            ..TableThroughputLimits::default()
        };
        let cfg = TableGatewayConfig::default().with_throughput_limits(custom);
        assert_eq!(cfg.throughput_limits(), custom);
        cfg.validate().unwrap();

        let bad_auth = TableAuthConfig {
            region: String::new(),
            ..TableAuthConfig::default()
        };
        assert!(bad_auth.validate().is_err());
    }

    #[test]
    fn static_table_credential_debug_redacts_secret_key() {
        let cred = StaticTableCredential {
            access_key: "AKIATABLEEXAMPLE".into(),
            secret_key: "super-secret-dynamodb-key-9999".into(),
            tables: vec!["orders".into()],
            read: true,
            write: true,
            policy_json: None,
        };
        let cred_dbg = format!("{cred:?}");
        assert!(cred_dbg.contains("AKIATABLEEXAMPLE"));
        assert!(cred_dbg.contains(REDACTED));
        assert!(!cred_dbg.contains("super-secret-dynamodb-key-9999"));

        let cfg = TableGatewayConfig {
            static_credentials: vec![cred],
            ..TableGatewayConfig::default()
        };
        let cfg_dbg = format!("{cfg:?}");
        assert!(cfg_dbg.contains(REDACTED));
        assert!(!cfg_dbg.contains("super-secret-dynamodb-key-9999"));
    }
}
