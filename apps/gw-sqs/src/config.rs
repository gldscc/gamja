//! Configuration for stateless `gamja-gw-sqs` (TOML + environment overrides).

use gateway_kit::{
    BaseConfig, BaseSpec, BaseView, BaseViewMut, EnvReader, RuntimeLimits, default_agent_wait_secs,
    default_connections, default_drain_secs, default_metrics_bind,
    default_security_max_staleness_secs, default_timeout_secs, default_true, load_env,
    loopback_addr, read_config, resolve_relative_path,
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
/// Minimal identity authority settings for SigV4/STS verification.
pub type AuthSettings = auth::OriginAuthFileSettings;

const fn default_bind() -> SocketAddr {
    loopback_addr(8085)
}
fn default_region() -> String {
    "us-east-1".to_owned()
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
const fn default_clock_skew_secs() -> u64 {
    300
}

/// Optional declarative authz bootstrap & staleness settings for `gamja-gw-sqs`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzSettings {
    #[serde(default)]
    pub bootstrap_file: Option<PathBuf>,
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

/// Top-level configuration for `gamja-gw-sqs`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SqsGatewayConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_true")]
    pub require_sigv4: bool,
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
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default = "default_clock_skew_secs")]
    pub max_clock_skew_seconds: u64,
}

impl Default for SqsGatewayConfig {
    fn default() -> Self {
        let base = BaseConfig::with_bind(default_bind());
        let runtime = RuntimeLimits::with_blocking_workers(default_blocking_workers());
        Self {
            bind: base.bind,
            metrics_bind: base.metrics_bind,
            region: default_region(),
            require_sigv4: true,
            auth: AuthSettings::default(),
            authz: AuthzSettings::default(),
            bootstrap: base.bootstrap,
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            max_body_bytes: default_max_body_bytes(),
            request_timeout_seconds: default_timeout_secs(),
            drain_timeout_seconds: base.drain_timeout_seconds,
            agent_wait_seconds: base.agent_wait_seconds,
            max_clock_skew_seconds: default_clock_skew_secs(),
        }
    }
}

impl SqsGatewayConfig {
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
            &BaseSpec::SQS,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::SQS.invalid_toml_err.into()))
            },
            |base, cfg| {
                if let Some(ref mut bootstrap) = cfg.authz.bootstrap_file {
                    resolve_relative_path(base, bootstrap);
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
        self.base_mut().apply_env(&env, &BaseSpec::SQS)?;
        env.set_str("GAMJA_SQS_REGION", &mut self.region);
        env.apply_authz_env(
            &mut self.authz.bootstrap_file,
            &mut self.authz.security_max_staleness_secs,
        )?;
        env.apply_origin_security_env(
            &[gamja_env::PUBLIC_ORIGIN],
            &mut self.auth.public_origin,
            &mut self.auth.allow_insecure_loopback,
            &mut self.auth.trusted_proxy_ips,
            &mut self.auth.trusted_proxy_cidrs,
        )?;
        env.set_parsed(
            "GAMJA_SQS_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_SQS_MAX_CONNECTIONS",
        )?;
        env.set_parsed(
            "GAMJA_SQS_MAX_BLOCKING_WORKERS",
            &mut self.max_blocking_workers,
            "invalid GAMJA_SQS_MAX_BLOCKING_WORKERS",
        )?;
        env.set_bool("GAMJA_SQS_REQUIRE_SIGV4", &mut self.require_sigv4)?;
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base()
            .build_bootstrap_config(BaseSpec::SQS.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        if self.region.is_empty() || self.region.len() > 64 {
            return Err(Error::InvalidArgument("invalid AWS region".into()));
        }
        if self.authz.security_max_staleness_secs == 0 {
            return Err(Error::InvalidArgument(
                "authz.security_max_staleness_secs must be positive".into(),
            ));
        }
        self.auth.to_auth_config()?;
        if self.max_connections == 0
            || self.max_connections > 512
            || self.max_active_requests == 0
            || self.max_active_requests > 512
            || !(4096..=64 * 1024 * 1024).contains(&self.max_body_bytes)
            || self.request_timeout_seconds == 0
        {
            return Err(Error::InvalidArgument(
                BaseSpec::SQS.invalid_limits_err.into(),
            ));
        }
        self.runtime_limits()
            .validate(128, BaseSpec::SQS.invalid_limits_err)?;
        self.base().validate(&BaseSpec::SQS)
    }
}
