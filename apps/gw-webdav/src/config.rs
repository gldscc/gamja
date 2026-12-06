//! Configuration for stateless `gamja-gw-webdav` (TOML + environment overrides).

use gateway_kit::{
    BaseConfig, BaseSpec, BaseView, BaseViewMut, EnvReader, OriginSecurity, OriginSecurityView,
    OriginSecurityViewMut, RuntimeLimits, default_agent_wait_secs, default_drain_secs,
    default_metrics_bind, default_nfs_host, default_nfs_port, default_public_origin,
    default_workers, load_env, loopback_addr, read_config,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
use transport::BootstrapConfig;

const BASE_SPEC: BaseSpec = BaseSpec {
    service_name: "gamja-gw-webdav",
    bind_env_key: gamja_env::WEBDAV_BIND,
    invalid_bind_err: "invalid GAMJA_WEBDAV_BIND",
    config_too_large_err: "gamja-gw-webdav config exceeds 128 KiB",
    config_utf8_err: "gamja-gw-webdav config must be UTF-8",
    invalid_toml_err: "invalid gamja-gw-webdav TOML config",
    invalid_limits_err: "invalid gamja-gw-webdav resource limits",
    port_collision_err: "WebDAV bind and metrics_bind cannot share a port",
};

const fn default_bind() -> SocketAddr {
    loopback_addr(8081)
}
const fn default_max_file_bytes() -> u64 {
    1 << 40
}
const fn default_security_max_staleness_secs() -> u64 {
    auth::authz::DEFAULT_SECURITY_MAX_STALENESS_SECS
}
fn default_role_claim() -> String {
    "role".to_owned()
}

/// Declarative authz bootstrap, staleness, and Role-First JWT claim settings for `gamja-gw-webdav`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzSettings {
    #[serde(default)]
    pub bootstrap_file: Option<PathBuf>,
    #[serde(default = "default_security_max_staleness_secs")]
    pub security_max_staleness_secs: u64,
    #[serde(default = "default_role_claim")]
    pub role_claim: String,
}

impl Default for AuthzSettings {
    fn default() -> Self {
        Self {
            bootstrap_file: None,
            security_max_staleness_secs: default_security_max_staleness_secs(),
            role_claim: default_role_claim(),
        }
    }
}

pub type BootstrapSettings = transport::BootstrapSettings;

pub type OidcSettings = auth::OidcVerifierSettings;

pub type AuthSettings = auth::WebdavAuthFileSettings;

/// Top-level configuration for `gamja-gw-webdav`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebdavGatewayConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default = "default_nfs_host")]
    pub share_public_host: String,
    #[serde(default = "default_nfs_port")]
    pub share_public_port: u16,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default)]
    pub authz: AuthzSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
}

impl Default for WebdavGatewayConfig {
    fn default() -> Self {
        let base = BaseConfig::with_bind(default_bind());
        let runtime = RuntimeLimits::default();
        let origin = OriginSecurity::default();
        Self {
            bind: base.bind,
            metrics_bind: base.metrics_bind,
            public_origin: origin.public_origin,
            allow_insecure_loopback: origin.allow_insecure_loopback,
            trusted_proxy_ips: origin.trusted_proxy_ips,
            trusted_proxy_cidrs: origin.trusted_proxy_cidrs,
            share_public_host: default_nfs_host(),
            share_public_port: default_nfs_port(),
            read_only: false,
            max_file_bytes: default_max_file_bytes(),
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            drain_timeout_seconds: base.drain_timeout_seconds,
            agent_wait_seconds: base.agent_wait_seconds,
            auth: AuthSettings::default(),
            authz: AuthzSettings::default(),
            bootstrap: base.bootstrap,
        }
    }
}

impl WebdavGatewayConfig {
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

    /// Return the shared async runtime worker limits.
    pub const fn runtime_limits(&self) -> RuntimeLimits {
        RuntimeLimits::new(self.max_blocking_workers, self.io_worker_threads)
    }

    /// Borrow the shared origin/TLS and trusted-proxy security fields.
    pub fn origin_view(&self) -> OriginSecurityView<'_> {
        OriginSecurityView {
            public_origin: &self.public_origin,
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: &self.trusted_proxy_ips,
            trusted_proxy_cidrs: &self.trusted_proxy_cidrs,
        }
    }

    /// Snapshot the origin/TLS and trusted-proxy security domain settings.
    pub fn origin_security(&self) -> OriginSecurity {
        self.origin_view().to_owned_config()
    }

    /// Apply a cohesive [`OriginSecurity`] block.
    pub fn with_origin_security(mut self, origin: OriginSecurity) -> Self {
        self.public_origin = origin.public_origin;
        self.allow_insecure_loopback = origin.allow_insecure_loopback;
        self.trusted_proxy_ips = origin.trusted_proxy_ips;
        self.trusted_proxy_cidrs = origin.trusted_proxy_cidrs;
        self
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

    fn origin_view_mut(&mut self) -> OriginSecurityViewMut<'_> {
        OriginSecurityViewMut {
            public_origin: &mut self.public_origin,
            allow_insecure_loopback: &mut self.allow_insecure_loopback,
            trusted_proxy_ips: &mut self.trusted_proxy_ips,
            trusted_proxy_cidrs: &mut self.trusted_proxy_cidrs,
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
            |base, cfg| {
                if let Some(ref mut bootstrap) = cfg.authz.bootstrap_file {
                    gateway_kit::resolve_relative_path(base, bootstrap);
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
        self.base_mut().apply_env(&env, &BASE_SPEC)?;
        self.origin_view_mut()
            .apply_env(&env, &[gamja_env::PUBLIC_ORIGIN])?;
        env.set_bool("GAMJA_WEBDAV_READ_ONLY", &mut self.read_only)?;
        if let Some(path) = env.get("GAMJA_AUTHZ_BOOTSTRAP_FILE") {
            self.authz.bootstrap_file = Some(PathBuf::from(path));
        }
        env.set_parsed(
            "GAMJA_SECURITY_MAX_STALENESS_SECS",
            &mut self.authz.security_max_staleness_secs,
            "invalid GAMJA_SECURITY_MAX_STALENESS_SECS",
        )?;
        if let Some(claim) = env.get("GAMJA_WEBDAV_ROLE_CLAIM") {
            self.authz.role_claim = claim;
        }
        env.set_parsed(
            "GAMJA_WEBDAV_MAX_FILE_BYTES",
            &mut self.max_file_bytes,
            "invalid GAMJA_WEBDAV_MAX_FILE_BYTES",
        )
    }

    pub fn build_auth_config(&self) -> Result<auth::Config> {
        let network = auth::AuthNetworkConfig::from_parts(
            &self.public_origin,
            self.allow_insecure_loopback,
            &self.trusted_proxy_ips,
            &self.trusted_proxy_cidrs,
            None,
        )?;
        self.auth.to_auth_config(network)
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base().build_bootstrap_config(BASE_SPEC.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        if self.authz.security_max_staleness_secs == 0 || self.authz.role_claim.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "invalid gamja-gw-webdav authz configuration".into(),
            ));
        }
        self.build_auth_config()?;
        self.origin_view().check_https_proxy(
            self.bind,
            "non-loopback gamja-gw-webdav requires HTTPS public_origin and trusted proxy networks",
        )?;
        if self.max_file_bytes == 0 || self.max_file_bytes > i64::MAX as u64 {
            return Err(Error::InvalidArgument(BASE_SPEC.invalid_limits_err.into()));
        }
        self.runtime_limits()
            .validate(64, BASE_SPEC.invalid_limits_err)?;
        self.base().validate(&BASE_SPEC)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_worker_threads_is_backward_compatible_and_validated() {
        let legacy: WebdavGatewayConfig = toml::from_str("").expect("empty legacy TOML");
        assert!(legacy.io_worker_threads.is_none());
        legacy.validate().expect("default webdav config validates");

        let from_json: WebdavGatewayConfig = serde_json::from_str("{}").expect("empty JSON");
        assert!(from_json.io_worker_threads.is_none());

        let with_override: WebdavGatewayConfig =
            toml::from_str("io_worker_threads = 6\n").expect("TOML with io_worker_threads");
        assert_eq!(with_override.io_worker_threads, Some(6));
        with_override.validate().expect("override validates");

        let json_override: WebdavGatewayConfig =
            serde_json::from_str(r#"{"io_worker_threads": 4}"#).expect("JSON with override");
        assert_eq!(json_override.io_worker_threads, Some(4));

        for invalid in [0, 65] {
            let bad = WebdavGatewayConfig {
                io_worker_threads: Some(invalid),
                ..WebdavGatewayConfig::default()
            };
            assert!(bad.validate().is_err());
        }
    }
}
