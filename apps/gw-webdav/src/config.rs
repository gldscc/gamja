//! Configuration for stateless `gamja-gw-webdav` (TOML + environment overrides).

use gateway_kit::{
    EnvReader, GatewayBaseConfig, GatewayBaseSpec, GatewayBaseView, GatewayBaseViewMut,
    GatewayRuntimeLimits, OriginSecurityConfig, OriginSecurityView, OriginSecurityViewMut,
    default_agent_wait_secs, default_drain_secs, default_metrics_bind, default_nfs_host,
    default_nfs_port, default_public_origin, default_workers, load_gateway_config_from_env,
    loopback_addr, read_gateway_config_file,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
};
use transport::BootstrapConfig;

const BASE_SPEC: GatewayBaseSpec = GatewayBaseSpec {
    service_name: "gamja-gw-webdav",
    bind_env_key: "GAMJA_WEBDAV_BIND",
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
}

impl Default for WebdavGatewayConfig {
    fn default() -> Self {
        let base = GatewayBaseConfig::with_bind(default_bind());
        let runtime = GatewayRuntimeLimits::default();
        let origin = OriginSecurityConfig::default();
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
            bootstrap: base.bootstrap,
        }
    }
}

impl WebdavGatewayConfig {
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
    pub fn origin_security(&self) -> OriginSecurityConfig {
        self.origin_view().to_owned_config()
    }

    /// Apply a cohesive [`OriginSecurityConfig`] block.
    pub fn with_origin_security(mut self, origin: OriginSecurityConfig) -> Self {
        self.public_origin = origin.public_origin;
        self.allow_insecure_loopback = origin.allow_insecure_loopback;
        self.trusted_proxy_ips = origin.trusted_proxy_ips;
        self.trusted_proxy_cidrs = origin.trusted_proxy_cidrs;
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

    fn origin_view_mut(&mut self) -> OriginSecurityViewMut<'_> {
        OriginSecurityViewMut {
            public_origin: &mut self.public_origin,
            allow_insecure_loopback: &mut self.allow_insecure_loopback,
            trusted_proxy_ips: &mut self.trusted_proxy_ips,
            trusted_proxy_cidrs: &mut self.trusted_proxy_cidrs,
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_gateway_config_file(
            path,
            &BASE_SPEC,
            |text| {
                toml::from_str(text).map_err(|_| Error::InvalidArgument(BASE_SPEC.invalid_toml_err))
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
        load_gateway_config_from_env(get, Self::apply_env_with, Self::validate)
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.base_mut().apply_env(&env, &BASE_SPEC)?;
        self.origin_view_mut()
            .apply_env(&env, &["GAMJA_PUBLIC_ORIGIN"])?;
        env.set_bool("GAMJA_WEBDAV_READ_ONLY", &mut self.read_only)?;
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
        self.build_auth_config()?;
        self.origin_view().validate_non_loopback_https_proxy(
            self.bind,
            "non-loopback gamja-gw-webdav requires HTTPS public_origin and trusted proxy networks",
        )?;
        if self.max_file_bytes == 0 || self.max_file_bytes > i64::MAX as u64 {
            return Err(Error::InvalidArgument(BASE_SPEC.invalid_limits_err));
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
