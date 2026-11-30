//! Configuration for stateless `gamja-gw-webdav` (TOML + environment overrides).

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
};
use transport::{
    BootstrapConfig, DEFAULT_CONFIG_BYTES, EnvReader, default_agent_wait_secs, default_drain_secs,
    default_metrics_bind, default_nfs_host, default_nfs_port, default_public_origin,
    default_workers, loopback_addr, read_bounded_utf8_config, validate_distinct_metrics_port,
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
        Self {
            bind: default_bind(),
            metrics_bind: default_metrics_bind(),
            public_origin: default_public_origin(),
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            share_public_host: default_nfs_host(),
            share_public_port: default_nfs_port(),
            read_only: false,
            max_file_bytes: default_max_file_bytes(),
            max_blocking_workers: default_workers(),
            io_worker_threads: None,
            drain_timeout_seconds: default_drain_secs(),
            agent_wait_seconds: default_agent_wait_secs(),
            auth: AuthSettings::default(),
            bootstrap: None,
        }
    }
}

impl WebdavGatewayConfig {
    pub fn read(path: &Path) -> Result<Self> {
        let text = read_bounded_utf8_config(
            path,
            DEFAULT_CONFIG_BYTES,
            "gamja-gw-webdav config exceeds 128 KiB",
            "gamja-gw-webdav config must be UTF-8",
        )?;
        let mut cfg: Self = toml::from_str(&text)
            .map_err(|_| Error::InvalidArgument("invalid gamja-gw-webdav TOML config"))?;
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
            "GAMJA_WEBDAV_BIND",
            &mut self.bind,
            "invalid GAMJA_WEBDAV_BIND",
        )?;
        env.set_metrics_bind(&mut self.metrics_bind)?;
        env.apply_origin_security_env(
            &["GAMJA_PUBLIC_ORIGIN"],
            &mut self.public_origin,
            &mut self.allow_insecure_loopback,
            &mut self.trusted_proxy_ips,
            &mut self.trusted_proxy_cidrs,
        )?;
        env.set_bool("GAMJA_WEBDAV_READ_ONLY", &mut self.read_only)?;
        env.set_parsed(
            "GAMJA_WEBDAV_MAX_FILE_BYTES",
            &mut self.max_file_bytes,
            "invalid GAMJA_WEBDAV_MAX_FILE_BYTES",
        )?;
        env.apply_drain_and_agent_wait(
            &mut self.drain_timeout_seconds,
            &mut self.agent_wait_seconds,
        )?;
        env.apply_bootstrap_settings(&mut self.bootstrap)
    }

    pub fn build_auth_config(&self) -> Result<auth::Config> {
        self.auth.to_auth_config(auth::AuthOriginContext {
            public_origin: &self.public_origin,
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: &self.trusted_proxy_ips,
            trusted_proxy_cidrs: &self.trusted_proxy_cidrs,
            s3_endpoint: None,
        })
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        BootstrapSettings::resolve(self.bootstrap.as_ref(), "gamja-gw-webdav")
    }

    pub fn validate(&self) -> Result<()> {
        let auth_cfg = self.build_auth_config()?;
        if !self.bind.ip().is_loopback()
            && (auth_cfg.public_origin.scheme() != "https"
                || (auth_cfg.trusted_proxy_ips.is_empty()
                    && auth_cfg.trusted_proxy_cidrs.is_empty()))
        {
            return Err(Error::InvalidArgument(
                "non-loopback gamja-gw-webdav requires HTTPS public_origin and trusted proxy networks",
            ));
        }
        if self.max_file_bytes == 0
            || self.max_file_bytes > i64::MAX as u64
            || self.max_blocking_workers == 0
            || self.max_blocking_workers > 64
            || self.io_worker_threads.is_some_and(|w| w == 0 || w > 64)
            || !(5..=600).contains(&self.drain_timeout_seconds)
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-gw-webdav resource limits",
            ));
        }
        validate_distinct_metrics_port(
            self.bind,
            self.metrics_bind,
            "WebDAV bind and metrics_bind cannot share a port",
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
