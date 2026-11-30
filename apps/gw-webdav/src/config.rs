//! Configuration for stateless `gamja-gw-webdav` (TOML + environment overrides).

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
};
use transport::BootstrapConfig;

const MAX_CONFIG_BYTES: usize = 128 * 1024;

fn default_bind() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 8081))
}
fn default_metrics_bind() -> Option<SocketAddr> {
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9090)))
}
fn default_public_origin() -> String {
    "https://gamja.local".to_owned()
}
fn default_nfs_host() -> String {
    "localhost".to_owned()
}
const fn default_nfs_port() -> u16 {
    2049
}
const fn default_max_file_bytes() -> u64 {
    1 << 40
}
const fn default_workers() -> usize {
    4
}
const fn default_drain_secs() -> u64 {
    30
}
const fn default_agent_wait_secs() -> u64 {
    30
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
        let mut raw = Vec::new();
        File::open(path)?
            .take((MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(Error::InvalidArgument(
                "gamja-gw-webdav config exceeds 128 KiB",
            ));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::InvalidArgument("gamja-gw-webdav config must be UTF-8"))?;
        let mut cfg: Self = toml::from_str(text)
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
        if let Some(v) = non_empty(&get, "GAMJA_WEBDAV_BIND") {
            self.bind = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_WEBDAV_BIND"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_METRICS_BIND") {
            if matches!(v.as_str(), "off" | "none" | "disabled") {
                self.metrics_bind = None;
            } else {
                self.metrics_bind = Some(
                    v.parse()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_METRICS_BIND"))?,
                );
            }
        }
        if let Some(v) = non_empty(&get, "GAMJA_PUBLIC_ORIGIN") {
            self.public_origin = v;
        }
        if let Some(v) = non_empty(&get, "GAMJA_ALLOW_INSECURE_LOOPBACK") {
            self.allow_insecure_loopback = parse_bool(&v)?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_TRUSTED_PROXY_IPS") {
            self.trusted_proxy_ips = v
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.parse()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_TRUSTED_PROXY_IPS"))
                })
                .collect::<Result<_>>()?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_TRUSTED_PROXY_CIDRS") {
            self.trusted_proxy_cidrs = v
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(v) = non_empty(&get, "GAMJA_WEBDAV_READ_ONLY") {
            self.read_only = parse_bool(&v)?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_WEBDAV_MAX_FILE_BYTES") {
            self.max_file_bytes = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_WEBDAV_MAX_FILE_BYTES"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_DRAIN_TIMEOUT_SECS") {
            self.drain_timeout_seconds = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_DRAIN_TIMEOUT_SECS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_AGENT_WAIT_SECS") {
            self.agent_wait_seconds = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_AGENT_WAIT_SECS"))?;
        }
        if non_empty(&get, "GAMJA_CONTROLLER").is_some() || non_empty(&get, "GAMJA_AGENT").is_some()
        {
            let boot = BootstrapConfig::from_env_with(&get)?;
            self.bootstrap = Some(BootstrapSettings::from(boot));
        }
        Ok(())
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
        if let Some(metrics) = self.metrics_bind
            && metrics.port() != 0
            && self.bind.port() != 0
            && metrics.port() == self.bind.port()
            && (metrics.ip() == self.bind.ip()
                || metrics.ip().is_unspecified()
                || self.bind.ip().is_unspecified())
        {
            return Err(Error::InvalidArgument(
                "WebDAV bind and metrics_bind cannot share a port",
            ));
        }
        if self.bootstrap.is_some() {
            let _ = self.build_bootstrap_config()?;
        }
        Ok(())
    }
}

fn non_empty(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_bool(raw: &str) -> Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(Error::InvalidArgument("invalid boolean env value")),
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
