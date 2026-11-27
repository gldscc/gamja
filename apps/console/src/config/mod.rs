//! Configuration for stateless `gamja-console` (`:8080` HTTP + `:9090` probes/metrics).

pub mod builders;
pub mod env;
#[cfg(test)]
mod tests;
pub mod types;

pub use types::{
    AuthSettings, BootstrapSettings, OidcSettings, RegistryRole, RepositoryGrant, SamlSettings,
    ScimSettings,
};

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
use types::{
    default_agent_wait_secs, default_bind, default_drain_secs, default_history_samples,
    default_interval_secs, default_max_pending_upload_bytes, default_max_upload_bytes,
    default_max_upload_sessions, default_metrics_bind, default_nfs_host, default_nfs_port,
    default_public_origin, default_upload_ttl_secs, default_upload_work_dir,
};

const MAX_CONFIG_BYTES: usize = 128 * 1024;

/// Top-level configuration for stateless `gamja-console`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConfig {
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
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_endpoint: Option<String>,
    #[serde(default = "default_nfs_host")]
    pub nfs_public_host: String,
    #[serde(default = "default_nfs_port")]
    pub nfs_public_port: u16,
    #[serde(default)]
    pub registry_endpoint: Option<String>,
    #[serde(default)]
    pub registry_roles: Vec<RegistryRole>,
    #[serde(default = "default_upload_work_dir")]
    pub upload_work_directory: PathBuf,
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: u64,
    #[serde(default = "default_max_pending_upload_bytes")]
    pub max_pending_upload_bytes: u64,
    #[serde(default = "default_max_upload_sessions")]
    pub max_upload_sessions: usize,
    #[serde(default = "default_upload_ttl_secs")]
    pub upload_ttl_seconds: u64,
    #[serde(default = "default_interval_secs")]
    pub interval_seconds: u64,
    #[serde(default = "default_history_samples")]
    pub history_samples: usize,
    /// Allow guarded admin ops to execute directly against `GAMJA_AGENT` in direct bypass mode.
    #[serde(default)]
    pub allow_direct_admin: bool,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    /// Optional base URL of standalone `gamja-autopilot` (`http://127.0.0.1:8082`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autopilot_url: Option<String>,
    /// Optional bearer token forwarded to standalone `gamja-autopilot`.
    #[serde(default, skip_serializing)]
    pub autopilot_api_token: Option<String>,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            metrics_bind: default_metrics_bind(),
            public_origin: default_public_origin(),
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            s3_endpoint: None,
            table_endpoint: None,
            webdav_endpoint: None,
            nfs_public_host: default_nfs_host(),
            nfs_public_port: default_nfs_port(),
            registry_endpoint: None,
            registry_roles: Vec::new(),
            upload_work_directory: default_upload_work_dir(),
            max_upload_bytes: default_max_upload_bytes(),
            max_pending_upload_bytes: default_max_pending_upload_bytes(),
            max_upload_sessions: default_max_upload_sessions(),
            upload_ttl_seconds: default_upload_ttl_secs(),
            interval_seconds: default_interval_secs(),
            history_samples: default_history_samples(),
            allow_direct_admin: false,
            drain_timeout_seconds: default_drain_secs(),
            agent_wait_seconds: default_agent_wait_secs(),
            autopilot_url: None,
            autopilot_api_token: None,
            auth: AuthSettings::default(),
            bootstrap: None,
        }
    }
}

impl ConsoleConfig {
    pub fn read(path: &Path) -> Result<Self> {
        let mut raw = Vec::new();
        File::open(path)?
            .take((MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(Error::InvalidArgument(
                "gamja-console config exceeds 128 KiB",
            ));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::InvalidArgument("gamja-console config must be UTF-8"))?;
        let mut cfg: Self = toml::from_str(text)
            .map_err(|_| Error::InvalidArgument("invalid gamja-console TOML config"))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        if !cfg.upload_work_directory.is_absolute() {
            cfg.upload_work_directory = base.join(&cfg.upload_work_directory);
        }
        for mapping in &mut cfg.auth.mapping_files {
            if !mapping.is_absolute() {
                *mapping = base.join(&*mapping);
            }
        }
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

    pub fn validate(&self) -> Result<()> {
        let auth_cfg = self.build_auth_config()?;
        if !self.bind.ip().is_loopback()
            && (auth_cfg.public_origin.scheme() != "https"
                || (auth_cfg.trusted_proxy_ips.is_empty()
                    && auth_cfg.trusted_proxy_cidrs.is_empty()))
        {
            return Err(Error::InvalidArgument(
                "non-loopback gamja-console requires HTTPS public_origin and trusted proxy networks",
            ));
        }
        if !(1..=60).contains(&self.interval_seconds)
            || !(1..=120).contains(&self.history_samples)
            || self.max_upload_bytes == 0
            || self.max_pending_upload_bytes < self.max_upload_bytes
            || !(1..=8192).contains(&self.max_upload_sessions)
            || !(60..=30 * 86_400).contains(&self.upload_ttl_seconds)
            || !(5..=600).contains(&self.drain_timeout_seconds)
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-console resource or sampling bounds",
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
                "console bind and metrics_bind cannot share a port",
            ));
        }
        if self.bootstrap.is_some() {
            let _ = self.build_bootstrap_config()?;
        }
        if let Some(url) = &self.autopilot_url {
            crate::autopilot_proxy::validate_autopilot_url(url)?;
        }
        if let Some(tok) = &self.autopilot_api_token
            && tok.trim().is_empty()
        {
            return Err(Error::InvalidArgument(
                "autopilot_api_token must not be empty when set",
            ));
        }
        Ok(())
    }
}
