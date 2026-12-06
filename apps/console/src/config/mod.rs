//! Configuration for stateless `gamja-console` (`:8080` HTTP + `:9090` probes/metrics).

mod builders;
mod domains;
mod env;
#[cfg(test)]
mod tests;
mod types;

pub use domains::{ConsoleEndpointsConfig, ConsoleTelemetryConfig, ConsoleUploadLimits};
pub use types::{AuthSettings, BootstrapSettings};

use contracts::registry::RegistryRole;

use domains::{validate_autopilot_settings, validate_upload_limits};
use gateway_kit::{
    BaseConfig, BaseSpec, BaseView, BaseViewMut, OriginSecurity, OriginSecurityView,
    OriginSecurityViewMut, load_env, read_config, resolve_relative_path,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
use types::{
    default_agent_wait_secs, default_bind, default_drain_secs, default_history_samples,
    default_interval_secs, default_max_pending_upload_bytes, default_max_upload_bytes,
    default_max_upload_sessions, default_metrics_bind, default_nfs_host, default_nfs_port,
    default_public_origin, default_upload_ttl_secs, default_upload_work_dir,
};

pub(super) const BASE_SPEC: BaseSpec = BaseSpec {
    service_name: "gamja-console",
    bind_env_key: gamja_env::CONSOLE_BIND,
    invalid_bind_err: "invalid GAMJA_CONSOLE_BIND",
    config_too_large_err: "gamja-console config exceeds 128 KiB",
    config_utf8_err: "gamja-console config must be UTF-8",
    invalid_toml_err: "invalid gamja-console TOML config",
    invalid_limits_err: "invalid gamja-console resource or sampling bounds",
    port_collision_err: "console bind and metrics_bind cannot share a port",
};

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
    /// Optional operator bearer token forwarded to standalone `gamja-autopilot` operator routes.
    #[serde(default, skip_serializing)]
    pub autopilot_operator_token: Option<String>,
    /// Optional ingest bearer token forwarded to standalone `gamja-autopilot` ticket ingestion.
    #[serde(default, skip_serializing)]
    pub autopilot_ingest_token: Option<String>,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        let base = BaseConfig::with_bind(default_bind());
        let origin = OriginSecurity::default();
        let endpoints = ConsoleEndpointsConfig::default();
        let uploads = ConsoleUploadLimits::default();
        let telemetry = ConsoleTelemetryConfig::default();
        Self {
            bind: base.bind,
            metrics_bind: base.metrics_bind,
            public_origin: origin.public_origin,
            allow_insecure_loopback: origin.allow_insecure_loopback,
            trusted_proxy_ips: origin.trusted_proxy_ips,
            trusted_proxy_cidrs: origin.trusted_proxy_cidrs,
            s3_endpoint: endpoints.s3_endpoint,
            table_endpoint: endpoints.table_endpoint,
            webdav_endpoint: endpoints.webdav_endpoint,
            nfs_public_host: endpoints.nfs_public_host,
            nfs_public_port: endpoints.nfs_public_port,
            registry_endpoint: endpoints.registry_endpoint,
            registry_roles: Vec::new(),
            upload_work_directory: uploads.upload_work_directory,
            max_upload_bytes: uploads.max_upload_bytes,
            max_pending_upload_bytes: uploads.max_pending_upload_bytes,
            max_upload_sessions: uploads.max_upload_sessions,
            upload_ttl_seconds: uploads.upload_ttl_seconds,
            interval_seconds: telemetry.interval_seconds,
            history_samples: telemetry.history_samples,
            allow_direct_admin: telemetry.allow_direct_admin,
            drain_timeout_seconds: base.drain_timeout_seconds,
            agent_wait_seconds: base.agent_wait_seconds,
            autopilot_url: endpoints.autopilot_url,
            autopilot_operator_token: endpoints.autopilot_operator_token,
            autopilot_ingest_token: endpoints.autopilot_ingest_token,
            auth: AuthSettings::default(),
            bootstrap: base.bootstrap,
        }
    }
}

impl ConsoleConfig {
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

    pub(super) fn base_mut(&mut self) -> BaseViewMut<'_> {
        BaseViewMut {
            bind: &mut self.bind,
            metrics_bind: &mut self.metrics_bind,
            drain_timeout_seconds: &mut self.drain_timeout_seconds,
            agent_wait_seconds: &mut self.agent_wait_seconds,
            bootstrap: &mut self.bootstrap,
        }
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

    pub(super) fn origin_view_mut(&mut self) -> OriginSecurityViewMut<'_> {
        OriginSecurityViewMut {
            public_origin: &mut self.public_origin,
            allow_insecure_loopback: &mut self.allow_insecure_loopback,
            trusted_proxy_ips: &mut self.trusted_proxy_ips,
            trusted_proxy_cidrs: &mut self.trusted_proxy_cidrs,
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

    /// Snapshot the advertised protocol gateway and Autopilot endpoints.
    pub fn endpoints(&self) -> ConsoleEndpointsConfig {
        ConsoleEndpointsConfig {
            s3_endpoint: self.s3_endpoint.clone(),
            table_endpoint: self.table_endpoint.clone(),
            webdav_endpoint: self.webdav_endpoint.clone(),
            nfs_public_host: self.nfs_public_host.clone(),
            nfs_public_port: self.nfs_public_port,
            registry_endpoint: self.registry_endpoint.clone(),
            autopilot_url: self.autopilot_url.clone(),
            autopilot_operator_token: self.autopilot_operator_token.clone(),
            autopilot_ingest_token: self.autopilot_ingest_token.clone(),
        }
    }

    /// Apply a cohesive [`ConsoleEndpointsConfig`] block.
    pub fn with_endpoints(mut self, endpoints: ConsoleEndpointsConfig) -> Self {
        self.s3_endpoint = endpoints.s3_endpoint;
        self.table_endpoint = endpoints.table_endpoint;
        self.webdav_endpoint = endpoints.webdav_endpoint;
        self.nfs_public_host = endpoints.nfs_public_host;
        self.nfs_public_port = endpoints.nfs_public_port;
        self.registry_endpoint = endpoints.registry_endpoint;
        self.autopilot_url = endpoints.autopilot_url;
        self.autopilot_operator_token = endpoints.autopilot_operator_token;
        self.autopilot_ingest_token = endpoints.autopilot_ingest_token;
        self
    }

    /// Snapshot the resumable upload spool and size/concurrency/TTL limits.
    pub fn upload_limits(&self) -> ConsoleUploadLimits {
        ConsoleUploadLimits {
            upload_work_directory: self.upload_work_directory.clone(),
            max_upload_bytes: self.max_upload_bytes,
            max_pending_upload_bytes: self.max_pending_upload_bytes,
            max_upload_sessions: self.max_upload_sessions,
            upload_ttl_seconds: self.upload_ttl_seconds,
        }
    }

    /// Apply a cohesive [`ConsoleUploadLimits`] block.
    pub fn with_upload_limits(mut self, limits: ConsoleUploadLimits) -> Self {
        self.upload_work_directory = limits.upload_work_directory;
        self.max_upload_bytes = limits.max_upload_bytes;
        self.max_pending_upload_bytes = limits.max_pending_upload_bytes;
        self.max_upload_sessions = limits.max_upload_sessions;
        self.upload_ttl_seconds = limits.upload_ttl_seconds;
        self
    }

    /// Snapshot the telemetry sampling and direct-admin settings.
    pub const fn telemetry(&self) -> ConsoleTelemetryConfig {
        ConsoleTelemetryConfig {
            interval_seconds: self.interval_seconds,
            history_samples: self.history_samples,
            allow_direct_admin: self.allow_direct_admin,
        }
    }

    /// Apply a cohesive [`ConsoleTelemetryConfig`] block.
    pub const fn with_telemetry(mut self, telemetry: ConsoleTelemetryConfig) -> Self {
        self.interval_seconds = telemetry.interval_seconds;
        self.history_samples = telemetry.history_samples;
        self.allow_direct_admin = telemetry.allow_direct_admin;
        self
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BASE_SPEC,
            |text| {
                toml::from_str(text)
                    .map_err(|e| Error::invalid_input(BASE_SPEC.invalid_toml_err, e))
            },
            |base, cfg| {
                resolve_relative_path(base, &mut cfg.upload_work_directory);
                for mapping in &mut cfg.auth.mapping_files {
                    resolve_relative_path(base, mapping);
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

    pub fn validate(&self) -> Result<()> {
        let _ = self.build_auth_config()?;
        self.origin_view().check_https_proxy(
            self.bind,
            "non-loopback gamja-console requires HTTPS public_origin and trusted proxy networks",
        )?;
        self.telemetry().validate()?;
        validate_upload_limits(
            self.max_upload_bytes,
            self.max_pending_upload_bytes,
            self.max_upload_sessions,
            self.upload_ttl_seconds,
        )?;
        self.base().validate(&BASE_SPEC)?;
        validate_autopilot_settings(
            self.autopilot_url.as_deref(),
            self.autopilot_operator_token.as_deref(),
            self.autopilot_ingest_token.as_deref(),
        )
    }
}
