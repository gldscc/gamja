//! Configuration for stateless `gamja-gw-s3` (TOML + environment overrides).

use gateway_kit::{
    EnvReader, GatewayBaseConfig, GatewayBaseSpec, GatewayBaseView, GatewayBaseViewMut,
    GatewayRuntimeLimits, OriginSecurityConfig, OriginSecurityView, OriginSecurityViewMut,
    StreamTransferBounds, StreamTransferLimits, default_agent_wait_secs, default_connections,
    default_drain_secs, default_metrics_bind, default_spool_bytes, default_stream_bytes,
    default_stream_count, default_timeout_secs, default_true, default_workers,
    load_gateway_config_from_env, loopback_addr, read_gateway_config_file, resolve_relative_path,
    split_csv_entries,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use transport::BootstrapConfig;

const BASE_SPEC: GatewayBaseSpec = GatewayBaseSpec {
    service_name: "gamja-gw-s3",
    bind_env_key: "GAMJA_S3_BIND",
    invalid_bind_err: "invalid GAMJA_S3_BIND",
    config_too_large_err: "gamja-gw-s3 config exceeds 128 KiB",
    config_utf8_err: "gamja-gw-s3 config must be UTF-8",
    invalid_toml_err: "invalid gamja-gw-s3 TOML config",
    invalid_limits_err: "invalid gamja-gw-s3 resource limits",
    port_collision_err: "S3 bind and metrics_bind cannot share a port",
};

const fn default_bind() -> SocketAddr {
    loopback_addr(9000)
}
fn default_work_dir() -> PathBuf {
    std::env::temp_dir().join("gamja-gw-s3-spool")
}
const fn default_active_requests() -> usize {
    16
}
const fn default_object_bytes() -> u64 {
    5 * 1024 * 1024 * 1024
}
const fn default_multipart_uploads() -> usize {
    1024
}
const fn default_multipart_ttl_secs() -> u64 {
    3600
}

/// Optional TOML bootstrap block (env `GAMJA_CONTROLLER` / `GAMJA_AGENT` takes precedence).
pub type BootstrapSettings = transport::BootstrapSettings;

/// Minimal authority settings so `gamja-gw-s3` can verify STS/OIDC/local-admin credentials
/// stored in `gamja-agent`'s shared `identity` namespace.
pub type AuthSettings = auth::OriginAuthFileSettings;

/// Identity authority, static SigV4 credentials, and seeded bucket-dataset mapping for `gamja-gw-s3`.
#[derive(Clone, Debug)]
pub struct S3AuthAccessConfig {
    pub buckets: BTreeMap<String, u64>,
    pub static_credentials: Vec<s3::Credential>,
    pub use_identity_authority: bool,
    pub auth: AuthSettings,
}

impl Default for S3AuthAccessConfig {
    fn default() -> Self {
        Self {
            buckets: BTreeMap::new(),
            static_credentials: Vec::new(),
            use_identity_authority: true,
            auth: AuthSettings::default(),
        }
    }
}

impl S3AuthAccessConfig {
    pub fn validate(&self) -> Result<()> {
        validate_s3_auth_access(
            self.use_identity_authority,
            &self.auth,
            &self.static_credentials,
        )
    }
}

/// Connection, worker, stream-buffer, object-size, and multipart limits for `gamja-gw-s3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S3TransferLimits {
    pub stream: StreamTransferLimits,
    pub read_workers: usize,
    pub max_object_bytes: u64,
    pub max_multipart_uploads: usize,
    pub multipart_ttl_seconds: u64,
}

impl Default for S3TransferLimits {
    fn default() -> Self {
        Self {
            stream: StreamTransferLimits {
                max_active_requests: default_active_requests(),
                ..StreamTransferLimits::default()
            },
            read_workers: default_workers(),
            max_object_bytes: default_object_bytes(),
            max_multipart_uploads: default_multipart_uploads(),
            multipart_ttl_seconds: default_multipart_ttl_secs(),
        }
    }
}

impl S3TransferLimits {
    pub fn validate(&self, err_msg: &'static str) -> Result<()> {
        let bounds =
            StreamTransferBounds::standard(256, 64, 64, u64::MAX, self.max_object_bytes, u64::MAX);
        self.stream.validate(&bounds, err_msg)?;
        if !(1..=64).contains(&self.read_workers)
            || self.max_object_bytes == 0
            || !(1..=8192).contains(&self.max_multipart_uploads)
            || self.multipart_ttl_seconds == 0
        {
            return Err(Error::InvalidArgument(err_msg));
        }
        Ok(())
    }
}

fn validate_s3_auth_access(
    use_identity_authority: bool,
    auth: &AuthSettings,
    static_credentials: &[s3::Credential],
) -> Result<()> {
    if use_identity_authority {
        auth.to_auth_config()?;
    }
    if !use_identity_authority && static_credentials.is_empty() {
        return Err(Error::InvalidArgument(
            "gamja-gw-s3 requires use_identity_authority or at least one static_credential",
        ));
    }
    Ok(())
}

/// Top-level configuration for `gamja-gw-s3`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct S3GatewayConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_work_dir")]
    pub work_directory: PathBuf,
    #[serde(default)]
    pub buckets: BTreeMap<String, u64>,
    #[serde(default)]
    pub static_credentials: Vec<s3::Credential>,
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
    #[serde(default = "default_workers")]
    pub storage_workers: usize,
    #[serde(default = "default_workers")]
    pub read_workers: usize,
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
    #[serde(default = "default_stream_bytes")]
    pub stream_buffer_bytes: usize,
    #[serde(default = "default_stream_count")]
    pub stream_buffer_count: usize,
    #[serde(default = "default_object_bytes")]
    pub max_object_bytes: u64,
    #[serde(default = "default_spool_bytes")]
    pub max_spool_bytes: u64,
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_multipart_uploads")]
    pub max_multipart_uploads: usize,
    #[serde(default = "default_multipart_ttl_secs")]
    pub multipart_ttl_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
}

impl Default for S3GatewayConfig {
    fn default() -> Self {
        let base = GatewayBaseConfig::with_bind(default_bind());
        let runtime = GatewayRuntimeLimits::default();
        let auth_access = S3AuthAccessConfig::default();
        let transfer = S3TransferLimits::default();
        Self {
            bind: base.bind,
            metrics_bind: base.metrics_bind,
            work_directory: default_work_dir(),
            buckets: auth_access.buckets,
            static_credentials: auth_access.static_credentials,
            use_identity_authority: auth_access.use_identity_authority,
            auth: auth_access.auth,
            bootstrap: base.bootstrap,
            max_connections: transfer.stream.max_connections,
            max_active_requests: transfer.stream.max_active_requests,
            storage_workers: transfer.stream.storage_workers,
            read_workers: transfer.read_workers,
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            stream_buffer_bytes: transfer.stream.stream_buffer_bytes,
            stream_buffer_count: transfer.stream.stream_buffer_count,
            max_object_bytes: transfer.max_object_bytes,
            max_spool_bytes: transfer.stream.max_spool_bytes,
            request_timeout_seconds: transfer.stream.request_timeout_seconds,
            drain_timeout_seconds: base.drain_timeout_seconds,
            max_multipart_uploads: transfer.max_multipart_uploads,
            multipart_ttl_seconds: transfer.multipart_ttl_seconds,
            agent_wait_seconds: base.agent_wait_seconds,
        }
    }
}

impl S3GatewayConfig {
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

    /// Snapshot the S3 identity authority, static credentials, and seeded bucket settings.
    pub fn auth_access(&self) -> S3AuthAccessConfig {
        S3AuthAccessConfig {
            buckets: self.buckets.clone(),
            static_credentials: self.static_credentials.clone(),
            use_identity_authority: self.use_identity_authority,
            auth: self.auth.clone(),
        }
    }

    /// Apply a cohesive [`S3AuthAccessConfig`] block.
    pub fn with_auth_access(mut self, auth_access: S3AuthAccessConfig) -> Self {
        self.buckets = auth_access.buckets;
        self.static_credentials = auth_access.static_credentials;
        self.use_identity_authority = auth_access.use_identity_authority;
        self.auth = auth_access.auth;
        self
    }

    /// Borrow the origin/TLS and trusted-proxy security fields from `[auth]`.
    pub fn origin_view(&self) -> OriginSecurityView<'_> {
        OriginSecurityView {
            public_origin: &self.auth.public_origin,
            allow_insecure_loopback: self.auth.allow_insecure_loopback,
            trusted_proxy_ips: &self.auth.trusted_proxy_ips,
            trusted_proxy_cidrs: &self.auth.trusted_proxy_cidrs,
        }
    }

    /// Snapshot the origin/TLS and trusted-proxy security domain settings.
    pub fn origin_security(&self) -> OriginSecurityConfig {
        self.origin_view().to_owned_config()
    }

    /// Apply a cohesive [`OriginSecurityConfig`] block to `[auth]`.
    pub fn with_origin_security(mut self, origin: OriginSecurityConfig) -> Self {
        self.auth.public_origin = origin.public_origin;
        self.auth.allow_insecure_loopback = origin.allow_insecure_loopback;
        self.auth.trusted_proxy_ips = origin.trusted_proxy_ips;
        self.auth.trusted_proxy_cidrs = origin.trusted_proxy_cidrs;
        self
    }

    /// Snapshot the shared streaming connection, worker, buffer, timeout, and spool limits.
    pub const fn stream_limits(&self) -> StreamTransferLimits {
        StreamTransferLimits {
            max_connections: self.max_connections,
            max_active_requests: self.max_active_requests,
            storage_workers: self.storage_workers,
            stream_buffer_bytes: self.stream_buffer_bytes,
            stream_buffer_count: self.stream_buffer_count,
            request_timeout_seconds: self.request_timeout_seconds,
            max_spool_bytes: self.max_spool_bytes,
        }
    }

    /// Snapshot the S3 connection, worker, buffer, object, and multipart limits.
    pub const fn transfer_limits(&self) -> S3TransferLimits {
        S3TransferLimits {
            stream: self.stream_limits(),
            read_workers: self.read_workers,
            max_object_bytes: self.max_object_bytes,
            max_multipart_uploads: self.max_multipart_uploads,
            multipart_ttl_seconds: self.multipart_ttl_seconds,
        }
    }

    /// Apply a cohesive [`S3TransferLimits`] block.
    pub const fn with_transfer_limits(mut self, limits: S3TransferLimits) -> Self {
        self.max_connections = limits.stream.max_connections;
        self.max_active_requests = limits.stream.max_active_requests;
        self.storage_workers = limits.stream.storage_workers;
        self.read_workers = limits.read_workers;
        self.stream_buffer_bytes = limits.stream.stream_buffer_bytes;
        self.stream_buffer_count = limits.stream.stream_buffer_count;
        self.max_object_bytes = limits.max_object_bytes;
        self.max_spool_bytes = limits.stream.max_spool_bytes;
        self.request_timeout_seconds = limits.stream.request_timeout_seconds;
        self.max_multipart_uploads = limits.max_multipart_uploads;
        self.multipart_ttl_seconds = limits.multipart_ttl_seconds;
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
            public_origin: &mut self.auth.public_origin,
            allow_insecure_loopback: &mut self.auth.allow_insecure_loopback,
            trusted_proxy_ips: &mut self.auth.trusted_proxy_ips,
            trusted_proxy_cidrs: &mut self.auth.trusted_proxy_cidrs,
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
        env.set_path("GAMJA_S3_WORK_DIR", &mut self.work_directory);
        self.origin_view_mut()
            .apply_env(&env, &["GAMJA_PUBLIC_ORIGIN"])?;
        env.set_parsed(
            "GAMJA_S3_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_S3_MAX_CONNECTIONS",
        )?;
        env.insert_u64_map(
            "GAMJA_S3_BUCKETS",
            &mut self.buckets,
            "GAMJA_S3_BUCKETS entries must be <name>=<dataset_id>",
            "invalid bucket dataset id",
        )?;
        env.set_bool("GAMJA_S3_USE_IDENTITY", &mut self.use_identity_authority)?;
        if let (Some(ak), Some(sk)) = (
            env.get("GAMJA_S3_ACCESS_KEY"),
            env.get("GAMJA_S3_SECRET_KEY"),
        ) {
            let buckets = env
                .get("GAMJA_S3_STATIC_BUCKETS")
                .map(|b| split_csv_entries(&b))
                .unwrap_or_default();
            self.static_credentials.push(s3::Credential {
                access_key: ak,
                secret_key: sk,
                buckets,
                read: true,
                write: true,
            });
        }
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base().build_bootstrap_config(BASE_SPEC.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        validate_s3_auth_access(
            self.use_identity_authority,
            &self.auth,
            &self.static_credentials,
        )?;
        self.transfer_limits()
            .validate(BASE_SPEC.invalid_limits_err)?;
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
        let legacy: S3GatewayConfig = toml::from_str("").unwrap();
        assert!(legacy.io_worker_threads.is_none());
        legacy.validate().unwrap();
        assert!(
            serde_json::from_str::<S3GatewayConfig>("{}")
                .unwrap()
                .io_worker_threads
                .is_none()
        );
        let over: S3GatewayConfig = toml::from_str("io_worker_threads = 6\n").unwrap();
        assert_eq!(over.io_worker_threads, Some(6));
        over.validate().unwrap();
        assert_eq!(
            serde_json::from_str::<S3GatewayConfig>(r#"{"io_worker_threads":4}"#)
                .unwrap()
                .io_worker_threads,
            Some(4)
        );
        for bad in [0, 65] {
            assert!(
                S3GatewayConfig {
                    io_worker_threads: Some(bad),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
    }

    #[test]
    fn s3_domain_sub_configs_validate_and_round_trip() {
        let mut limits = S3TransferLimits::default();
        limits.validate("bad").unwrap();
        limits.stream.max_connections = 0;
        assert!(limits.validate("bad").is_err());

        let custom = S3TransferLimits {
            stream: StreamTransferLimits {
                max_connections: 32,
                max_active_requests: 8,
                ..StreamTransferLimits::default()
            },
            ..S3TransferLimits::default()
        };
        let cfg = S3GatewayConfig::default().with_transfer_limits(custom);
        assert_eq!(cfg.transfer_limits(), custom);
        cfg.validate().unwrap();

        let no_auth = S3AuthAccessConfig {
            use_identity_authority: false,
            ..S3AuthAccessConfig::default()
        };
        assert!(no_auth.validate().is_err());
    }
}
