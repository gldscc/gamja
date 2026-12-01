//! Configuration for stateless `gamja-gw-registry` (TOML + environment overrides).

use model::{DatasetId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{
    BootstrapConfig, EnvReader, default_agent_wait_secs, default_drain_secs, default_metrics_bind,
    default_spool_bytes, default_stream_bytes, default_stream_count, default_workers,
    gateway::{
        GatewayBaseConfig, GatewayBaseSpec, GatewayBaseView, GatewayBaseViewMut,
        GatewayRuntimeLimits, load_gateway_config_from_env, read_gateway_config_file,
    },
    loopback_addr,
};

const BASE_SPEC: GatewayBaseSpec = GatewayBaseSpec {
    service_name: "gamja-gw-registry",
    bind_env_key: "GAMJA_REGISTRY_BIND",
    invalid_bind_err: "invalid GAMJA_REGISTRY_BIND",
    config_too_large_err: "gamja-gw-registry config exceeds 128 KiB",
    config_utf8_err: "gamja-gw-registry config must be UTF-8",
    invalid_toml_err: "invalid gamja-gw-registry TOML config",
    invalid_limits_err: "invalid gamja-gw-registry worker or drain limits",
    port_collision_err: "registry bind and metrics_bind cannot share a port",
};

/// Matches `pool::SYSTEM_DATASET` (`DatasetId(u64::MAX)`) required by `protocol:registry` scope.
pub const REGISTRY_SYSTEM_DATASET: DatasetId = DatasetId(u64::MAX);

const fn default_bind() -> SocketAddr {
    loopback_addr(5000)
}
fn default_public_origin() -> String {
    "https://registry.gamja.local".to_owned()
}
const fn default_connections() -> usize {
    32
}
const fn default_active() -> usize {
    8
}
const fn default_timeout_secs() -> u64 {
    60
}
const fn default_blob_bytes() -> u64 {
    5 * 1024 * 1024 * 1024
}
const fn default_patch_bytes() -> u64 {
    64 * 1024 * 1024
}
const fn default_manifest_bytes() -> usize {
    4 * 1024 * 1024
}
const fn default_manifest_memory() -> usize {
    32 * 1024 * 1024
}
const fn default_uploads() -> usize {
    1024
}
const fn default_ttl_secs() -> u64 {
    86_400
}
const fn default_cdc_dedup_min_bytes() -> u64 {
    256 * 1024
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryRole {
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub subjects_any: Vec<String>,
    #[serde(default)]
    pub groups_any: Vec<String>,
    #[serde(default)]
    pub roles_any: Vec<String>,
    #[serde(default)]
    pub allow_any_authenticated: bool,
    #[serde(default)]
    pub catalog: bool,
    #[serde(default)]
    pub repositories: Vec<RepositoryGrant>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryGrant {
    pub repository: String,
    #[serde(default)]
    pub pull: bool,
    #[serde(default)]
    pub push: bool,
    #[serde(default)]
    pub delete: bool,
}

pub type BootstrapSettings = transport::BootstrapSettings;

pub type OidcSettings = auth::OidcVerifierSettings;

pub type AuthSettings = auth::RegistryAuthFileSettings;

/// Origin URL, loopback override, and reverse-proxy trust domain settings for `gamja-gw-registry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryOriginSecurityConfig {
    pub public_origin: String,
    pub allow_insecure_loopback: bool,
    pub trusted_proxy_ips: Vec<IpAddr>,
    pub trusted_proxy_cidrs: Vec<String>,
}

impl Default for RegistryOriginSecurityConfig {
    fn default() -> Self {
        Self {
            public_origin: default_public_origin(),
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
        }
    }
}

impl RegistryOriginSecurityConfig {
    pub fn origin(&self, bind: SocketAddr) -> Result<url::Url> {
        parse_registry_origin(&self.public_origin, self.allow_insecure_loopback, bind)
    }

    pub fn validate_proxy_exposure(&self, bind: SocketAddr) -> Result<()> {
        validate_registry_proxy_exposure(bind, &self.trusted_proxy_ips, &self.trusted_proxy_cidrs)
    }

    pub fn as_auth_context(&self) -> auth::AuthOriginContext<'_> {
        auth::AuthOriginContext {
            public_origin: &self.public_origin,
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: &self.trusted_proxy_ips,
            trusted_proxy_cidrs: &self.trusted_proxy_cidrs,
            s3_endpoint: None,
        }
    }
}

/// Connection, stream-buffer, manifest, blob, upload, and CDC storage limits for `gamja-gw-registry`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryStorageLimits {
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub storage_workers: usize,
    pub stream_buffer_bytes: usize,
    pub stream_buffer_count: usize,
    pub request_timeout_seconds: u64,
    pub max_blob_bytes: u64,
    pub max_patch_bytes: u64,
    pub max_manifest_bytes: usize,
    pub manifest_memory_bytes: usize,
    pub max_uploads: usize,
    pub max_spool_bytes: u64,
    pub upload_ttl_seconds: u64,
    pub cdc_dedup_min_bytes: u64,
}

impl Default for RegistryStorageLimits {
    fn default() -> Self {
        Self {
            max_connections: default_connections(),
            max_active_requests: default_active(),
            storage_workers: default_workers(),
            stream_buffer_bytes: default_stream_bytes(),
            stream_buffer_count: default_stream_count(),
            request_timeout_seconds: default_timeout_secs(),
            max_blob_bytes: default_blob_bytes(),
            max_patch_bytes: default_patch_bytes(),
            max_manifest_bytes: default_manifest_bytes(),
            manifest_memory_bytes: default_manifest_memory(),
            max_uploads: default_uploads(),
            max_spool_bytes: default_spool_bytes(),
            upload_ttl_seconds: default_ttl_secs(),
            cdc_dedup_min_bytes: default_cdc_dedup_min_bytes(),
        }
    }
}

impl RegistryStorageLimits {
    pub fn build_registry_config(&self, public_origin: String) -> registry::Config {
        let mut cfg = registry::Config::stateless(REGISTRY_SYSTEM_DATASET);
        cfg.public_origin = Some(public_origin);
        cfg.max_connections = self.max_connections;
        cfg.max_active_requests = self.max_active_requests;
        cfg.storage_workers = self.storage_workers;
        cfg.stream_buffer_bytes = self.stream_buffer_bytes;
        cfg.stream_buffer_count = self.stream_buffer_count;
        cfg.request_timeout = Duration::from_secs(self.request_timeout_seconds);
        cfg.max_blob_bytes = self.max_blob_bytes;
        cfg.max_patch_bytes = self.max_patch_bytes;
        cfg.max_manifest_bytes = self.max_manifest_bytes;
        cfg.manifest_memory_bytes = self.manifest_memory_bytes;
        cfg.max_uploads = self.max_uploads as u64;
        cfg.max_spool_bytes = self.max_spool_bytes;
        cfg.upload_ttl = Duration::from_secs(self.upload_ttl_seconds);
        cfg.cdc_dedup_min_bytes = self.cdc_dedup_min_bytes;
        cfg
    }
}

fn parse_registry_origin(
    public_origin: &str,
    allow_insecure_loopback: bool,
    bind: SocketAddr,
) -> Result<url::Url> {
    let origin = url::Url::parse(public_origin)
        .map_err(|_| Error::InvalidArgument("invalid registry public origin"))?;
    if origin.host_str().is_none()
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.query().is_some()
        || origin.fragment().is_some()
        || origin.path() != "/"
        || !matches!(origin.scheme(), "https" | "http")
    {
        return Err(Error::InvalidArgument(
            "registry origin must be an HTTP(S) origin without path or credentials",
        ));
    }
    let insecure = allow_insecure_loopback
        && bind.ip().is_loopback()
        && origin.host_str().is_some_and(|host| {
            host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        });
    if origin.scheme() != "https" && !insecure {
        return Err(Error::InvalidArgument(
            "registry requires HTTPS; HTTP is restricted to explicit loopback fixtures",
        ));
    }
    Ok(origin)
}

fn validate_registry_proxy_exposure(
    bind: SocketAddr,
    trusted_proxy_ips: &[IpAddr],
    trusted_proxy_cidrs: &[String],
) -> Result<()> {
    if !bind.ip().is_loopback() && trusted_proxy_ips.is_empty() && trusted_proxy_cidrs.is_empty() {
        return Err(Error::InvalidArgument(
            "non-loopback gamja-gw-registry requires trusted_proxy_ips or trusted_proxy_cidrs",
        ));
    }
    Ok(())
}

fn validate_registry_roles(roles: &[RegistryRole]) -> Result<()> {
    let mut names = BTreeSet::new();
    if roles.len() > 64 {
        return Err(Error::InvalidArgument("too many registry roles"));
    }
    for role in roles {
        if role.name.is_empty()
            || role.name.len() > 128
            || !role
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || !names.insert(&role.name)
            || role.repositories.len() > 64
        {
            return Err(Error::InvalidArgument(
                "invalid or duplicate registry role alias",
            ));
        }
        for grant in &role.repositories {
            if grant.repository.is_empty()
                || grant.repository.len() > 255
                || !grant
                    .repository
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"/_.-*?".contains(&b))
            {
                return Err(Error::InvalidArgument(
                    "invalid registry repository pattern",
                ));
            }
        }
    }
    Ok(())
}

/// Top-level configuration for `gamja-gw-registry`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryGatewayConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    /// Legacy optional config field accepted for backwards compatibility with existing TOML
    /// manifests; ignored at runtime because upload staging is fully stateless via
    /// `registry::PersistentState`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_directory: Option<PathBuf>,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default)]
    pub roles: Vec<RegistryRole>,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_active")]
    pub max_active_requests: usize,
    #[serde(default = "default_workers")]
    pub storage_workers: usize,
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
    #[serde(default = "default_stream_bytes")]
    pub stream_buffer_bytes: usize,
    #[serde(default = "default_stream_count")]
    pub stream_buffer_count: usize,
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_blob_bytes")]
    pub max_blob_bytes: u64,
    #[serde(default = "default_patch_bytes")]
    pub max_patch_bytes: u64,
    #[serde(default = "default_manifest_bytes")]
    pub max_manifest_bytes: usize,
    #[serde(default = "default_manifest_memory")]
    pub manifest_memory_bytes: usize,
    #[serde(default = "default_uploads")]
    pub max_uploads: usize,
    #[serde(default = "default_spool_bytes")]
    pub max_spool_bytes: u64,
    #[serde(default = "default_ttl_secs")]
    pub upload_ttl_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default = "default_cdc_dedup_min_bytes")]
    pub cdc_dedup_min_bytes: u64,
}

impl Default for RegistryGatewayConfig {
    fn default() -> Self {
        let base = GatewayBaseConfig::with_bind(default_bind());
        let runtime = GatewayRuntimeLimits::default();
        let origin = RegistryOriginSecurityConfig::default();
        let storage = RegistryStorageLimits::default();
        Self {
            bind: base.bind,
            metrics_bind: base.metrics_bind,
            public_origin: origin.public_origin,
            work_directory: None,
            allow_insecure_loopback: origin.allow_insecure_loopback,
            trusted_proxy_ips: origin.trusted_proxy_ips,
            trusted_proxy_cidrs: origin.trusted_proxy_cidrs,
            roles: Vec::new(),
            auth: AuthSettings::default(),
            bootstrap: base.bootstrap,
            max_connections: storage.max_connections,
            max_active_requests: storage.max_active_requests,
            storage_workers: storage.storage_workers,
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            stream_buffer_bytes: storage.stream_buffer_bytes,
            stream_buffer_count: storage.stream_buffer_count,
            request_timeout_seconds: storage.request_timeout_seconds,
            drain_timeout_seconds: base.drain_timeout_seconds,
            max_blob_bytes: storage.max_blob_bytes,
            max_patch_bytes: storage.max_patch_bytes,
            max_manifest_bytes: storage.max_manifest_bytes,
            manifest_memory_bytes: storage.manifest_memory_bytes,
            max_uploads: storage.max_uploads,
            max_spool_bytes: storage.max_spool_bytes,
            upload_ttl_seconds: storage.upload_ttl_seconds,
            agent_wait_seconds: base.agent_wait_seconds,
            cdc_dedup_min_bytes: storage.cdc_dedup_min_bytes,
        }
    }
}

impl RegistryGatewayConfig {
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

    /// Snapshot the origin/TLS and trusted-proxy security domain settings.
    pub fn origin_security(&self) -> RegistryOriginSecurityConfig {
        RegistryOriginSecurityConfig {
            public_origin: self.public_origin.clone(),
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: self.trusted_proxy_ips.clone(),
            trusted_proxy_cidrs: self.trusted_proxy_cidrs.clone(),
        }
    }

    /// Apply a cohesive [`RegistryOriginSecurityConfig`] block.
    pub fn with_origin_security(mut self, origin: RegistryOriginSecurityConfig) -> Self {
        self.public_origin = origin.public_origin;
        self.allow_insecure_loopback = origin.allow_insecure_loopback;
        self.trusted_proxy_ips = origin.trusted_proxy_ips;
        self.trusted_proxy_cidrs = origin.trusted_proxy_cidrs;
        self
    }

    /// Snapshot the registry storage, buffer, manifest, and upload limits.
    pub const fn storage_limits(&self) -> RegistryStorageLimits {
        RegistryStorageLimits {
            max_connections: self.max_connections,
            max_active_requests: self.max_active_requests,
            storage_workers: self.storage_workers,
            stream_buffer_bytes: self.stream_buffer_bytes,
            stream_buffer_count: self.stream_buffer_count,
            request_timeout_seconds: self.request_timeout_seconds,
            max_blob_bytes: self.max_blob_bytes,
            max_patch_bytes: self.max_patch_bytes,
            max_manifest_bytes: self.max_manifest_bytes,
            manifest_memory_bytes: self.manifest_memory_bytes,
            max_uploads: self.max_uploads,
            max_spool_bytes: self.max_spool_bytes,
            upload_ttl_seconds: self.upload_ttl_seconds,
            cdc_dedup_min_bytes: self.cdc_dedup_min_bytes,
        }
    }

    /// Apply a cohesive [`RegistryStorageLimits`] block.
    pub const fn with_storage_limits(mut self, limits: RegistryStorageLimits) -> Self {
        self.max_connections = limits.max_connections;
        self.max_active_requests = limits.max_active_requests;
        self.storage_workers = limits.storage_workers;
        self.stream_buffer_bytes = limits.stream_buffer_bytes;
        self.stream_buffer_count = limits.stream_buffer_count;
        self.request_timeout_seconds = limits.request_timeout_seconds;
        self.max_blob_bytes = limits.max_blob_bytes;
        self.max_patch_bytes = limits.max_patch_bytes;
        self.max_manifest_bytes = limits.max_manifest_bytes;
        self.manifest_memory_bytes = limits.manifest_memory_bytes;
        self.max_uploads = limits.max_uploads;
        self.max_spool_bytes = limits.max_spool_bytes;
        self.upload_ttl_seconds = limits.upload_ttl_seconds;
        self.cdc_dedup_min_bytes = limits.cdc_dedup_min_bytes;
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
            |_base, _cfg| {},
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
        env.apply_origin_security_env(
            &["GAMJA_REGISTRY_PUBLIC_ORIGIN", "GAMJA_PUBLIC_ORIGIN"],
            &mut self.public_origin,
            &mut self.allow_insecure_loopback,
            &mut self.trusted_proxy_ips,
            &mut self.trusted_proxy_cidrs,
        )?;
        if let Some(v) = env.get("GAMJA_REGISTRY_WORK_DIR") {
            self.work_directory = Some(PathBuf::from(v));
        }
        if let Some(v) = env.get("GAMJA_REGISTRY_ROLES_JSON") {
            self.roles = serde_json::from_str(&v)
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_REGISTRY_ROLES_JSON"))?;
        }
        env.set_parsed(
            "GAMJA_REGISTRY_CDC_DEDUP_MIN_BYTES",
            &mut self.cdc_dedup_min_bytes,
            "invalid GAMJA_REGISTRY_CDC_DEDUP_MIN_BYTES",
        )
    }

    pub fn origin(&self) -> Result<url::Url> {
        parse_registry_origin(&self.public_origin, self.allow_insecure_loopback, self.bind)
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

    pub fn build_registry_config(&self) -> registry::Config {
        self.storage_limits()
            .build_registry_config(self.public_origin.clone())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base().build_bootstrap_config(BASE_SPEC.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        self.origin()?;
        self.build_auth_config()?;
        self.build_registry_config().validate()?;
        validate_registry_proxy_exposure(
            self.bind,
            &self.trusted_proxy_ips,
            &self.trusted_proxy_cidrs,
        )?;
        self.runtime_limits()
            .validate(64, BASE_SPEC.invalid_limits_err)?;
        self.base()
            .validate_drain_timeout(BASE_SPEC.invalid_limits_err)?;
        validate_registry_roles(&self.roles)?;
        self.base().validate(&BASE_SPEC)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_worker_threads_is_backward_compatible_and_validated() {
        let legacy: RegistryGatewayConfig = toml::from_str("").unwrap();
        assert!(legacy.io_worker_threads.is_none());
        assert!(legacy.work_directory.is_none());
        legacy.validate().unwrap();
        let with_legacy_dir: RegistryGatewayConfig =
            toml::from_str("work_directory = \"/var/spool/gamja/registry\"\n").unwrap();
        assert_eq!(
            with_legacy_dir.work_directory,
            Some(PathBuf::from("/var/spool/gamja/registry"))
        );
        with_legacy_dir.validate().unwrap();
        assert!(
            serde_json::from_str::<RegistryGatewayConfig>("{}")
                .unwrap()
                .io_worker_threads
                .is_none()
        );
        let over: RegistryGatewayConfig = toml::from_str("io_worker_threads = 6\n").unwrap();
        assert_eq!(over.io_worker_threads, Some(6));
        over.validate().unwrap();
        assert_eq!(
            serde_json::from_str::<RegistryGatewayConfig>(r#"{"io_worker_threads":4}"#)
                .unwrap()
                .io_worker_threads,
            Some(4)
        );
        for bad in [0, 65] {
            assert!(
                RegistryGatewayConfig {
                    io_worker_threads: Some(bad),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
    }

    #[test]
    fn registry_domain_sub_configs_round_trip_and_validate() {
        let storage = RegistryStorageLimits {
            max_connections: 16,
            request_timeout_seconds: 90,
            ..RegistryStorageLimits::default()
        };
        let origin = RegistryOriginSecurityConfig {
            public_origin: "https://reg.example.com".to_owned(),
            trusted_proxy_cidrs: vec!["10.0.0.0/8".to_owned()],
            ..RegistryOriginSecurityConfig::default()
        };
        let cfg = RegistryGatewayConfig::default()
            .with_origin_security(origin.clone())
            .with_storage_limits(storage);
        assert_eq!(cfg.origin_security(), origin);
        assert_eq!(cfg.storage_limits(), storage);
        cfg.validate().unwrap();
    }
}
