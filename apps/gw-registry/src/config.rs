//! Configuration for stateless `gamja-gw-registry` (TOML + environment overrides).

use contracts::{registry::RegistryRole, validation::RejectUnknownFields};
use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, OriginSecurity, RuntimeLimits, TransferBounds,
    TransferLimits, TransferLimitsWire, load_env, loopback_addr, read_config,
};
use model::{DatasetId, Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use transport::BootstrapConfig;

const BASE_SPEC: BaseSpec = BaseSpec {
    service_name: "gamja-gw-registry",
    bind_env_key: gamja_env::REGISTRY_BIND,
    invalid_bind_err: "invalid GAMJA_REGISTRY_BIND",
    config_too_large_err: "gamja-gw-registry config exceeds 128 KiB",
    config_utf8_err: "gamja-gw-registry config must be UTF-8",
    invalid_toml_err: "invalid gamja-gw-registry TOML config",
    invalid_limits_err: "invalid gamja-gw-registry worker or drain limits",
    port_collision_err: "registry bind and metrics_bind cannot share a port",
};

const fn default_bind() -> SocketAddr {
    loopback_addr(5000)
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
const fn default_security_max_staleness_secs() -> u64 {
    auth::authz::DEFAULT_SECURITY_MAX_STALENESS_SECS
}
fn default_role_claim() -> String {
    "role".to_owned()
}

/// Declarative authz bootstrap, staleness, and Role-First JWT claim settings for `gamja-gw-registry`.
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

pub type AuthSettings = auth::RegistryAuthFileSettings;

/// Connection, stream-buffer, manifest, blob, upload, and CDC storage limits for `gamja-gw-registry`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RegistryStorageLimits {
    #[serde(flatten)]
    pub stream: TransferLimits,
    pub max_blob_bytes: u64,
    pub max_patch_bytes: u64,
    pub max_manifest_bytes: usize,
    pub manifest_memory_bytes: usize,
    pub max_uploads: usize,
    pub upload_ttl_seconds: u64,
    pub cdc_dedup_min_bytes: u64,
}

#[derive(Deserialize)]
struct RegistryStorageBoundsWire {
    #[serde(default = "default_blob_bytes")]
    max_blob_bytes: u64,
    #[serde(default = "default_patch_bytes")]
    max_patch_bytes: u64,
    #[serde(default = "default_manifest_bytes")]
    max_manifest_bytes: usize,
    #[serde(default = "default_manifest_memory")]
    manifest_memory_bytes: usize,
    #[serde(default = "default_uploads")]
    max_uploads: usize,
    #[serde(default = "default_ttl_secs")]
    upload_ttl_seconds: u64,
    #[serde(default = "default_cdc_dedup_min_bytes")]
    cdc_dedup_min_bytes: u64,
}

impl RegistryStorageBoundsWire {
    fn into_limits(self, stream: TransferLimitsWire) -> RegistryStorageLimits {
        RegistryStorageLimits {
            stream: stream.into_limits(default_active(), default_timeout_secs()),
            max_blob_bytes: self.max_blob_bytes,
            max_patch_bytes: self.max_patch_bytes,
            max_manifest_bytes: self.max_manifest_bytes,
            manifest_memory_bytes: self.manifest_memory_bytes,
            max_uploads: self.max_uploads,
            upload_ttl_seconds: self.upload_ttl_seconds,
            cdc_dedup_min_bytes: self.cdc_dedup_min_bytes,
        }
    }
}

impl Default for RegistryStorageLimits {
    fn default() -> Self {
        Self {
            stream: TransferLimits {
                max_active_requests: default_active(),
                request_timeout_seconds: default_timeout_secs(),
                ..TransferLimits::default()
            },
            max_blob_bytes: default_blob_bytes(),
            max_patch_bytes: default_patch_bytes(),
            max_manifest_bytes: default_manifest_bytes(),
            manifest_memory_bytes: default_manifest_memory(),
            max_uploads: default_uploads(),
            upload_ttl_seconds: default_ttl_secs(),
            cdc_dedup_min_bytes: default_cdc_dedup_min_bytes(),
        }
    }
}

impl RegistryStorageLimits {
    pub fn stream_bounds(&self) -> TransferBounds {
        TransferBounds::standard(128, 32, 16, 86_400, self.max_blob_bytes, 1024u64.pow(4))
    }

    pub fn build_registry_config(&self, public_origin: String) -> registry::Config {
        let mut cfg = registry::Config::stateless(DatasetId::SYSTEM);
        cfg.public_origin = Some(public_origin);
        cfg.max_connections = self.stream.max_connections;
        cfg.max_active_requests = self.stream.max_active_requests;
        cfg.storage_workers = self.stream.storage_workers;
        cfg.stream_buffer_bytes = self.stream.stream_buffer_bytes;
        cfg.stream_buffer_count = self.stream.stream_buffer_count;
        cfg.request_timeout = Duration::from_secs(self.stream.request_timeout_seconds);
        cfg.max_blob_bytes = self.max_blob_bytes;
        cfg.max_patch_bytes = self.max_patch_bytes;
        cfg.max_manifest_bytes = self.max_manifest_bytes;
        cfg.manifest_memory_bytes = self.manifest_memory_bytes;
        cfg.max_uploads = self.max_uploads as u64;
        cfg.max_spool_bytes = self.stream.max_spool_bytes;
        cfg.upload_ttl = Duration::from_secs(self.upload_ttl_seconds);
        cfg.cdc_dedup_min_bytes = self.cdc_dedup_min_bytes;
        cfg
    }
}

fn validate_registry_roles(roles: &[RegistryRole]) -> Result<()> {
    let mut names = BTreeSet::new();
    if roles.len() > 64 {
        return Err(Error::InvalidArgument("too many registry roles".into()));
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
                "invalid or duplicate registry role alias".into(),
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
                    "invalid registry repository pattern".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Top-level configuration for `gamja-gw-registry`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(from = "RegistryGatewayConfigWire")]
pub struct RegistryGatewayConfig {
    #[serde(flatten)]
    pub base: BaseConfig,
    #[serde(flatten)]
    pub origin: OriginSecurity,
    #[serde(flatten)]
    pub runtime: RuntimeLimits,
    #[serde(flatten)]
    pub limits: RegistryStorageLimits,
    /// Optional directory config field accepted for TOML manifests; ignored at runtime
    /// because upload staging is fully stateless via `registry::PersistentState`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_directory: Option<PathBuf>,
    #[serde(default)]
    pub roles: Vec<RegistryRole>,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default)]
    pub authz: AuthzSettings,
}

#[derive(Deserialize)]
struct RegistryGatewayConfigWire {
    #[serde(flatten)]
    base: BaseConfigWire,
    #[serde(flatten)]
    origin: OriginSecurity,
    #[serde(flatten)]
    runtime: RuntimeLimits,
    #[serde(flatten)]
    stream: TransferLimitsWire,
    #[serde(flatten)]
    limits: RegistryStorageBoundsWire,
    #[serde(default)]
    work_directory: Option<PathBuf>,
    #[serde(default)]
    roles: Vec<RegistryRole>,
    #[serde(default)]
    auth: AuthSettings,
    #[serde(default)]
    authz: AuthzSettings,
    #[serde(flatten)]
    _deny_unknown: RejectUnknownFields,
}

impl From<RegistryGatewayConfigWire> for RegistryGatewayConfig {
    fn from(w: RegistryGatewayConfigWire) -> Self {
        Self {
            base: w.base.into_base(default_bind()),
            origin: w.origin,
            runtime: w.runtime,
            limits: w.limits.into_limits(w.stream),
            work_directory: w.work_directory,
            roles: w.roles,
            auth: w.auth,
            authz: w.authz,
        }
    }
}

impl Default for RegistryGatewayConfig {
    fn default() -> Self {
        Self {
            base: BaseConfig::with_bind(default_bind()),
            origin: OriginSecurity::default(),
            runtime: RuntimeLimits::default(),
            limits: RegistryStorageLimits::default(),
            work_directory: None,
            roles: Vec::new(),
            auth: AuthSettings::default(),
            authz: AuthzSettings::default(),
        }
    }
}

impl RegistryGatewayConfig {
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
        self.base.apply_env(&env, &BASE_SPEC)?;
        self.origin.apply_env(
            &env,
            &[gamja_env::REGISTRY_PUBLIC_ORIGIN, gamja_env::PUBLIC_ORIGIN],
        )?;
        if let Some(v) = env.get("GAMJA_REGISTRY_WORK_DIR") {
            self.work_directory = Some(PathBuf::from(v));
        }
        if let Some(v) = env.get("GAMJA_AUTHZ_BOOTSTRAP_FILE") {
            self.authz.bootstrap_file = Some(PathBuf::from(v));
        }
        env.set_parsed(
            "GAMJA_SECURITY_MAX_STALENESS_SECS",
            &mut self.authz.security_max_staleness_secs,
            "invalid GAMJA_SECURITY_MAX_STALENESS_SECS",
        )?;
        if let Some(v) = env.get("GAMJA_REGISTRY_ROLE_CLAIM") {
            self.authz.role_claim = v;
        }
        if let Some(v) = env.get("GAMJA_REGISTRY_ROLES_JSON") {
            self.roles = serde_json::from_str(&v)
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_REGISTRY_ROLES_JSON".into()))?;
        }
        env.set_parsed(
            "GAMJA_REGISTRY_CDC_DEDUP_MIN_BYTES",
            &mut self.limits.cdc_dedup_min_bytes,
            "invalid GAMJA_REGISTRY_CDC_DEDUP_MIN_BYTES",
        )
    }

    pub fn origin_url(&self) -> Result<url::Url> {
        self.origin.parse_origin(self.base.bind)
    }

    pub fn build_auth_config(&self) -> Result<auth::Config> {
        let network = auth::AuthNetworkConfig::from_parts(
            &self.origin.public_origin,
            self.origin.allow_insecure_loopback,
            &self.origin.trusted_proxy_ips,
            &self.origin.trusted_proxy_cidrs,
            None,
        )?;
        self.auth.to_auth_config(network)
    }

    pub fn build_registry_config(&self) -> registry::Config {
        self.limits
            .build_registry_config(self.origin.public_origin.clone())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base.build_bootstrap_config(BASE_SPEC.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        if self.authz.security_max_staleness_secs == 0 || self.authz.role_claim.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "invalid gamja-gw-registry authz configuration".into(),
            ));
        }
        self.origin_url()?;
        self.build_auth_config()?;
        self.limits
            .stream
            .validate(&self.limits.stream_bounds(), BASE_SPEC.invalid_limits_err)?;
        self.build_registry_config().validate()?;
        self.origin.validate_proxy_exposure(
            self.base.bind,
            "non-loopback gamja-gw-registry requires trusted_proxy_ips or trusted_proxy_cidrs",
        )?;
        self.runtime.validate(64, BASE_SPEC.invalid_limits_err)?;
        validate_registry_roles(&self.roles)?;
        self.base.validate(&BASE_SPEC)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_worker_threads_is_backward_compatible_and_validated() {
        let legacy: RegistryGatewayConfig = toml::from_str("").unwrap();
        assert!(legacy.runtime.io_worker_threads.is_none());
        assert!(legacy.work_directory.is_none());
        assert_eq!(legacy.base.bind, default_bind());
        assert_eq!(legacy.limits.stream.request_timeout_seconds, 60);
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
                .runtime
                .io_worker_threads
                .is_none()
        );
        let over: RegistryGatewayConfig = toml::from_str("io_worker_threads = 6\n").unwrap();
        assert_eq!(over.runtime.io_worker_threads, Some(6));
        over.validate().unwrap();
        assert_eq!(
            serde_json::from_str::<RegistryGatewayConfig>(r#"{"io_worker_threads":4}"#)
                .unwrap()
                .runtime
                .io_worker_threads,
            Some(4)
        );
        assert!(toml::from_str::<RegistryGatewayConfig>("unknown_field = 1\n").is_err());
        assert!(serde_json::from_str::<RegistryGatewayConfig>(r#"{"unknown_field":1}"#).is_err());
        for bad in [0, 65] {
            let mut cfg = RegistryGatewayConfig::default();
            cfg.runtime.io_worker_threads = Some(bad);
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn registry_domain_sub_configs_round_trip_and_validate() {
        let limits = RegistryStorageLimits {
            stream: TransferLimits {
                max_connections: 16,
                request_timeout_seconds: 90,
                ..TransferLimits::default()
            },
            ..RegistryStorageLimits::default()
        };
        let origin = OriginSecurity {
            public_origin: "https://reg.example.com".to_owned(),
            trusted_proxy_cidrs: vec!["10.0.0.0/8".to_owned()],
            ..OriginSecurity::default()
        };
        let cfg = RegistryGatewayConfig {
            origin: origin.clone(),
            limits,
            ..RegistryGatewayConfig::default()
        };
        assert_eq!(cfg.origin, origin);
        assert_eq!(cfg.limits, limits);
        cfg.validate().unwrap();
        let serialized = toml::to_string(&cfg).unwrap();
        let reparsed: RegistryGatewayConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(reparsed.origin, origin);
        assert_eq!(reparsed.limits, limits);
    }
}
