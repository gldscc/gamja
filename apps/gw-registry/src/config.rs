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
        Self {
            bind: base.bind,
            metrics_bind: base.metrics_bind,
            public_origin: default_public_origin(),
            work_directory: None,
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            roles: Vec::new(),
            auth: AuthSettings::default(),
            bootstrap: base.bootstrap,
            max_connections: default_connections(),
            max_active_requests: default_active(),
            storage_workers: default_workers(),
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            stream_buffer_bytes: default_stream_bytes(),
            stream_buffer_count: default_stream_count(),
            request_timeout_seconds: default_timeout_secs(),
            drain_timeout_seconds: base.drain_timeout_seconds,
            max_blob_bytes: default_blob_bytes(),
            max_patch_bytes: default_patch_bytes(),
            max_manifest_bytes: default_manifest_bytes(),
            manifest_memory_bytes: default_manifest_memory(),
            max_uploads: default_uploads(),
            max_spool_bytes: default_spool_bytes(),
            upload_ttl_seconds: default_ttl_secs(),
            agent_wait_seconds: base.agent_wait_seconds,
            cdc_dedup_min_bytes: default_cdc_dedup_min_bytes(),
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
        let origin = url::Url::parse(&self.public_origin)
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
        let insecure = self.allow_insecure_loopback
            && self.bind.ip().is_loopback()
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
        let mut cfg = registry::Config::stateless(REGISTRY_SYSTEM_DATASET);
        cfg.public_origin = Some(self.public_origin.clone());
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

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base().build_bootstrap_config(BASE_SPEC.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        self.origin()?;
        self.build_auth_config()?;
        self.build_registry_config().validate()?;
        if !self.bind.ip().is_loopback()
            && self.trusted_proxy_ips.is_empty()
            && self.trusted_proxy_cidrs.is_empty()
        {
            return Err(Error::InvalidArgument(
                "non-loopback gamja-gw-registry requires trusted_proxy_ips or trusted_proxy_cidrs",
            ));
        }
        self.runtime_limits()
            .validate(64, BASE_SPEC.invalid_limits_err)?;
        self.base()
            .validate_drain_timeout(BASE_SPEC.invalid_limits_err)?;
        let mut names = BTreeSet::new();
        if self.roles.len() > 64 {
            return Err(Error::InvalidArgument("too many registry roles"));
        }
        for role in &self.roles {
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
                    || !grant.repository.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"/_.-*?".contains(&b)
                    })
                {
                    return Err(Error::InvalidArgument(
                        "invalid registry repository pattern",
                    ));
                }
            }
        }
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
}
