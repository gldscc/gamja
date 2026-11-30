//! Configuration for stateless `gamja-gw-registry` (TOML + environment overrides).

use model::{DatasetId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use transport::BootstrapConfig;

/// Matches `pool::SYSTEM_DATASET` (`DatasetId(u64::MAX)`) required by `protocol:registry` scope.
pub const REGISTRY_SYSTEM_DATASET: DatasetId = DatasetId(u64::MAX);

const MAX_CONFIG_BYTES: usize = 128 * 1024;

fn default_bind() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 5000))
}
fn default_metrics_bind() -> Option<SocketAddr> {
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9090)))
}
fn default_work_dir() -> PathBuf {
    std::env::temp_dir().join("gamja-gw-registry-spool")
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
const fn default_workers() -> usize {
    4
}
const fn default_stream_bytes() -> usize {
    64 * 1024
}
const fn default_stream_count() -> usize {
    2
}
const fn default_timeout_secs() -> u64 {
    60
}
const fn default_drain_secs() -> u64 {
    30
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
const fn default_spool_bytes() -> u64 {
    16 * 1024 * 1024 * 1024
}
const fn default_ttl_secs() -> u64 {
    86_400
}
const fn default_agent_wait_secs() -> u64 {
    30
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
    #[serde(default = "default_work_dir")]
    pub work_directory: PathBuf,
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
        Self {
            bind: default_bind(),
            metrics_bind: default_metrics_bind(),
            public_origin: default_public_origin(),
            work_directory: default_work_dir(),
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            roles: Vec::new(),
            auth: AuthSettings::default(),
            bootstrap: None,
            max_connections: default_connections(),
            max_active_requests: default_active(),
            storage_workers: default_workers(),
            max_blocking_workers: default_workers(),
            io_worker_threads: None,
            stream_buffer_bytes: default_stream_bytes(),
            stream_buffer_count: default_stream_count(),
            request_timeout_seconds: default_timeout_secs(),
            drain_timeout_seconds: default_drain_secs(),
            max_blob_bytes: default_blob_bytes(),
            max_patch_bytes: default_patch_bytes(),
            max_manifest_bytes: default_manifest_bytes(),
            manifest_memory_bytes: default_manifest_memory(),
            max_uploads: default_uploads(),
            max_spool_bytes: default_spool_bytes(),
            upload_ttl_seconds: default_ttl_secs(),
            agent_wait_seconds: default_agent_wait_secs(),
            cdc_dedup_min_bytes: default_cdc_dedup_min_bytes(),
        }
    }
}

impl RegistryGatewayConfig {
    pub fn read(path: &Path) -> Result<Self> {
        let mut raw = Vec::new();
        File::open(path)?
            .take((MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(Error::InvalidArgument(
                "gamja-gw-registry config exceeds 128 KiB",
            ));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::InvalidArgument("gamja-gw-registry config must be UTF-8"))?;
        let mut cfg: Self = toml::from_str(text)
            .map_err(|_| Error::InvalidArgument("invalid gamja-gw-registry TOML config"))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        if !cfg.work_directory.is_absolute() {
            cfg.work_directory = base.join(&cfg.work_directory);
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

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        if let Some(v) = non_empty(&get, "GAMJA_REGISTRY_BIND") {
            self.bind = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_REGISTRY_BIND"))?;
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
        if let Some(v) = non_empty(&get, "GAMJA_REGISTRY_PUBLIC_ORIGIN")
            .or_else(|| non_empty(&get, "GAMJA_PUBLIC_ORIGIN"))
        {
            self.public_origin = v;
        }
        if let Some(v) = non_empty(&get, "GAMJA_REGISTRY_WORK_DIR") {
            self.work_directory = PathBuf::from(v);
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
        if let Some(v) = non_empty(&get, "GAMJA_REGISTRY_ROLES_JSON") {
            self.roles = serde_json::from_str(&v)
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_REGISTRY_ROLES_JSON"))?;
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
        if let Some(v) = non_empty(&get, "GAMJA_REGISTRY_CDC_DEDUP_MIN_BYTES") {
            self.cdc_dedup_min_bytes = v.parse().map_err(|_| {
                Error::InvalidArgument("invalid GAMJA_REGISTRY_CDC_DEDUP_MIN_BYTES")
            })?;
        }
        if non_empty(&get, "GAMJA_CONTROLLER").is_some() || non_empty(&get, "GAMJA_AGENT").is_some()
        {
            let boot = BootstrapConfig::from_env_with(&get)?;
            self.bootstrap = Some(BootstrapSettings::from(boot));
        }
        Ok(())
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
        let mut cfg = registry::Config::new(REGISTRY_SYSTEM_DATASET, self.work_directory.clone());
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
        BootstrapSettings::resolve(self.bootstrap.as_ref(), "gamja-gw-registry")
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
        if self.max_blocking_workers == 0
            || self.max_blocking_workers > 64
            || self.io_worker_threads.is_some_and(|w| w == 0 || w > 64)
            || !(5..=600).contains(&self.drain_timeout_seconds)
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-gw-registry worker or drain limits",
            ));
        }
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
        if let Some(metrics) = self.metrics_bind
            && metrics.port() != 0
            && self.bind.port() != 0
            && metrics.port() == self.bind.port()
            && (metrics.ip() == self.bind.ip()
                || metrics.ip().is_unspecified()
                || self.bind.ip().is_unspecified())
        {
            return Err(Error::InvalidArgument(
                "registry bind and metrics_bind cannot share a port",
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
        let legacy: RegistryGatewayConfig = toml::from_str("").expect("empty legacy TOML");
        assert!(legacy.io_worker_threads.is_none());
        legacy
            .validate()
            .expect("default registry config validates");

        let from_json: RegistryGatewayConfig = serde_json::from_str("{}").expect("empty JSON");
        assert!(from_json.io_worker_threads.is_none());

        let with_override: RegistryGatewayConfig =
            toml::from_str("io_worker_threads = 6\n").expect("TOML with io_worker_threads");
        assert_eq!(with_override.io_worker_threads, Some(6));
        with_override.validate().expect("override validates");

        let json_override: RegistryGatewayConfig =
            serde_json::from_str(r#"{"io_worker_threads": 4}"#).expect("JSON with override");
        assert_eq!(json_override.io_worker_threads, Some(4));

        for invalid in [0, 65] {
            let bad = RegistryGatewayConfig {
                io_worker_threads: Some(invalid),
                ..RegistryGatewayConfig::default()
            };
            assert!(bad.validate().is_err());
        }
    }
}
