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
use transport::{BootstrapConfig, BootstrapMode, pki::DEFAULT_RENEW_BEFORE_SECS};
use zeroize::Zeroizing;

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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapSettings {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controller_seeds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pki_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_file: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcSettings {
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub allowed_algorithms: Vec<String>,
    #[serde(default)]
    pub approved_endpoint_origins: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSettings {
    #[serde(default)]
    pub rbac: Option<auth::rbac::Settings>,
    #[serde(default)]
    pub oidc: Option<OidcSettings>,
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
            self.bootstrap = Some(from_bootstrap_config(boot));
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
        let mut cfg = auth::Config::new(&self.public_origin)?;
        cfg.allow_insecure_loopback = self.allow_insecure_loopback;
        cfg.trusted_proxy_ips = self.trusted_proxy_ips.clone();
        cfg.trusted_proxy_cidrs = self
            .trusted_proxy_cidrs
            .iter()
            .map(|c| {
                c.parse()
                    .map_err(|_| Error::InvalidArgument("invalid trusted proxy CIDR"))
            })
            .collect::<Result<_>>()?;
        cfg.rbac = self
            .auth
            .rbac
            .as_ref()
            .map(|s| auth::rbac::Policy::new(s.clone()))
            .transpose()?
            .map(std::sync::Arc::new);
        if let Some(oidc) = &self.auth.oidc {
            let mut o = auth::OidcConfig::new(&oidc.issuer, &oidc.client_id);
            o.approved_endpoint_origins = oidc.approved_endpoint_origins.clone();
            if !oidc.allowed_algorithms.is_empty() {
                o.allowed_algorithms = oidc
                    .allowed_algorithms
                    .iter()
                    .map(|a| match a.as_str() {
                        "RS256" => Ok(auth::oidc::JwtAlgorithm::RS256),
                        "ES256" => Ok(auth::oidc::JwtAlgorithm::ES256),
                        "EdDSA" => Ok(auth::oidc::JwtAlgorithm::EdDSA),
                        _ => Err(Error::InvalidArgument("unsupported OIDC algorithm")),
                    })
                    .collect::<Result<_>>()?;
            }
            cfg.oidc = Some(o);
        }
        cfg.validate()?;
        Ok(cfg)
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
        let Some(boot) = &self.bootstrap else {
            return BootstrapConfig::from_env();
        };
        match (!boot.controller_seeds.is_empty(), boot.agent_addr.clone()) {
            (true, Some(_)) => Err(Error::InvalidArgument(
                "controller_seeds and agent_addr are mutually exclusive",
            )),
            (false, None) => Err(Error::InvalidArgument(
                "must configure either GAMJA_CONTROLLER or GAMJA_AGENT",
            )),
            (true, None) => Ok(BootstrapConfig {
                mode: BootstrapMode::Cluster {
                    controller_seeds: boot.controller_seeds.clone(),
                    join_token: boot.join_token.as_ref().map(|t| Zeroizing::new(t.clone())),
                    pki_dir: boot
                        .pki_dir
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(transport::DEFAULT_PKI_DIR)),
                    node_id: boot
                        .node_id
                        .clone()
                        .unwrap_or_else(|| "gamja-gw-registry".to_owned()),
                    dns_names: Vec::new(),
                    ip_addrs: Vec::new(),
                    renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
                    discover_wait_ms: 10_000,
                    background_poll_interval: Duration::from_secs(5),
                },
            }),
            (false, Some(agent_addr)) => {
                let _ = transport::bootstrap::parse_direct_agent_endpoint(&agent_addr)?;
                let bearer_token = if let Some(tok) = &boot.agent_token {
                    Some(Zeroizing::new(tok.clone()))
                } else if let Some(file) = &boot.agent_token_file {
                    Some(Zeroizing::new(transport::control::read_token(file)?))
                } else {
                    None
                };
                Ok(BootstrapConfig {
                    mode: BootstrapMode::DirectAgent {
                        agent_addr,
                        tls_dir: boot.tls_dir.clone(),
                        bearer_token,
                    },
                })
            }
        }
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

fn from_bootstrap_config(boot: BootstrapConfig) -> BootstrapSettings {
    match boot.mode {
        BootstrapMode::Cluster {
            controller_seeds,
            join_token,
            pki_dir,
            node_id,
            ..
        } => BootstrapSettings {
            controller_seeds,
            join_token: join_token.map(|t| t.to_string()),
            pki_dir: Some(pki_dir),
            node_id: Some(node_id),
            agent_addr: None,
            tls_dir: None,
            agent_token: None,
            agent_token_file: None,
        },
        BootstrapMode::DirectAgent {
            agent_addr,
            tls_dir,
            bearer_token,
        } => BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent_addr),
            tls_dir,
            agent_token: bearer_token.map(|t| t.to_string()),
            agent_token_file: None,
        },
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
