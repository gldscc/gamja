//! Configuration for stateless `gamja-gw-s3` (TOML + environment overrides).

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{BootstrapConfig, BootstrapMode, pki::DEFAULT_RENEW_BEFORE_SECS};
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: usize = 128 * 1024;

fn default_bind() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 9000))
}
fn default_metrics_bind() -> Option<SocketAddr> {
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9090)))
}
fn default_work_dir() -> PathBuf {
    std::env::temp_dir().join("gamja-gw-s3-spool")
}
fn default_public_origin() -> String {
    "https://gamja.local".to_owned()
}
const fn default_connections() -> usize {
    64
}
const fn default_active_requests() -> usize {
    16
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
const fn default_object_bytes() -> u64 {
    5 * 1024 * 1024 * 1024
}
const fn default_spool_bytes() -> u64 {
    16 * 1024 * 1024 * 1024
}
const fn default_timeout_secs() -> u64 {
    30
}
const fn default_drain_secs() -> u64 {
    30
}
const fn default_multipart_uploads() -> usize {
    1024
}
const fn default_multipart_ttl_secs() -> u64 {
    3600
}
const fn default_agent_wait_secs() -> u64 {
    30
}
const fn default_true() -> bool {
    true
}

/// Optional static SigV4 credential for direct/dev setups (in addition to `auth::Authority`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaticCredential {
    pub access_key: String,
    pub secret_key: String,
    pub buckets: Vec<String>,
    #[serde(default = "default_true")]
    pub read: bool,
    #[serde(default = "default_true")]
    pub write: bool,
}

/// Optional TOML bootstrap block (env `GAMJA_CONTROLLER` / `GAMJA_AGENT` takes precedence).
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

/// Minimal authority settings so `gamja-gw-s3` can verify STS/OIDC/local-admin credentials
/// stored in `gamja-agent`'s shared `identity` namespace.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSettings {
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default)]
    pub rbac: Option<auth::rbac::Settings>,
    #[serde(default)]
    pub mapping_files: Vec<PathBuf>,
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            public_origin: default_public_origin(),
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            rbac: None,
            mapping_files: Vec::new(),
        }
    }
}

impl AuthSettings {
    pub fn build(&self) -> Result<auth::Config> {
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
            .rbac
            .as_ref()
            .map(|s| auth::rbac::Policy::new(s.clone()))
            .transpose()?
            .map(std::sync::Arc::new);
        for path in &self.mapping_files {
            let mut bytes = Vec::new();
            File::open(path)?
                .take(60 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > 60 * 1024 {
                return Err(Error::InvalidArgument("identity mapping exceeds 60 KiB"));
            }
            let mapping: auth::Mapping = serde_json::from_slice(&bytes)
                .map_err(|_| Error::InvalidArgument("invalid identity mapping JSON"))?;
            cfg.initial_mappings.push(mapping);
        }
        cfg.validate()?;
        Ok(cfg)
    }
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
    pub static_credentials: Vec<StaticCredential>,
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
        Self {
            bind: default_bind(),
            metrics_bind: default_metrics_bind(),
            work_directory: default_work_dir(),
            buckets: BTreeMap::new(),
            static_credentials: Vec::new(),
            use_identity_authority: true,
            auth: AuthSettings::default(),
            bootstrap: None,
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            storage_workers: default_workers(),
            read_workers: default_workers(),
            max_blocking_workers: default_workers(),
            stream_buffer_bytes: default_stream_bytes(),
            stream_buffer_count: default_stream_count(),
            max_object_bytes: default_object_bytes(),
            max_spool_bytes: default_spool_bytes(),
            request_timeout_seconds: default_timeout_secs(),
            drain_timeout_seconds: default_drain_secs(),
            max_multipart_uploads: default_multipart_uploads(),
            multipart_ttl_seconds: default_multipart_ttl_secs(),
            agent_wait_seconds: default_agent_wait_secs(),
        }
    }
}

impl S3GatewayConfig {
    pub fn read(path: &Path) -> Result<Self> {
        let mut raw = Vec::new();
        File::open(path)?
            .take((MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(Error::InvalidArgument("gamja-gw-s3 config exceeds 128 KiB"));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::InvalidArgument("gamja-gw-s3 config must be UTF-8"))?;
        let mut cfg: Self = toml::from_str(text)
            .map_err(|_| Error::InvalidArgument("invalid gamja-gw-s3 TOML config"))?;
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
        if let Some(v) = non_empty(&get, "GAMJA_S3_BIND") {
            self.bind = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_S3_BIND"))?;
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
        if let Some(v) = non_empty(&get, "GAMJA_S3_WORK_DIR") {
            self.work_directory = PathBuf::from(v);
        }
        if let Some(v) = non_empty(&get, "GAMJA_PUBLIC_ORIGIN") {
            self.auth.public_origin = v;
        }
        if let Some(v) = non_empty(&get, "GAMJA_ALLOW_INSECURE_LOOPBACK") {
            self.auth.allow_insecure_loopback = parse_bool(&v)?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_TRUSTED_PROXY_IPS") {
            self.auth.trusted_proxy_ips = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.parse()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_TRUSTED_PROXY_IPS"))
                })
                .collect::<Result<_>>()?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_TRUSTED_PROXY_CIDRS") {
            self.auth.trusted_proxy_cidrs = v
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(v) = non_empty(&get, "GAMJA_S3_MAX_CONNECTIONS") {
            self.max_connections = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_S3_MAX_CONNECTIONS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_S3_BUCKETS") {
            for entry in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let (name, ds) = entry.split_once('=').ok_or(Error::InvalidArgument(
                    "GAMJA_S3_BUCKETS entries must be <name>=<dataset_id>",
                ))?;
                let id = ds
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| Error::InvalidArgument("invalid bucket dataset id"))?;
                self.buckets.insert(name.trim().to_owned(), id);
            }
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
        if let Some(v) = non_empty(&get, "GAMJA_S3_USE_IDENTITY") {
            self.use_identity_authority = parse_bool(&v)?;
        }
        if let (Some(ak), Some(sk)) = (
            non_empty(&get, "GAMJA_S3_ACCESS_KEY"),
            non_empty(&get, "GAMJA_S3_SECRET_KEY"),
        ) {
            let buckets = non_empty(&get, "GAMJA_S3_STATIC_BUCKETS")
                .map(|b| {
                    b.split(',')
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            self.static_credentials.push(StaticCredential {
                access_key: ak,
                secret_key: sk,
                buckets,
                read: true,
                write: true,
            });
        }
        if non_empty(&get, "GAMJA_CONTROLLER").is_some() || non_empty(&get, "GAMJA_AGENT").is_some()
        {
            let boot = BootstrapConfig::from_env_with(&get)?;
            self.bootstrap = Some(from_bootstrap_config(boot));
        }
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        let Some(boot) = &self.bootstrap else {
            return BootstrapConfig::from_env();
        };
        let has_ctrl = !boot.controller_seeds.is_empty();
        let has_agent = boot.agent_addr.is_some();
        match (has_ctrl, has_agent) {
            (true, true) => Err(Error::InvalidArgument(
                "controller_seeds and agent_addr are mutually exclusive",
            )),
            (false, false) => Err(Error::InvalidArgument(
                "must configure either GAMJA_CONTROLLER or GAMJA_AGENT",
            )),
            (true, false) => Ok(BootstrapConfig {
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
                        .unwrap_or_else(|| "gamja-gw-s3".to_owned()),
                    dns_names: Vec::new(),
                    ip_addrs: Vec::new(),
                    renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
                    discover_wait_ms: 10_000,
                    background_poll_interval: Duration::from_secs(5),
                },
            }),
            (false, true) => {
                let agent_addr = boot.agent_addr.clone().expect("checked");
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
        if self.use_identity_authority {
            self.auth.build()?;
        }
        if !self.use_identity_authority && self.static_credentials.is_empty() {
            return Err(Error::InvalidArgument(
                "gamja-gw-s3 requires use_identity_authority or at least one static_credential",
            ));
        }
        if self.max_connections == 0
            || self.max_connections > 256
            || self.max_active_requests == 0
            || self.max_active_requests > 64
            || self.storage_workers == 0
            || self.storage_workers > 64
            || self.read_workers == 0
            || self.read_workers > 64
            || self.max_blocking_workers == 0
            || self.max_blocking_workers > 64
            || !(4096..=256 * 1024).contains(&self.stream_buffer_bytes)
            || !(1..=8).contains(&self.stream_buffer_count)
            || self.max_object_bytes == 0
            || self.max_spool_bytes < self.max_object_bytes
            || self.request_timeout_seconds == 0
            || !(5..=600).contains(&self.drain_timeout_seconds)
            || self.max_multipart_uploads == 0
            || self.max_multipart_uploads > 8192
            || self.multipart_ttl_seconds == 0
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-gw-s3 resource limits",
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
                "S3 bind and metrics_bind cannot share a port",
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
