use contracts::SecretString;
use model::{Error, Result, env};
use pki::{DEFAULT_RENEW_BEFORE_SECS, JoinToken, validate_node_id};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{BootstrapConfig, BootstrapMode, DEFAULT_PKI_DIR};
use zeroize::Zeroizing;

pub const STRIPE_BYTES: u64 = 64 * 1024;
pub const MAX_OWNERS: usize = 64;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub shard: u32,
    pub pool: String,
    pub address: SocketAddr,
    pub epoch: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub ca: PathBuf,
    pub certificate: PathBuf,
    pub key: PathBuf,
}

fn default_pki_dir() -> PathBuf {
    PathBuf::from(DEFAULT_PKI_DIR)
}

fn default_node_id() -> String {
    "gamja-csi-controller".to_owned()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    pub socket: PathBuf,
    pub cluster: String,
    /// `gamja-controller:7443` mTLS seed endpoints (also read from `GAMJA_CONTROLLER`).
    #[serde(default)]
    pub controller_seeds: Vec<String>,
    /// Directory storing auto-enrolled mTLS leaf certificate, key, and cluster CA.
    #[serde(default = "default_pki_dir")]
    pub pki_dir: PathBuf,
    /// Stable node/pod identity used for SPIFFE SAN enrollment (also read from `GAMJA_NODE_ID`/`HOSTNAME`).
    #[serde(default = "default_node_id")]
    pub node_id: String,
    /// Optional one-time join token (outside Kubernetes Zero-Touch Projected SA enrollment).
    #[serde(default)]
    pub join_token: Option<SecretString>,
    pub failover_config: Option<PathBuf>,
    /// Optional `:9090` Prometheus/probe bind address (also read from `GAMJA_METRICS_BIND`).
    #[serde(default)]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default)]
    pub rendezvous: bool,
}

impl ControllerConfig {
    pub fn effective_controller_seeds(&self) -> Vec<String> {
        if !self.controller_seeds.is_empty() {
            return self.controller_seeds.clone();
        }
        std::env::var(env::CONTROLLER)
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn effective_metrics_bind(&self) -> Result<Option<SocketAddr>> {
        if let Some(addr) = self.metrics_bind {
            return Ok(Some(addr));
        }
        match std::env::var(env::METRICS_BIND) {
            Ok(raw) if !raw.trim().is_empty() => {
                raw.trim().parse::<SocketAddr>().map(Some).map_err(|_| {
                    Error::InvalidArgument("invalid GAMJA_METRICS_BIND address".into())
                })
            }
            _ => Ok(None),
        }
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        let seeds = self.effective_controller_seeds();
        if seeds.is_empty() {
            return Err(Error::InvalidArgument(
                "CSI controller requires at least one gamja-controller seed (controller_seeds or GAMJA_CONTROLLER)".into(),
            ));
        }
        let normalized_seeds = seeds
            .into_iter()
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .collect();
        Ok(BootstrapConfig {
            mode: BootstrapMode::Cluster {
                controller_seeds: normalized_seeds,
                join_token: self
                    .join_token
                    .as_ref()
                    .map(|t| Zeroizing::new(t.expose_secret().to_owned())),
                pki_dir: self.pki_dir.clone(),
                node_id: self.node_id.clone(),
                dns_names: Vec::new(),
                ip_addrs: Vec::new(),
                renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
                discover_wait_ms: 10_000,
                background_poll_interval: Duration::from_secs(5),
            },
        })
    }

    pub fn read(path: &Path) -> Result<Self> {
        let mut config: Self = read_config(path)?;
        if let Ok(dir) = std::env::var(env::PKI_DIR)
            && !dir.trim().is_empty()
        {
            config.pki_dir = PathBuf::from(dir.trim());
        }
        if let Some(node_id) = std::env::var(env::NODE_ID)
            .ok()
            .or_else(|| std::env::var("HOSTNAME").ok())
            .filter(|v| !v.trim().is_empty())
        {
            config.node_id = node_id.trim().to_owned();
        }
        if let Ok(tok) = std::env::var(env::JOIN_TOKEN)
            && !tok.trim().is_empty()
        {
            config.join_token = Some(SecretString::new(tok.trim()));
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        identity(&self.cluster)?;
        if !self.socket.is_absolute() {
            return Err(Error::InvalidArgument(
                "CSI socket path must be absolute".into(),
            ));
        }
        if self.pki_dir.as_os_str().is_empty() {
            return Err(Error::InvalidArgument(
                "CSI pki_dir must not be empty".into(),
            ));
        }
        validate_node_id(&self.node_id)?;
        if self
            .failover_config
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            return Err(Error::InvalidArgument(
                "CSI failover config path must be absolute".into(),
            ));
        }
        let seeds = self.effective_controller_seeds();
        if seeds.is_empty() {
            return Err(Error::InvalidArgument(
                "CSI controller requires controller_seeds or GAMJA_CONTROLLER".into(),
            ));
        }
        for seed in &seeds {
            if !seed.trim().starts_with("https://") {
                return Err(Error::InvalidArgument(
                    "CSI controller_seeds entries must use https://".into(),
                ));
            }
        }
        if let Some(tok) = &self.join_token {
            JoinToken::parse(tok.expose_secret())?;
        }
        Ok(())
    }
}

impl Route {
    pub fn validate(&self) -> Result<()> {
        identity(&self.pool)?;
        if self.shard >= 65_536
            || self.epoch == 0
            || self.address.port() == 0
            || self.address.ip().is_unspecified()
            || self.address.ip().is_multicast()
        {
            return Err(Error::InvalidArgument("invalid CSI owner route".into()));
        }
        Ok(())
    }
}

pub fn read_config<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = model::fs::read_text(path, 64 * 1024)?;
    toml::from_str(&text).map_err(|_| Error::InvalidArgument("invalid CSI config".into()))
}

pub fn identity(value: &str) -> Result<[u8; 16]> {
    model::hex::parse_nonzero_u128(value)
        .map(u128::to_be_bytes)
        .ok_or(Error::InvalidArgument(
            "CSI identity must be 32 non-zero hexadecimal digits".into(),
        ))
}

pub fn hex(bytes: [u8; 16]) -> String {
    model::hex::encode(&bytes)
}
