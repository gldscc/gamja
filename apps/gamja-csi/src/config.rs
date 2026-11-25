use contracts::block::SECTOR_BYTES;
use model::{Error, Result};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};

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
pub struct Target {
    pub route: Route,
    pub capacity_bytes: u64,
    #[serde(default = "unit_weight")]
    pub weight: u8,
    pub node: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub ca: PathBuf,
    pub certificate: PathBuf,
    pub key: PathBuf,
    /// Optional legacy bearer token file. Omit when connecting to `:7000` mTLS `gamja-agent`
    /// authenticated purely by SPIFFE X.509 client identity.
    #[serde(default)]
    pub token: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    pub socket: PathBuf,
    pub state: PathBuf,
    pub cluster: String,
    pub credentials: Credentials,
    pub owners: Vec<Target>,
    pub failover_config: Option<PathBuf>,
    pub control_plane: Option<PathBuf>,
    /// Optional `gamja-controller:7443` mTLS seed endpoints (also read from `GAMJA_CONTROLLER`).
    #[serde(default)]
    pub controller_seeds: Vec<String>,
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
        std::env::var("GAMJA_CONTROLLER")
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
        match std::env::var("GAMJA_METRICS_BIND") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<SocketAddr>()
                .map(Some)
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_METRICS_BIND address")),
            _ => Ok(None),
        }
    }
    pub fn read(path: &Path) -> Result<Self> {
        let config: Self = read_config(path)?;
        identity(&config.cluster)?;
        if !config.socket.is_absolute() || !config.state.is_absolute() {
            return Err(Error::InvalidArgument(
                "CSI socket and state paths must be absolute",
            ));
        }
        if config
            .failover_config
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            return Err(Error::InvalidArgument(
                "CSI failover config path must be absolute",
            ));
        }
        if !(2..=MAX_OWNERS).contains(&config.owners.len()) {
            return Err(Error::InvalidArgument(
                "CSI requires 2..=64 configured Block owners",
            ));
        }
        for target in &config.owners {
            target.route.validate()?;
            if target.capacity_bytes < STRIPE_BYTES
                || !target.capacity_bytes.is_multiple_of(SECTOR_BYTES as u64)
                || !(1..=placement::MAX_WEIGHT).contains(&target.weight)
                || (config.rendezvous && target.node.is_none())
                || target
                    .node
                    .as_ref()
                    .is_some_and(|node| node.is_empty() || node.len() > 128)
            {
                return Err(Error::InvalidArgument(
                    "invalid CSI owner capacity, weight or node",
                ));
            }
        }
        Ok(config)
    }
}

fn unit_weight() -> u8 {
    1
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
            return Err(Error::InvalidArgument("invalid CSI owner route"));
        }
        Ok(())
    }
}

pub fn read_config<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = read_file(path, 64 * 1024)?;
    toml::from_str(
        std::str::from_utf8(&bytes)
            .map_err(|_| Error::InvalidArgument("CSI config must be UTF-8"))?,
    )
    .map_err(|_| Error::InvalidArgument("invalid CSI config"))
}

pub fn read_file(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(Error::InvalidArgument("CSI input must be a regular file"));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(Error::InvalidArgument("CSI input exceeds its size bound"));
    }
    Ok(bytes)
}

pub fn identity(value: &str) -> Result<[u8; 16]> {
    if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::InvalidArgument(
            "CSI identity must have 32 hexadecimal digits",
        ));
    }
    let bytes = u128::from_str_radix(value, 16)
        .map_err(|_| Error::InvalidArgument("invalid CSI identity"))?
        .to_be_bytes();
    if bytes == [0; 16] {
        return Err(Error::InvalidArgument("CSI identity cannot be zero"));
    }
    Ok(bytes)
}

pub fn hex(bytes: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(bytes))
}
