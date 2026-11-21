//! Off-path admission for placement and writer changes.
use crate::{
    ServerConfig, ServerHandle,
    client::Connection,
    wire::{Decoder, Encoder},
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

pub(crate) const PATH: &str = "/v1/control";

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub pool: [u8; 16],
    pub address: SocketAddr,
    pub epoch: u64,
    pub dataset: u64,
    pub start: String,
    pub end: Option<String>,
}

impl Owner {
    pub fn validate(&self) -> Result<()> {
        if self.pool == [0; 16]
            || self.address.port() == 0
            || self.address.ip().is_unspecified()
            || self.address.ip().is_multicast()
            || self.epoch == 0
            || self.dataset >= (1 << 63)
            || self.start.len() > 1024
            || self
                .end
                .as_ref()
                .is_some_and(|end| end <= &self.start || end.len() > 1024)
        {
            return Err(Error::InvalidArgument(
                "invalid storage owner identity or scope",
            ));
        }
        Ok(())
    }
}
pub fn owner_proof(
    pool: [u8; 16],
    dataset: u64,
    epoch: u64,
    start: &str,
    end: Option<&str>,
) -> Result<[u8; 32]> {
    let mut bytes = Encoder::request(1);
    bytes.fixed(&pool);
    bytes.u64(dataset);
    bytes.u64(epoch);
    bytes.string(start)?;
    bytes.optional_string(end)?;
    Ok(ChunkId::from_bytes(&bytes.finish()?).0)
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Placement {
    pub gateway_pool: [u8; 16],
    pub shard: u32,
    pub owner: Owner,
}

impl Placement {
    pub fn validate(&self) -> Result<()> {
        if self.gateway_pool == [0; 16]
            || self.gateway_pool == self.owner.pool
            || self.shard >= 65536
        {
            return Err(Error::InvalidArgument("invalid gateway Pool or shard"));
        }
        self.owner.validate()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Probe,
    Register { owner: Owner, admin: String },
    Place { placement: Placement, admin: String },
    Authorize { placement: Placement },
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSettings {
    pub address: String,
    pub token_file: PathBuf,
    pub tls: Option<TlsFiles>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    pub ca_file: PathBuf,
    pub certificate_file: PathBuf,
    pub key_file: PathBuf,
}

impl TlsFiles {
    fn read(&self) -> Result<[Zeroizing<Vec<u8>>; 3]> {
        Ok([
            read_file(&self.ca_file, 128 * 1024)?,
            read_file(&self.certificate_file, 128 * 1024)?,
            read_file(&self.key_file, 128 * 1024)?,
        ])
    }
}

pub struct Client(Connection);

impl Client {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_file(path, 16 * 1024)?;
        let config: ClientSettings = serde_json::from_slice(&bytes)
            .map_err(|_| Error::InvalidArgument("invalid control client configuration"))?;
        Self::connect(&config)
    }

    pub fn connect(settings: &ClientSettings) -> Result<Self> {
        let authority = settings
            .address
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid control address"))?;
        let token = read_token(&settings.token_file)?;
        let tls = settings.tls.as_ref().map(TlsFiles::read).transpose()?;
        let tls = tls
            .as_ref()
            .map(|[ca, cert, key]| crate::tls::client(ca, cert, key))
            .transpose()?;
        Ok(Self(Connection::control(authority, token, tls)?))
    }

    pub fn call(&self, request: &Request) -> Result<()> {
        let bytes = serde_json::to_vec(request).map_err(|e| Error::Backend(Box::new(e)))?;
        let mut encoder = Encoder::request(1);
        encoder.metadata(&bytes)?;
        self.0.message(PATH, encoder, |_| Ok(()))
    }
}

pub(crate) type Handler = dyn Fn(Request) -> Result<()> + Send + Sync;

pub fn start(
    config: ServerConfig,
    tls: Option<&TlsFiles>,
    handler: Arc<Handler>,
) -> Result<ServerHandle> {
    let tls = tls.map(TlsFiles::read).transpose()?;
    let tls = tls
        .as_ref()
        .map(|[ca, cert, key]| crate::tls::server(cert, key, ca))
        .transpose()?;
    if tls.is_none() && !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "non-loopback control RPC requires mTLS",
        ));
    }
    crate::server::start_control(config, tls, handler)
}

pub(crate) fn dispatch(bytes: &[u8], handler: &Handler) -> Result<Vec<u8>> {
    let (command, mut decoder) = Decoder::request(bytes)?;
    if command != 1 {
        return Err(Error::InvalidArgument("unsupported control RPC"));
    }
    let request = serde_json::from_slice(&decoder.metadata()?)
        .map_err(|_| Error::InvalidArgument("invalid control RPC"))?;
    decoder.finish()?;
    handler(request)?;
    Encoder::response().finish()
}

pub fn read_token(path: &Path) -> Result<String> {
    let bytes = read_file(path, 258)?;
    let token = std::str::from_utf8(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid control token"))?
        .trim_end_matches(['\r', '\n']);
    crate::server::auth::validate_token(token)?;
    Ok(token.to_owned())
}

pub fn read_file(path: &Path, bound: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    if !path.is_absolute() {
        return Err(Error::InvalidArgument(
            "control configuration paths must be absolute",
        ));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::InvalidArgument(
            "control input must be a regular file",
        ));
    }
    file.take((bound + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > bound {
        return Err(Error::InvalidArgument("control file exceeds size limit"));
    }
    Ok(bytes)
}
