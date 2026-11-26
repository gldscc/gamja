mod agent;
mod blob;
mod block;
mod catalog;
mod files;
mod metadata;
mod objects;
mod pool;
mod pool_wrappers;
mod state;
mod table;
mod table_pooled;

pub use agent::AgentClient;
pub use blob::BlobClient;
pub use block::{BlockAdminClient, BlockClient};
pub use catalog::CatalogClient;
pub use files::FilesClient;
pub use metadata::MetadataClient;
pub use objects::{CloneCapabilities, ObjectClient};
pub use pool::{
    AgentEndpoint, AgentPool, AgentPoolConfig, PooledAgentClient, PooledCatalogClient,
    PooledFilesClient, PooledObjectClient, PooledStateClient,
};
pub use state::StateClient;
pub use table::TableClient;
pub use table_pooled::{DirectoryFetcher, PooledTableClient};

use crate::{
    server::auth,
    wire::{self, Decoder, Encoder},
};
use model::{Error, Result};
use std::{
    io::{self, Read},
    net::SocketAddr,
    time::Duration,
};
use ureq::http::{HeaderValue, Uri};

#[derive(Clone)]
pub struct ClientConfig {
    pub address: SocketAddr,
    pub token: String,
    pub timeout: Duration,
    pub max_stream_bytes: u64,
}

impl ClientConfig {
    pub fn new(address: SocketAddr, token: impl Into<String>) -> Self {
        Self {
            address,
            token: token.into(),
            timeout: Duration::from_secs(30),
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
        }
    }

    /// Client configuration for cluster SPIFFE mTLS (`AuthMode::MtlsPrincipal`, no bearer token).
    pub fn mtls(address: SocketAddr) -> Self {
        Self {
            address,
            token: String::new(),
            timeout: Duration::from_secs(30),
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
        }
    }

    fn validate(&self, has_tls: bool) -> Result<()> {
        if !self.token.is_empty() || !has_tls {
            auth::validate_token(&self.token)?;
        }
        if self.timeout.is_zero()
            || self.max_stream_bytes == 0
            || self.max_stream_bytes > u64::MAX - wire::MAX_MESSAGE as u64
        {
            return Err(Error::InvalidArgument(
                "invalid RPC client timeout or stream limit",
            ));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct Connection {
    max_stream_bytes: u64,
    authorization: Option<HeaderValue>,
    agent: ureq::Agent,
    origin: String,
    object_owner_epoch: Option<HeaderValue>,
    object_scope: Option<HeaderValue>,
    state_namespace: Option<HeaderValue>,
    files_dataset: Option<HeaderValue>,
}

impl Connection {
    fn new(config: ClientConfig) -> Result<Self> {
        if !config.address.ip().is_loopback() {
            return Err(Error::InvalidArgument("non-loopback RPC requires TLS"));
        }
        Self::build(config, 0, None, None)
    }

    pub(crate) fn peer(config: ClientConfig, tls: Option<ureq::tls::TlsConfig>) -> Result<Self> {
        if tls.is_none() && !config.address.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "non-loopback owner RPC requires TLS",
            ));
        }
        Self::build(config, 4, tls, None)
    }

    pub(crate) fn replication_peer(
        config: ClientConfig,
        tls: Option<ureq::tls::TlsConfig>,
    ) -> Result<Self> {
        if tls.is_none() && !config.address.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "non-loopback replication RPC requires TLS",
            ));
        }
        Self::build(config, 8, tls, None)
    }

    pub(crate) fn max_stream_bytes(&self) -> u64 {
        self.max_stream_bytes
    }

    pub(crate) fn control(
        authority: ureq::http::uri::Authority,
        token: String,
        tls: Option<ureq::tls::TlsConfig>,
    ) -> Result<Self> {
        let socket = authority.as_str().parse::<SocketAddr>().ok();
        if authority.port_u16().is_none_or(|port| port == 0)
            || authority.as_str().contains('@')
            || (tls.is_none() && !socket.is_some_and(|socket| socket.ip().is_loopback()))
        {
            return Err(Error::InvalidArgument(
                "control RPC needs a valid authority and mTLS outside loopback",
            ));
        }
        let mut config =
            ClientConfig::new(socket.unwrap_or_else(|| ([0, 0, 0, 0], 0).into()), token);
        config.timeout = Duration::from_secs(2);
        Self::build(config, 0, tls, Some(authority))
    }

    fn build(
        config: ClientConfig,
        max_idle_connections: usize,
        tls: Option<ureq::tls::TlsConfig>,
        authority: Option<ureq::http::uri::Authority>,
    ) -> Result<Self> {
        config.validate(tls.is_some())?;
        let authorization = if config.token.is_empty() {
            None
        } else {
            let mut val = HeaderValue::from_str(&format!("Bearer {}", config.token))
                .map_err(|_| Error::InvalidArgument("invalid RPC authorization header"))?;
            val.set_sensitive(true);
            Some(val)
        };
        let scheme = if tls.is_some() { "https" } else { "http" };
        let authority = authority.map_or_else(
            || config.address.to_string(),
            |authority| authority.to_string(),
        );
        let origin = format!("{scheme}://{authority}");
        let mut builder = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None)
            .max_idle_connections(max_idle_connections)
            .max_response_header_size(16 * 1024)
            .timeout_global(Some(config.timeout))
            .timeout_connect(Some(config.timeout));
        if let Some(tls) = tls {
            builder = builder.tls_config(tls);
        }
        let agent = ureq::Agent::new_with_config(builder.build());
        Ok(Self {
            max_stream_bytes: config.max_stream_bytes,
            authorization,
            agent,
            origin,
            object_owner_epoch: None,
            object_scope: None,
            state_namespace: None,
            files_dataset: None,
        })
    }

    pub(crate) fn post(
        &self,
        path: &str,
        body: impl ureq::AsSendBody,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        self.post_body(path, body, None)
    }

    pub(crate) fn post_body(
        &self,
        path: &str,
        body: impl ureq::AsSendBody,
        length: Option<usize>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        self.post_at(self.endpoint(path)?, body, length)
    }

    fn endpoint(&self, path: &str) -> Result<Uri> {
        format!("{}{path}", self.origin)
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid RPC endpoint"))
    }

    fn post_at(
        &self,
        endpoint: Uri,
        body: impl ureq::AsSendBody,
        length: Option<usize>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let mut request = self
            .agent
            .post(endpoint)
            .header("content-type", "application/x-gamja-rpc");
        if let Some(authorization) = &self.authorization {
            request = request.header("authorization", authorization.clone());
        }
        if let Some(length) = length {
            request = request.header("content-length", length);
        }
        if let Some(epoch) = &self.object_owner_epoch {
            request = request.header(wire::OBJECT_OWNER_EPOCH_HEADER, epoch);
        }
        if let Some(scope) = &self.object_scope {
            request = request.header(wire::OBJECT_SCOPE_HEADER, scope);
        }
        if let Some(ns) = &self.state_namespace {
            request = request.header(wire::STATE_NS_HEADER, ns);
        }
        if let Some(ds) = &self.files_dataset {
            request = request.header(wire::FILES_DATASET_HEADER, ds);
        }
        let response = request.send(body).map_err(|_| {
            Error::OutcomeUnknown(
                "RPC transport failed; query operation decision before retrying mutations".into(),
            )
        })?;
        if response.status() == ureq::http::StatusCode::UNAUTHORIZED
            || response.status() == ureq::http::StatusCode::FORBIDDEN
        {
            return Err(Error::Unauthorized);
        }
        Ok(response)
    }

    fn call<T>(
        &self,
        encoder: Encoder,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        self.message("/v1/metadata", encoder, parse)
    }

    pub(crate) fn message<T>(
        &self,
        path: &str,
        encoder: Encoder,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        let response = self.post(path, encoder.finish()?)?;
        self.decode(response, parse)
    }

    pub(crate) fn upload(
        &self,
        path: &str,
        prefix: Vec<u8>,
        input: &mut dyn Read,
    ) -> Result<(ureq::http::Response<ureq::Body>, u64, [u8; 32])> {
        self.send_upload(path, prefix, input, None)
    }

    pub(crate) fn upload_bytes(
        &self,
        path: &str,
        prefix: Vec<u8>,
        mut input: &[u8],
    ) -> Result<(ureq::http::Response<ureq::Body>, u64, [u8; 32])> {
        let payload_bytes = input.len();
        if payload_bytes as u64 > self.max_stream_bytes {
            return Err(Error::ResourceExhausted(
                "upload exceeds RPC client stream limit".into(),
            ));
        }
        let content_length = prefix
            .len()
            .checked_add(payload_bytes)
            .ok_or(Error::InvalidArgument("RPC content length overflow"))?;
        let (response, sent, hash) =
            self.send_upload(path, prefix, &mut input, Some(content_length))?;
        if response.status().is_success() && sent != payload_bytes as u64 {
            return Err(Error::Corruption(
                "RPC upload did not consume the complete payload".into(),
            ));
        }
        Ok((response, sent, hash))
    }

    fn send_upload(
        &self,
        path: &str,
        prefix: Vec<u8>,
        input: &mut dyn Read,
        content_length: Option<usize>,
    ) -> Result<(ureq::http::Response<ureq::Body>, u64, [u8; 32])> {
        let mut limited = wire::input::BoundedInput::new(input, self.max_stream_bytes);
        let mut hash = blake3::Hasher::new();
        let response = {
            let hashing = HashingInput {
                input: &mut limited,
                hash: &mut hash,
            };
            let mut body = io::Cursor::new(prefix).chain(hashing);
            self.post_body(path, ureq::SendBody::from_reader(&mut body), content_length)
        };
        if limited.exceeded {
            return Err(Error::ResourceExhausted(
                "upload exceeds RPC client stream limit".into(),
            ));
        }
        Ok((
            response?,
            self.max_stream_bytes - limited.remaining,
            *hash.finalize().as_bytes(),
        ))
    }

    pub(crate) fn decode<T>(
        &self,
        response: ureq::http::Response<ureq::Body>,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        self.decode_with_limit(response, wire::MAX_MESSAGE, parse)
    }

    pub(crate) fn raw_binary(&self, path: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>> {
        let len = body.len();
        let response = self.post_body(path, body, Some(len))?;
        let success_status = response.status().is_success();
        let mut reader = response.into_body().into_reader().take((limit + 1) as u64);
        let mut bytes = Vec::new();
        reader
            .read_to_end(&mut bytes)
            .map_err(|_| Error::OutcomeUnknown("RPC reply was interrupted".into()))?;
        if bytes.len() > limit {
            return Err(Error::Corruption("RPC reply exceeds limit".into()));
        }
        if !success_status {
            let _ = Decoder::response(&bytes)?;
            return Err(Error::Corruption(
                "non-success HTTP status carried a successful RPC result".into(),
            ));
        }
        Ok(bytes)
    }

    fn decode_with_limit<T>(
        &self,
        response: ureq::http::Response<ureq::Body>,
        limit: usize,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        let success_status = response.status().is_success();
        let mut reader = response.into_body().into_reader().take((limit + 1) as u64);
        let mut bytes = Vec::new();
        reader
            .read_to_end(&mut bytes)
            .map_err(|_| Error::OutcomeUnknown("RPC reply was interrupted".into()))?;
        if bytes.len() > limit {
            return Err(Error::Corruption("RPC reply exceeds limit".into()));
        }
        let mut d = Decoder::response(&bytes)?;
        if !success_status {
            return Err(Error::Corruption(
                "non-success HTTP status carried a successful RPC result".into(),
            ));
        }
        let result = parse(&mut d)?;
        d.finish()?;
        Ok(result)
    }
}

struct HashingInput<'a> {
    input: &'a mut dyn Read,
    hash: &'a mut blake3::Hasher,
}
impl Read for HashingInput<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buffer)?;
        self.hash.update(&buffer[..n]);
        Ok(n)
    }
}
