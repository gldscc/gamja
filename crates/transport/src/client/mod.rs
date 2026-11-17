mod blob;
mod metadata;
pub use blob::BlobClient;
pub use metadata::MetadataClient;

use crate::{
    server::auth,
    wire::{self, Decoder, Encoder},
};
use model::{Error, Result};
use std::{io::Read, net::SocketAddr, time::Duration};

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
    fn validate(&self) -> Result<()> {
        auth::validate_token(&self.token)?;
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
struct Connection {
    config: ClientConfig,
    agent: ureq::Agent,
}
impl Connection {
    fn new(config: ClientConfig) -> Result<Self> {
        config.validate()?;
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .proxy(None)
                .max_idle_connections(0)
                .max_response_header_size(16 * 1024)
                .timeout_global(Some(config.timeout))
                .timeout_connect(Some(config.timeout))
                .build(),
        );
        Ok(Self { config, agent })
    }
    fn post(
        &self,
        path: &str,
        body: impl ureq::AsSendBody,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let response = self
            .agent
            .post(format!("http://{}{path}", self.config.address))
            .header("authorization", format!("Bearer {}", self.config.token))
            .header("content-type", "application/x-gamja-rpc")
            .send(body)
            .map_err(|_| {
                Error::OutcomeUnknown(
                    "RPC transport failed; query operation decision before retrying mutations"
                        .into(),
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
        let bytes = encoder.finish()?;
        let response = self.post("/v1/metadata", &bytes)?;
        self.decode(response, parse)
    }
    fn decode<T>(
        &self,
        response: ureq::http::Response<ureq::Body>,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        let success_status = response.status().is_success();
        let mut reader = response
            .into_body()
            .into_reader()
            .take((wire::MAX_MESSAGE + 1) as u64);
        let mut bytes = Vec::new();
        reader
            .read_to_end(&mut bytes)
            .map_err(|_| Error::OutcomeUnknown("RPC reply was interrupted".into()))?;
        if bytes.len() > wire::MAX_MESSAGE {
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
