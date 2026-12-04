//! Bounded TLS inputs for the controller's owner clients.
use crate::config::Credentials;
use model::Result;
use std::{net::SocketAddr, time::Duration};
use transport::ClientConfig;
use zeroize::Zeroizing;

pub(crate) struct OwnerTls {
    pub ca: Vec<u8>,
    pub certificate: Vec<u8>,
    pub key: Zeroizing<Vec<u8>>,
}

impl OwnerTls {
    pub fn read(credentials: &Credentials) -> Result<Self> {
        let ca = model::fs::read_bounded(&credentials.ca, 64 * 1024)?;
        let certificate = model::fs::read_bounded(&credentials.certificate, 64 * 1024)?;
        let key = Zeroizing::new(model::fs::read_bounded(&credentials.key, 64 * 1024)?);
        Ok(Self {
            ca,
            certificate,
            key,
        })
    }

    pub fn client(&self, endpoint: SocketAddr) -> ClientConfig {
        let mut config = ClientConfig::mtls(endpoint);
        config.timeout = Duration::from_secs(8);
        config
    }
}
