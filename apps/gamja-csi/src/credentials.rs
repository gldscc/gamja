//! Bounded TLS inputs for the controller's owner clients.
use crate::config::{Credentials, read_file};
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
        let ca = read_file(&credentials.ca, 64 * 1024)?;
        let certificate = read_file(&credentials.certificate, 64 * 1024)?;
        let key = Zeroizing::new(read_file(&credentials.key, 64 * 1024)?);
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
