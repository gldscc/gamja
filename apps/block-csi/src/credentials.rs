//! Bounded TLS inputs shared by the controller and the node's owner clients.
use crate::config::{Credentials, read_file};
use model::{Error, Result};
use std::{net::SocketAddr, time::Duration};
use transport::ClientConfig;
use zeroize::Zeroizing;

pub(crate) struct OwnerTls {
    pub ca: Vec<u8>,
    pub certificate: Vec<u8>,
    pub key: Zeroizing<Vec<u8>>,
    token: Zeroizing<String>,
}

impl OwnerTls {
    pub fn read(credentials: &Credentials) -> Result<Self> {
        let ca = read_file(&credentials.ca, 64 * 1024)?;
        let certificate = read_file(&credentials.certificate, 64 * 1024)?;
        let key = Zeroizing::new(read_file(&credentials.key, 64 * 1024)?);
        let mut token = Zeroizing::new(
            String::from_utf8(read_file(&credentials.token, 1026)?).map_err(|error| {
                let _token = Zeroizing::new(error.into_bytes());
                Error::InvalidArgument("CSI token is not UTF-8")
            })?,
        );
        let token_len = token.trim_end_matches(['\r', '\n']).len();
        token.truncate(token_len);
        Ok(Self {
            ca,
            certificate,
            key,
            token,
        })
    }

    pub fn client(&self, endpoint: SocketAddr) -> ClientConfig {
        let mut config = ClientConfig::new(endpoint, self.token.as_str());
        config.timeout = Duration::from_secs(8);
        config
    }
}
