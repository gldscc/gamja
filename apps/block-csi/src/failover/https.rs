//! HTTPS transport and bounded authority responses shared by Kubernetes and Redfish.
use model::{Error, Result};
use std::{io::Read, path::Path, time::Duration};
use ureq::{
    Agent,
    tls::{PemItem, RootCerts, TlsConfig, parse_pem},
};
use zeroize::Zeroizing;

pub(super) fn agent(ca: &Path) -> Result<Agent> {
    let pem = crate::config::read_file(ca, 128 * 1024)?;
    let mut certs = Vec::new();
    for item in parse_pem(&pem) {
        if let PemItem::Certificate(cert) =
            item.map_err(|_| Error::InvalidArgument("invalid failover CA"))?
        {
            certs.push(cert);
        }
    }
    if certs.is_empty() {
        return Err(Error::InvalidArgument("empty failover CA"));
    }
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::from(certs))
        .build();
    Ok(Agent::new_with_config(
        Agent::config_builder()
            .tls_config(tls)
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(2)))
            .max_response_header_size(16 * 1024)
            .build(),
    ))
}

pub(super) fn secret(path: &Path) -> Result<Zeroizing<String>> {
    let bytes = crate::config::read_file(path, 16 * 1024)?;
    let mut text = Zeroizing::new(
        String::from_utf8(bytes)
            .map_err(|_| Error::InvalidArgument("failover credential is not UTF-8"))?,
    );
    let len = text.trim_end_matches(['\r', '\n']).len();
    text.truncate(len);
    if text.is_empty() {
        return Err(Error::InvalidArgument("empty failover credential"));
    }
    Ok(text)
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(
    response: ureq::http::Response<ureq::Body>,
    max: usize,
) -> Result<T> {
    if !response.status().is_success() {
        return Err(unavailable("failover authority returned an error status"));
    }
    let mut bytes = Vec::new();
    response
        .into_body()
        .into_reader()
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable("failover authority reply could not be read"))?;
    if bytes.len() > max {
        return Err(unavailable("failover authority reply exceeds bound"));
    }
    serde_json::from_slice(&bytes).map_err(|_| unavailable("invalid failover authority reply"))
}

pub(super) fn unavailable(reason: &str) -> Error {
    Error::ResourceExhausted(reason.into())
}
