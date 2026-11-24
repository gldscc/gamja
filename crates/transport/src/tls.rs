use model::{Error, Result};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use std::sync::Arc;
use ureq::tls::{Certificate, ClientCert, PemItem, PrivateKey, RootCerts, TlsConfig, parse_pem};

fn invalid() -> Error {
    Error::InvalidArgument("invalid peer TLS credentials")
}

pub(crate) fn server(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
) -> Result<tokio_rustls::TlsAcceptor> {
    server_with_client_auth(certificate, key, client_ca, false)
}

pub(crate) fn server_with_client_auth(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
    allow_unauthenticated: bool,
) -> Result<tokio_rustls::TlsAcceptor> {
    let certificate = CertificateDer::pem_slice_iter(certificate)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| invalid())?;
    let mut roots = RootCertStore::empty();
    for ca in CertificateDer::pem_slice_iter(client_ca) {
        roots
            .add(ca.map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut builder =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
    if allow_unauthenticated {
        builder = builder.allow_unauthenticated();
    }
    let verifier = builder.build().map_err(|_| invalid())?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| invalid())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificate, key)
        .map_err(|_| invalid())?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

pub(crate) fn client(server_ca: &[u8], certificate: &[u8], key: &[u8]) -> Result<TlsConfig> {
    fn certs(pem: &[u8]) -> Result<Vec<Certificate<'static>>> {
        let mut certificates = Vec::new();
        for item in parse_pem(pem) {
            if let PemItem::Certificate(cert) = item.map_err(|_| invalid())? {
                certificates.push(cert);
            }
        }
        if certificates.is_empty() {
            return Err(invalid());
        }
        Ok(certificates)
    }
    let ca = certs(server_ca)?;
    let certificate = certs(certificate)?;
    let key = PrivateKey::from_pem(key).map_err(|_| invalid())?;
    Ok(TlsConfig::builder()
        .root_certs(RootCerts::from(ca))
        .client_cert(Some(ClientCert::new_with_certs(&certificate, key)))
        .build())
}

pub(crate) fn writer_id(certificate_der: &[u8]) -> [u8; 16] {
    blake3::hash(certificate_der).as_bytes()[..16]
        .try_into()
        .unwrap()
}

/// Derive the writer identity from the leaf certificate presented to a block owner.
pub fn peer_writer_identity(client_certificate_pem: &[u8]) -> Result<[u8; 16]> {
    let certificate =
        CertificateDer::from_pem_slice(client_certificate_pem).map_err(|_| invalid())?;
    Ok(writer_id(certificate.as_ref()))
}
