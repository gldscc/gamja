use crate::rpc::frame::ALPN_GJRPC01;
use model::{Error, Result};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use std::sync::Arc;

fn invalid() -> Error {
    Error::InvalidArgument("invalid peer TLS credentials")
}

/// Shared client mTLS configuration built once from CA + leaf cert + private key PEMs.
#[derive(Clone)]
pub(crate) struct ClientTlsConfig {
    /// TLS 1.3 mTLS config for `:7000` `GJRPC01` (QUIC primary + TCP mux fallback).
    pub(crate) rpc_config: Arc<ClientConfig>,
    /// TLS mTLS config for `:7443` HTTPS/1.1 `gamja-controller` API.
    pub(crate) http_config: Arc<ClientConfig>,
}

pub(crate) fn server(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
) -> Result<tokio_rustls::TlsAcceptor> {
    let config = server_config(
        certificate,
        key,
        client_ca,
        false,
        vec![ALPN_GJRPC01.to_vec()],
        true,
    )?;
    Ok(tokio_rustls::TlsAcceptor::from(config))
}

pub(crate) fn server_with_client_auth(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
    allow_unauthenticated: bool,
) -> Result<tokio_rustls::TlsAcceptor> {
    let alpn = if allow_unauthenticated {
        vec![b"http/1.1".to_vec()]
    } else {
        vec![ALPN_GJRPC01.to_vec()]
    };
    let config = server_config(
        certificate,
        key,
        client_ca,
        allow_unauthenticated,
        alpn,
        !allow_unauthenticated,
    )?;
    Ok(tokio_rustls::TlsAcceptor::from(config))
}

pub(crate) fn server_rpc_config(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
    allow_unauthenticated: bool,
) -> Result<Arc<ServerConfig>> {
    server_config(
        certificate,
        key,
        client_ca,
        allow_unauthenticated,
        vec![ALPN_GJRPC01.to_vec()],
        true,
    )
}

fn server_config(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
    allow_unauthenticated: bool,
    alpn: Vec<Vec<u8>>,
    tls13_only: bool,
) -> Result<Arc<ServerConfig>> {
    let certificates = parse_certs(certificate)?;
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| invalid())?;
    let roots = parse_roots(client_ca)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut builder =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
    if allow_unauthenticated {
        builder = builder.allow_unauthenticated();
    }
    let verifier = builder.build().map_err(|_| invalid())?;
    let cfg_builder = ServerConfig::builder_with_provider(provider);
    let cfg_builder = if tls13_only {
        cfg_builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid())?
    } else {
        cfg_builder
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid())?
    };
    let mut config = cfg_builder
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, key)
        .map_err(|_| invalid())?;
    config.alpn_protocols = alpn;
    Ok(Arc::new(config))
}

pub(crate) fn client(server_ca: &[u8], certificate: &[u8], key: &[u8]) -> Result<ClientTlsConfig> {
    let roots = Arc::new(parse_roots(server_ca)?);
    let cert_chain = parse_certs(certificate)?;
    let private_key = PrivateKeyDer::from_pem_slice(key).map_err(|_| invalid())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut rpc_cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| invalid())?
        .with_root_certificates(roots.clone())
        .with_client_auth_cert(cert_chain.clone(), private_key.clone_key())
        .map_err(|_| invalid())?;
    rpc_cfg.alpn_protocols = vec![ALPN_GJRPC01.to_vec()];

    let mut http_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| invalid())?
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, private_key)
        .map_err(|_| invalid())?;
    http_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(ClientTlsConfig {
        rpc_config: Arc::new(rpc_cfg),
        http_config: Arc::new(http_cfg),
    })
}

fn parse_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    if certs.is_empty() {
        return Err(invalid());
    }
    Ok(certs)
}

fn parse_roots(pem: &[u8]) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let mut count = 0usize;
    for ca in CertificateDer::pem_slice_iter(pem) {
        roots
            .add(ca.map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        count += 1;
    }
    if count == 0 {
        return Err(invalid());
    }
    Ok(roots)
}

pub(crate) fn writer_id(certificate_der: &[u8]) -> [u8; 16] {
    let hash = blake3::hash(certificate_der);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash.as_bytes()[..16]);
    out
}

/// Derive the writer identity from the leaf certificate presented to a block owner.
pub fn peer_writer_identity(client_certificate_pem: &[u8]) -> Result<[u8; 16]> {
    let certificate =
        CertificateDer::from_pem_slice(client_certificate_pem).map_err(|_| invalid())?;
    Ok(writer_id(certificate.as_ref()))
}
