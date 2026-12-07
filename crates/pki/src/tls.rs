use crate::ALPN_GJRPC01;
use model::{Error, Result};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    client::danger::ServerCertVerifier,
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    server::WebPkiClientVerifier,
};
use std::{net::IpAddr, sync::Arc};

/// TLS ALPN protocol identifier for `:7443` HTTPS/1.1 controller control plane.
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

fn invalid() -> Error {
    Error::InvalidArgument("invalid peer TLS credentials".into())
}

/// Shared `ring`-backed `rustls` crypto provider.
pub fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Shared `ring`-backed WebPKI signature verification algorithms.
pub fn ring_signature_algorithms() -> WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}

/// Shared client mTLS configuration built once from CA + leaf cert + private key PEMs.
#[derive(Clone)]
pub struct ClientTlsConfig {
    /// TLS 1.3 mTLS config for `:7000` `GJRPC01` (QUIC primary + TCP mux fallback).
    pub rpc_config: Arc<ClientConfig>,
    /// TLS mTLS config for `:7443` HTTPS/1.1 `gamja-controller` API.
    pub http_config: Arc<ClientConfig>,
}

/// Build a strict TLS 1.3 mTLS [`tokio_rustls::TlsAcceptor`] for `:7000` `GJRPC01`.
pub fn server(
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

/// Build a strict mTLS [`tokio_rustls::TlsAcceptor`] advertising `http/1.1` ALPN
/// (mandatory client certificate verification against `client_ca`).
pub fn server_http11_mtls(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
) -> Result<tokio_rustls::TlsAcceptor> {
    let config = server_config(
        certificate,
        key,
        client_ca,
        false,
        vec![ALPN_HTTP11.to_vec()],
        false,
    )?;
    Ok(tokio_rustls::TlsAcceptor::from(config))
}

/// Build a [`tokio_rustls::TlsAcceptor`] with required or optional client certificate authentication.
pub fn server_with_client_auth(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
    allow_unauthenticated: bool,
) -> Result<tokio_rustls::TlsAcceptor> {
    let alpn = if allow_unauthenticated {
        vec![ALPN_HTTP11.to_vec()]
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

/// Build a TLS 1.3 [`rustls::ServerConfig`] advertising [`ALPN_GJRPC01`] for QUIC / TCP mux.
pub fn server_rpc_config(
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
    let certificates = parse_cert_chain(certificate)?;
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| invalid())?;
    let roots = parse_root_cert_store(client_ca)?;
    let provider = ring_crypto_provider();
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

/// Build a [`ClientTlsConfig`] from PEM-encoded CA bundle, client certificate chain, and private key.
pub fn client(server_ca: &[u8], certificate: &[u8], key: &[u8]) -> Result<ClientTlsConfig> {
    let roots = Arc::new(parse_root_cert_store(server_ca)?);
    let cert_chain = parse_cert_chain(certificate)?;
    let private_key = PrivateKeyDer::from_pem_slice(key).map_err(|_| invalid())?;
    let provider = ring_crypto_provider();

    let rpc_config = mtls_client_config(
        provider.clone(),
        roots.clone(),
        cert_chain.clone(),
        private_key.clone_key(),
        vec![ALPN_GJRPC01.to_vec()],
        true,
    )?;
    let http_config = mtls_client_config(
        provider,
        roots,
        cert_chain,
        private_key,
        vec![ALPN_HTTP11.to_vec()],
        false,
    )?;

    Ok(ClientTlsConfig {
        rpc_config,
        http_config,
    })
}

fn mtls_client_config(
    provider: Arc<CryptoProvider>,
    roots: Arc<RootCertStore>,
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    alpn: Vec<Vec<u8>>,
    tls13_only: bool,
) -> Result<Arc<ClientConfig>> {
    let builder = ClientConfig::builder_with_provider(provider);
    let builder = if tls13_only {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid())?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid())?
    };
    let mut cfg = builder
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, private_key)
        .map_err(|_| invalid())?;
    cfg.alpn_protocols = alpn;
    Ok(Arc::new(cfg))
}

/// Build an HTTP/1.1 `rustls::ClientConfig` trusting Mozilla WebPKI root certificates (no client cert).
pub fn client_tls_webpki() -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::InvalidArgument("failed to initialize HTTPS TLS client config".into()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    Ok(Arc::new(cfg))
}

/// Build an HTTP/1.1 `rustls::ClientConfig` trusting only the PEM CA bundle `ca_pem` (no client cert).
pub fn client_tls_ca(ca_pem: &[u8]) -> Result<Arc<ClientConfig>> {
    let roots = parse_root_cert_store(ca_pem)?;
    let mut cfg = ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::InvalidArgument("failed to initialize HTTPS TLS client config".into()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    Ok(Arc::new(cfg))
}

/// Build an HTTP/1.1 `rustls::ClientConfig` using a custom `ServerCertVerifier` (no client cert).
pub fn client_tls_with(verifier: Arc<dyn ServerCertVerifier>) -> Result<Arc<ClientConfig>> {
    let mut cfg = ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| {
            Error::InvalidArgument("failed to initialize custom TLS client config".into())
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    Ok(Arc::new(cfg))
}

/// Parse a non-empty PEM certificate chain into owned `CertificateDer` entries.
pub fn parse_cert_chain(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    if certs.is_empty() {
        return Err(invalid());
    }
    Ok(certs)
}

/// Parse a non-empty PEM CA bundle into a `rustls::RootCertStore`.
pub fn parse_root_cert_store(pem: &[u8]) -> Result<RootCertStore> {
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

/// Parse a DNS host or IP literal (including bracketed IPv6 `[::1]`) into a TLS [`ServerName`].
pub fn parse_server_name(host: &str) -> Result<ServerName<'static>> {
    let trimmed = host
        .trim()
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host.trim());
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(trimmed.to_owned())
        .map_err(|_| Error::InvalidArgument("invalid TLS server name".into()))
}

/// Derive the 16-byte BLAKE3 writer identity fingerprint from a DER-encoded leaf certificate.
pub fn writer_id(certificate_der: &[u8]) -> [u8; 16] {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_server_name_handles_dns_ipv4_and_bracketed_ipv6() {
        assert!(matches!(
            parse_server_name("controller.gamja.local").unwrap(),
            ServerName::DnsName(_)
        ));
        assert!(matches!(
            parse_server_name("127.0.0.1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            parse_server_name("[::1]").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            parse_server_name("::1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            parse_server_name(""),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn root_cert_store_and_ca_https_client_reject_empty_and_malformed_pem() {
        assert!(matches!(
            parse_root_cert_store(b""),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(client_tls_ca(b""), Err(Error::InvalidArgument(_))));
        let bad_pem = b"-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n";
        assert!(matches!(
            client_tls_ca(bad_pem),
            Err(Error::InvalidArgument(_))
        ));
        assert!(client_tls_webpki().is_ok());
    }
}
