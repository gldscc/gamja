//! Optional server-side TLS acceptor for `:5432` PostgreSQL `SSLRequest` upgrades.

use crate::config::PgTlsSettings;
use model::{Error, Result, fs::read_bounded};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

const MAX_PEM_BYTES: usize = 256 * 1024;

/// Build a [`TlsAcceptor`] from PEM certificate chain and private key bytes.
pub fn build_pg_tls_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::InvalidArgument("invalid PostgreSQL TLS certificate PEM".into()))?;
    if certs.is_empty() {
        return Err(Error::InvalidArgument(
            "PostgreSQL TLS certificate chain is empty".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| Error::InvalidArgument("invalid PostgreSQL TLS private key PEM".into()))?;
    let cfg = ServerConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::InvalidArgument("failed to configure PostgreSQL TLS versions".into()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| Error::InvalidArgument("PostgreSQL TLS cert/key mismatch".into()))?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Load an optional [`TlsAcceptor`] from configured file paths.
pub fn load_pg_tls(settings: &PgTlsSettings) -> Result<Option<TlsAcceptor>> {
    let (Some(cert_path), Some(key_path)) = (&settings.cert_file, &settings.key_file) else {
        return Ok(None);
    };
    let cert = read_bounded(cert_path, MAX_PEM_BYTES)?;
    let key = read_bounded(key_path, MAX_PEM_BYTES)?;
    build_pg_tls_acceptor(&cert, &key).map(Some)
}
