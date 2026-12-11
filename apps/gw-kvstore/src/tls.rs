//! `:6379` RESP listener TLS admission (`edge_mtls`, `server_tls`, or loopback-only `direct`).

use crate::config::{KvTlsMode, KvTlsSettings};
use gateway_kit::http::ClusterTlsSlot;
use model::{Error, Result, fs::read_bounded};
use pki::{PeerRole, extract_peer_principal};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

/// Hard cap on TLS PEM certificate or private key file size (`256 KiB`).
const MAX_TLS_PEM_BYTES: usize = 256 * 1024;

/// Resolved listener transport security mode for `:6379`.
#[derive(Clone)]
pub enum RespTlsAcceptor {
    /// Rotating cluster mTLS behind `gamja-edge` (verifies `PeerRole::Edge`).
    EdgeMtls(ClusterTlsSlot),
    /// Standard server-side TLS (`rustls` + `ring` provider) for direct client TLS connections.
    ServerTls(TlsAcceptor),
    /// Explicit loopback-only plaintext for local tests; never a TLS fallback.
    PlaintextLoopback,
}

impl RespTlsAcceptor {
    /// Returns `true` when every accepted connection must complete a TLS handshake.
    pub const fn requires_tls(&self) -> bool {
        !matches!(self, Self::PlaintextLoopback)
    }

    /// Return the current `TlsAcceptor` and whether a verified `PeerRole::Edge` client cert is required.
    pub fn acceptor(&self) -> Option<(TlsAcceptor, bool)> {
        match self {
            Self::EdgeMtls(slot) => Some((slot.load_full().acceptor.clone(), true)),
            Self::ServerTls(acceptor) => Some((acceptor.clone(), false)),
            Self::PlaintextLoopback => None,
        }
    }
}

/// Resolve the `:6379` TLS policy fail-closed before binding or accepting connections.
pub fn resolve_tls_acceptor(
    settings: &KvTlsSettings,
    cluster_tls: Option<ClusterTlsSlot>,
) -> Result<RespTlsAcceptor> {
    match settings.mode {
        KvTlsMode::EdgeMtls => cluster_tls.map(RespTlsAcceptor::EdgeMtls).ok_or_else(|| {
            Error::InvalidArgument("edge_mtls kvstore requires enrolled cluster TLS".into())
        }),
        KvTlsMode::ServerTls => {
            let cert_path = settings.cert_path.as_deref().ok_or_else(|| {
                Error::InvalidArgument("server_tls kvstore requires tls.cert_path".into())
            })?;
            let key_path = settings.key_path.as_deref().ok_or_else(|| {
                Error::InvalidArgument("server_tls kvstore requires tls.key_path".into())
            })?;
            let cert_pem = read_bounded(cert_path, MAX_TLS_PEM_BYTES)?;
            let key_pem = read_bounded(key_path, MAX_TLS_PEM_BYTES)?;
            let acceptor = build_server_tls_acceptor(&cert_pem, &key_pem)?;
            Ok(RespTlsAcceptor::ServerTls(acceptor))
        }
        KvTlsMode::Direct => Ok(RespTlsAcceptor::PlaintextLoopback),
    }
}

/// Build a server-side `tokio_rustls::TlsAcceptor` using the canonical `ring` crypto provider.
pub fn build_server_tls_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| Error::InvalidArgument(format!("invalid TLS certificate PEM: {e}").into()))?;
    if certs.is_empty() {
        return Err(Error::InvalidArgument(
            "TLS certificate PEM contains no certificates".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| Error::InvalidArgument(format!("invalid TLS private key PEM: {e}").into()))?;

    let server_cfg = ServerConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::InvalidArgument(format!("TLS protocol version error: {e}").into()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| Error::InvalidArgument(format!("TLS server config error: {e}").into()))?;

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Verify that a peer presenting a cluster mTLS certificate has `PeerRole::Edge`.
pub fn verified_edge_peer(chain: Option<&[CertificateDer<'_>]>) -> bool {
    chain
        .and_then(|chain| chain.first())
        .and_then(|cert| extract_peer_principal(cert.as_ref()).ok())
        .is_some_and(|principal| principal.role == PeerRole::Edge)
}
