//! pgwire cluster TLS admission. The shared bootstrap slot owns identity, trust and rotation;
//! only an authenticated Edge principal may enter a PostgreSQL session.

use crate::config::PgTlsMode;
use gateway_kit::http::ClusterTlsSlot;
use model::{Error, Result};
use pki::{PeerRole, extract_peer_principal};
use rustls::pki_types::CertificateDer;

/// Resolve the listener TLS policy before binding or accepting connections. Edge mode fails
/// closed if bootstrap did not supply enrolled cluster credentials. Direct mode is an explicit
/// loopback-only test policy, never a fallback for missing credentials.
pub(crate) fn pgwire_tls_slot(
    mode: PgTlsMode,
    slot: Option<ClusterTlsSlot>,
) -> Result<Option<ClusterTlsSlot>> {
    match mode {
        PgTlsMode::EdgeMtls => slot.map(Some).ok_or_else(|| {
            Error::InvalidArgument("edge_mtls pgwire requires enrolled cluster TLS".into())
        }),
        PgTlsMode::Direct => Ok(None),
    }
}

/// The shared TLS acceptor authenticates the certificate chain; filter the verified peer by
/// the same PeerRole as the HTTP gateway before reading any PostgreSQL startup or auth frame.
pub(crate) fn verified_edge_peer(chain: Option<&[CertificateDer<'_>]>) -> bool {
    chain
        .and_then(|chain| chain.first())
        .and_then(|cert| extract_peer_principal(cert.as_ref()).ok())
        .is_some_and(|principal| principal.role == PeerRole::Edge)
}
