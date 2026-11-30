use super::super::{PeerConnection, ServerState, dispatch::serve_http_connection};
use crate::{
    pki::extract_peer_principal,
    rpc::{quic, tcp_mux},
};
use model::{Error, Result};
use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

pub(super) type SharedTlsAcceptor = Arc<RwLock<tokio_rustls::TlsAcceptor>>;
pub(super) type SharedQuicEndpoint = Arc<RwLock<Option<quinn::Endpoint>>>;

pub(super) fn reload_tls(
    slot: &SharedTlsAcceptor,
    quic: &SharedQuicEndpoint,
    request_timeout: Duration,
    allow_unauthenticated_client: bool,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<()> {
    let next = crate::tls::server_with_client_auth(
        certificate_pem,
        key_pem,
        client_ca_pem,
        allow_unauthenticated_client,
    )?;
    if let Some(ep) = quic
        .read()
        .map_err(|_| Error::ResourceExhausted("QUIC endpoint lock is poisoned".into()))?
        .as_ref()
    {
        let rpc_cfg = crate::tls::server_rpc_config(
            certificate_pem,
            key_pem,
            client_ca_pem,
            allow_unauthenticated_client,
        )?;
        let quinn_cfg = quic::build_server_config(rpc_cfg, request_timeout)?;
        ep.set_server_config(Some(quinn_cfg));
    }
    let mut guard = slot
        .write()
        .map_err(|_| Error::ResourceExhausted("TLS acceptor lock is poisoned".into()))?;
    *guard = next;
    Ok(())
}

pub(super) async fn accept_tls_connection(
    stream: tokio::net::TcpStream,
    tls: tokio_rustls::TlsAcceptor,
    state: Arc<ServerState>,
    is_http_controller: bool,
    allow_unauthenticated_client: bool,
) {
    let timeout = state.config.request_timeout;
    let Ok(Ok(stream)) = tokio::time::timeout(timeout, tls.accept(stream)).await else {
        return;
    };
    let peer = match stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
    {
        Some(cert) => match extract_peer_principal(cert.as_ref()) {
            Ok(principal) => Some(PeerConnection {
                fingerprint: principal.fingerprint,
                principal,
            }),
            Err(_) if !allow_unauthenticated_client => None,
            Err(_) => {
                // Missing, malformed, or ambiguous SPIFFE SAN -> drop fail closed.
                return;
            }
        },
        None => None,
    };
    if is_http_controller {
        serve_http_connection(stream, state, peer).await;
    } else {
        tcp_mux::serve_connection(stream, state, peer).await;
    }
}
