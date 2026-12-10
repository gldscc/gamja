//! QUIC TLS 1.3 server endpoint, SPIFFE peer extraction, and inbound stream dispatch.

use super::{
    super::{
        frame::{DEFAULT_WINDOW_BYTES, FrameHeader},
        protocol::decode_inbound_request,
        qos::{CreditGate, tier_for_request},
    },
    QuicProfile, quic_priority, read_quic_frame, transport_config,
};
use crate::{
    rpc::protocol::stream_response_frames,
    server::{PeerConnection, ResponseBody, ServerState, dispatch, limits::InboundBody},
};
use bytes::BytesMut;
use hyper::Response;
use model::{Error, Result};
use pki::extract_peer_principal;
use rustls::pki_types::CertificateDer;
use std::{net::UdpSocket, sync::Arc, time::Duration};
use tokio::sync::{mpsc, watch};

pub(crate) fn build_server_config(
    tls: Arc<rustls::ServerConfig>,
    idle_timeout: Duration,
    profile: QuicProfile,
) -> Result<quinn::ServerConfig> {
    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|_| Error::InvalidArgument("invalid QUIC server TLS config".into()))?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    server.transport_config(Arc::new(transport_config(idle_timeout, profile)));
    Ok(server)
}

pub(crate) fn bind_server_endpoint(
    udp_socket: UdpSocket,
    tls: Arc<rustls::ServerConfig>,
    idle_timeout: Duration,
    profile: QuicProfile,
) -> Result<quinn::Endpoint> {
    let server_cfg = build_server_config(tls, idle_timeout, profile)?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        udp_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(Error::Io)
}

pub(crate) async fn accept_connection(
    incoming: quinn::Incoming,
    state: Arc<ServerState>,
    allow_unauthenticated: bool,
    mut stopping: watch::Receiver<bool>,
) {
    if *stopping.borrow() {
        return;
    }
    let timeout = state.config.request_timeout;
    let conn = tokio::select! {
        biased;
        _ = crate::http_server::wait_for_shutdown_signal(&mut stopping) => return,
        res = tokio::time::timeout(timeout, incoming) => match res {
            Ok(Ok(conn)) => conn,
            _ => return,
        }
    };
    let Ok(peer) = extract_quic_peer(&conn, allow_unauthenticated) else {
        conn.close(1u32.into(), b"invalid-spiffe");
        return;
    };
    let peer = peer.map(Arc::new);
    let credit_gate = Arc::new(CreditGate::new(
        DEFAULT_WINDOW_BYTES,
        state.config.memory_reserve.clone(),
    ));
    let mut stream_tasks = tokio::task::JoinSet::new();
    let mut graceful = false;
    loop {
        tokio::select! {
            biased;
            _ = crate::http_server::wait_for_shutdown_signal(&mut stopping) => {
                graceful = true;
                break;
            }
            accepted = conn.accept_bi() => {
                while stream_tasks.try_join_next().is_some() {}
                match accepted {
                    Ok((send, recv)) => {
                        let state = state.clone();
                        let peer = peer.clone();
                        let credit_gate = credit_gate.clone();
                        stream_tasks.spawn(async move {
                            serve_quic_stream(send, recv, state, peer, credit_gate).await;
                        });
                    }
                    Err(_) => break,
                }
            }
            Some(_) = stream_tasks.join_next(), if !stream_tasks.is_empty() => {}
        }
    }
    if graceful && !stream_tasks.is_empty() {
        let _ = tokio::time::timeout(timeout, async {
            while stream_tasks.join_next().await.is_some() {}
        })
        .await;
    }
    stream_tasks.abort_all();
    while stream_tasks.join_next().await.is_some() {}
    if graceful {
        conn.close(0u32.into(), b"shutdown");
    }
}

fn extract_quic_peer(
    conn: &quinn::Connection,
    allow_unauthenticated: bool,
) -> std::result::Result<Option<PeerConnection>, ()> {
    let Some(identity) = conn.peer_identity() else {
        return Ok(None);
    };
    let Ok(certs) = identity.downcast::<Vec<CertificateDer<'static>>>() else {
        return Err(());
    };
    let Some(cert) = certs.first() else {
        return Ok(None);
    };
    match extract_peer_principal(cert.as_ref()) {
        Ok(principal) => Ok(Some(PeerConnection {
            fingerprint: principal.fingerprint,
            principal,
        })),
        Err(_) if !allow_unauthenticated => Ok(None),
        Err(_) => Err(()),
    }
}

async fn serve_quic_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    state: Arc<ServerState>,
    peer: Option<Arc<PeerConnection>>,
    credit_gate: Arc<CreditGate>,
) {
    let timeout = state.config.request_timeout;
    let mut read_buf = BytesMut::new();
    let Ok((first_hdr, first_payload)) = read_quic_frame(&mut recv, &mut read_buf, timeout).await
    else {
        return;
    };
    if first_hdr.is_response() || first_hdr.is_credit() {
        return;
    }
    let (req_head, headers, first_body) = match decode_inbound_request(&first_payload) {
        Ok(parts) => parts,
        Err(err) => {
            let err_resp = crate::server::reply_error(err);
            let _ = write_quic_response(&mut send, &first_hdr, err_resp, &credit_gate).await;
            return;
        }
    };

    let first_body_empty = first_body.is_empty();
    let qos = tier_for_request(&req_head.path, &first_body);
    let _ = send.set_priority(quic_priority(qos));

    let (body, pump_handle) = if first_hdr.is_fin()
        && req_head
            .declared_len
            .is_none_or(|n| n == first_body.len() as u64)
    {
        (
            InboundBody::Inline((!first_body_empty).then_some(first_body)),
            None,
        )
    } else if first_hdr.is_fin() {
        let (tx, rx) = mpsc::channel(1);
        if !first_body_empty {
            let _ = tx.try_send(Ok(first_body));
        }
        drop(tx);
        let eof = first_body_empty && req_head.declared_len.is_none_or(|n| n == 0);
        (
            InboundBody::Mux {
                declared_len: req_head.declared_len,
                rx,
                eof,
            },
            None,
        )
    } else {
        let (tx, rx) = mpsc::channel(4);
        let gate = credit_gate.clone();
        let handle = tokio::spawn(async move {
            if !first_body_empty && tx.send(Ok(first_body)).await.is_err() {
                return;
            }
            loop {
                match read_quic_frame(&mut recv, &mut read_buf, timeout).await {
                    Ok((hdr, payload)) => {
                        if hdr.is_credit() {
                            continue;
                        }
                        if hdr.stream_id != first_hdr.stream_id || hdr.is_response() {
                            let _ = tx
                                .send(Err(Error::Corruption(
                                    "mismatched QUIC stream frame".into(),
                                )))
                                .await;
                            return;
                        }
                        let lease = match gate.acquire_receive(payload.len(), timeout).await {
                            Ok(lease) => lease,
                            Err(err) => {
                                let _ = tx.send(Err(err)).await;
                                return;
                            }
                        };
                        if !payload.is_empty() && tx.send(Ok(payload)).await.is_err() {
                            return;
                        }
                        lease.release();
                        if hdr.is_fin() {
                            return;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        return;
                    }
                }
            }
        });
        (
            InboundBody::Mux {
                declared_len: req_head.declared_len,
                rx,
                eof: false,
            },
            Some(handle),
        )
    };

    let rpc_req = dispatch::RpcRequest {
        path: req_head.path,
        headers,
        peer,
        remote_addr: None,
        body,
    };
    // A reset of the response side cancels the request even when all upload
    // bytes have already been queued and the storage consumer is still pacing.
    let response = tokio::select! {
        _ = send.stopped() => None,
        response = dispatch::handle_rpc(rpc_req, state) => Some(response),
    };
    if let Some(h) = pump_handle {
        h.abort();
    }
    if let Some(response) = response {
        let _ = write_quic_response(&mut send, &first_hdr, response, &credit_gate).await;
    }
}

async fn write_quic_response(
    send: &mut quinn::SendStream,
    req_hdr: &FrameHeader,
    response: Response<ResponseBody>,
    credit_gate: &CreditGate,
) -> Result<()> {
    stream_response_frames(send, req_hdr, response, credit_gate).await?;
    let _ = send.finish();
    Ok(())
}
