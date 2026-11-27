//! Primary QUIC TLS 1.3 mTLS transport for `:7000` `GJRPC01` multiplexed streams.

use super::{
    RpcResponse, RpcResponseBody,
    frame::{
        CREDIT_UNIT_BYTES, DEFAULT_WINDOW_BYTES, FLAG_ERROR, FLAG_FIN, FLAG_RESPONSE, FrameHeader,
        HEADER_BYTES, MAX_FRAME_BODY, QosTier, RequestHead, ResponseHead, STREAM_CHUNK_BYTES,
    },
    qos::{CreditGate, tier_for_opcode, tier_for_request},
};
use crate::{
    pki::extract_peer_principal,
    server::{PeerConnection, ResponseBody, ServerState, dispatch, limits::InboundBody},
};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{HeaderMap, Response};
use model::{Error, Result};
use rustls::pki_types::CertificateDer;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc;

const QUIC_HANDSHAKE_MAX_WAIT: Duration = Duration::from_millis(500);

pub(crate) enum QuicConnectFailure {
    Unauthorized,
    Unreachable,
}

fn quic_priority(qos: QosTier) -> i32 {
    match qos {
        QosTier::P0 => 10,
        QosTier::P1 => 0,
        QosTier::P2 => -10,
    }
}

fn transport_config(idle_timeout: Duration) -> quinn::TransportConfig {
    let mut cfg = quinn::TransportConfig::default();
    cfg.max_concurrent_bidi_streams(1024u32.into());
    cfg.max_concurrent_uni_streams(0u32.into());
    let bounded = idle_timeout.max(Duration::from_secs(30));
    if let Ok(idle) = quinn::IdleTimeout::try_from(bounded) {
        cfg.max_idle_timeout(Some(idle));
    }
    cfg.keep_alive_interval(Some(Duration::from_secs(5)));
    cfg
}

pub(crate) fn build_server_config(
    tls: Arc<rustls::ServerConfig>,
    idle_timeout: Duration,
) -> Result<quinn::ServerConfig> {
    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|_| Error::InvalidArgument("invalid QUIC server TLS config"))?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    server.transport_config(Arc::new(transport_config(idle_timeout)));
    Ok(server)
}

pub(crate) fn build_client_config(
    tls: Arc<rustls::ClientConfig>,
    idle_timeout: Duration,
) -> Result<quinn::ClientConfig> {
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|_| Error::InvalidArgument("invalid QUIC client TLS config"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_tls));
    client.transport_config(Arc::new(transport_config(idle_timeout)));
    Ok(client)
}

pub(crate) fn bind_server_endpoint(
    udp_socket: UdpSocket,
    tls: Arc<rustls::ServerConfig>,
    idle_timeout: Duration,
) -> Result<quinn::Endpoint> {
    let server_cfg = build_server_config(tls, idle_timeout)?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        udp_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(Error::Io)
}

pub(crate) async fn connect_client(
    addr: SocketAddr,
    server_name: &str,
    tls: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> std::result::Result<(quinn::Endpoint, quinn::Connection), QuicConnectFailure> {
    let bind_addr = match addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let Ok(mut endpoint) = quinn::Endpoint::client(bind_addr) else {
        return Err(QuicConnectFailure::Unreachable);
    };
    let Ok(client_cfg) = build_client_config(tls, timeout) else {
        return Err(QuicConnectFailure::Unreachable);
    };
    endpoint.set_default_client_config(client_cfg);

    let Ok(connecting) = endpoint.connect(addr, server_name) else {
        return Err(QuicConnectFailure::Unreachable);
    };
    let handshake_wait = timeout.min(QUIC_HANDSHAKE_MAX_WAIT);
    match tokio::time::timeout(handshake_wait, connecting).await {
        Ok(Ok(conn)) => Ok((endpoint, conn)),
        Ok(Err(err)) => {
            if is_crypto_error(&err) {
                Err(QuicConnectFailure::Unauthorized)
            } else {
                endpoint.close(0u32.into(), b"connect-failed");
                Err(QuicConnectFailure::Unreachable)
            }
        }
        Err(_) => {
            endpoint.close(0u32.into(), b"handshake-timeout");
            Err(QuicConnectFailure::Unreachable)
        }
    }
}

fn is_crypto_error(err: &quinn::ConnectionError) -> bool {
    match err {
        quinn::ConnectionError::ConnectionClosed(close) => is_crypto_code(close.error_code),
        quinn::ConnectionError::TransportError(t) => is_crypto_code(t.code),
        _ => false,
    }
}

fn is_crypto_code(code: quinn::TransportErrorCode) -> bool {
    let raw = u64::from(code);
    (0x0100..=0x01ff).contains(&raw)
}

pub(crate) async fn accept_connection(
    incoming: quinn::Incoming,
    state: Arc<ServerState>,
    allow_unauthenticated: bool,
) {
    let timeout = state.config.request_timeout;
    let Ok(Ok(conn)) = tokio::time::timeout(timeout, incoming).await else {
        return;
    };
    let Ok(peer) = extract_quic_peer(&conn, allow_unauthenticated) else {
        conn.close(1u32.into(), b"invalid-spiffe");
        return;
    };
    let credit_gate = Arc::new(CreditGate::new(
        DEFAULT_WINDOW_BYTES,
        state.config.memory_reserve.clone(),
    ));
    let mut stream_tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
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
    stream_tasks.abort_all();
    while stream_tasks.join_next().await.is_some() {}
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

async fn read_quic_frame(
    recv: &mut quinn::RecvStream,
    timeout: Duration,
) -> Result<(FrameHeader, Bytes)> {
    let mut raw_hdr = [0u8; HEADER_BYTES];
    tokio::time::timeout(timeout, recv.read_exact(&mut raw_hdr))
        .await
        .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC frame header timed out".into()))?
        .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC stream interrupted".into()))?;
    let hdr = FrameHeader::decode(&raw_hdr)?;
    let mut buf = vec![0u8; hdr.payload_len as usize];
    if !buf.is_empty() {
        tokio::time::timeout(timeout, recv.read_exact(&mut buf))
            .await
            .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC frame body timed out".into()))?
            .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC body interrupted".into()))?;
    }
    Ok((hdr, Bytes::from(buf)))
}

async fn write_quic_frame(
    send: &mut quinn::SendStream,
    hdr: FrameHeader,
    payload: &[u8],
) -> Result<()> {
    let raw = hdr.encode();
    send.write_all(&raw)
        .await
        .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC write failed".into()))?;
    if !payload.is_empty() {
        send.write_all(payload)
            .await
            .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC write failed".into()))?;
    }
    Ok(())
}

async fn serve_quic_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    state: Arc<ServerState>,
    peer: Option<PeerConnection>,
    credit_gate: Arc<CreditGate>,
) {
    let timeout = state.config.request_timeout;
    let Ok((first_hdr, first_payload)) = read_quic_frame(&mut recv, timeout).await else {
        return;
    };
    if first_hdr.is_response() || first_hdr.is_credit() {
        return;
    }
    let Ok((req_head, head_consumed)) = RequestHead::decode(&first_payload) else {
        let resp =
            crate::server::reply_error(Error::InvalidArgument("invalid GJRPC01 request head"));
        let _ = write_quic_response(&mut send, &first_hdr, resp, &credit_gate).await;
        return;
    };
    let Ok(headers) = req_head.to_header_map() else {
        let resp = crate::server::reply_error(Error::InvalidArgument("invalid GJRPC01 headers"));
        let _ = write_quic_response(&mut send, &first_hdr, resp, &credit_gate).await;
        return;
    };

    let (tx, rx) = mpsc::channel(4);
    let first_body = first_payload.slice(head_consumed..);
    let first_body_empty = first_body.is_empty();
    let qos = tier_for_request(&req_head.path, &first_body);
    let _ = send.set_priority(quic_priority(qos));

    let pump_handle = if first_hdr.is_fin() {
        if !first_body_empty {
            let _ = tx.send(Ok(first_body)).await;
        }
        drop(tx);
        None
    } else {
        let gate = credit_gate.clone();
        Some(tokio::spawn(async move {
            if !first_body_empty && tx.send(Ok(first_body)).await.is_err() {
                return;
            }
            loop {
                match read_quic_frame(&mut recv, timeout).await {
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
                        drop(lease);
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
        }))
    };

    let eof =
        first_hdr.is_fin() && first_body_empty && req_head.declared_len.is_none_or(|n| n == 0);
    let rpc_req = dispatch::RpcRequest {
        path: req_head.path,
        headers,
        peer,
        body: InboundBody::Mux {
            declared_len: req_head.declared_len,
            rx,
            eof,
        },
    };
    let response = dispatch::handle_rpc(rpc_req, state).await;
    if let Some(h) = pump_handle {
        h.abort();
    }
    let _ = write_quic_response(&mut send, &first_hdr, response, &credit_gate).await;
}

async fn write_quic_response(
    send: &mut quinn::SendStream,
    req_hdr: &FrameHeader,
    response: Response<ResponseBody>,
    credit_gate: &CreditGate,
) -> Result<()> {
    let status = response.status().as_u16();
    let base_flags = FLAG_RESPONSE
        | if (200..300).contains(&status) {
            0
        } else {
            FLAG_ERROR
        };
    let qos = tier_for_opcode(req_hdr.opcode);
    let head_bytes = ResponseHead::from_parts(status, response.headers())?.encode()?;

    let mut body = response.into_body();
    let mut pending: Option<Bytes> = None;
    let mut head_pending = Some(Bytes::from(head_bytes));

    while let Some(Ok(frame)) = body.frame().await {
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        if let Some(prev) = pending.take() {
            send_quic_chunk(
                send,
                qos,
                base_flags,
                req_hdr.opcode,
                req_hdr.stream_id,
                credit_gate.window_units(),
                &prev,
            )
            .await?;
        }
        if let Some(head) = head_pending.take() {
            let mut combined = Vec::with_capacity(head.len() + data.len());
            combined.extend_from_slice(&head);
            combined.extend_from_slice(&data);
            pending = Some(Bytes::from(combined));
        } else {
            pending = Some(data);
        }
    }

    let final_bytes = pending.or(head_pending).unwrap_or_default();
    if final_bytes.len() <= MAX_FRAME_BODY {
        let hdr = FrameHeader::new(
            qos,
            base_flags | FLAG_FIN,
            req_hdr.opcode,
            req_hdr.stream_id,
            final_bytes.len() as u32,
            credit_gate.window_units(),
        )?;
        write_quic_frame(send, hdr, &final_bytes).await?;
    } else {
        let chunks: Vec<&[u8]> = final_bytes.chunks(STREAM_CHUNK_BYTES).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let fin = if idx + 1 == chunks.len() { FLAG_FIN } else { 0 };
            let hdr = FrameHeader::new(
                qos,
                base_flags | fin,
                req_hdr.opcode,
                req_hdr.stream_id,
                chunk.len() as u32,
                credit_gate.window_units(),
            )?;
            write_quic_frame(send, hdr, chunk).await?;
        }
    }
    let _ = send.finish();
    Ok(())
}

async fn send_quic_chunk(
    send: &mut quinn::SendStream,
    qos: QosTier,
    flags: u8,
    opcode: u8,
    stream_id: u32,
    window: u16,
    data: &[u8],
) -> Result<()> {
    for chunk in data.chunks(MAX_FRAME_BODY) {
        let hdr = FrameHeader::new(qos, flags, opcode, stream_id, chunk.len() as u32, window)?;
        write_quic_frame(send, hdr, chunk).await?;
    }
    Ok(())
}

pub(crate) struct QuicCallSpec {
    pub(crate) stream_id: u32,
    pub(crate) opcode: u8,
    pub(crate) qos: QosTier,
    pub(crate) head_bytes: Vec<u8>,
    pub(crate) timeout: Duration,
}

pub(crate) async fn execute_unary_or_stream(
    conn: quinn::Connection,
    spec: QuicCallSpec,
    upload_rx: Option<tokio::sync::mpsc::Receiver<std::result::Result<Bytes, Error>>>,
    inline_body: Option<Bytes>,
) -> Result<RpcResponse> {
    let QuicCallSpec {
        stream_id,
        opcode,
        qos,
        head_bytes,
        timeout,
    } = spec;
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|_| Error::OutcomeUnknown("QUIC stream open failed".into()))?;
    let _ = send.set_priority(quic_priority(qos));

    if let Some(mut rx) = upload_rx {
        let mut first = head_bytes;
        let mut eof = false;
        match rx.recv().await {
            Some(Ok(chunk)) => first.extend_from_slice(&chunk),
            Some(Err(err)) => return Err(err),
            None => eof = true,
        }
        let first_flags = if eof { FLAG_FIN } else { 0 };
        let hdr = FrameHeader::new(
            qos,
            first_flags,
            opcode,
            stream_id,
            first.len() as u32,
            (DEFAULT_WINDOW_BYTES / CREDIT_UNIT_BYTES) as u16,
        )?;
        write_quic_frame(&mut send, hdr, &first).await?;
        if eof {
            let _ = send.finish();
        } else {
            let writer = tokio::spawn(async move {
                while let Some(item) = rx.recv().await {
                    let chunk = match item {
                        Ok(c) => c,
                        Err(_) => {
                            let _ = send.reset(1u32.into());
                            return Err(Error::OutcomeUnknown("upload reader failed".into()));
                        }
                    };
                    if chunk.is_empty() {
                        continue;
                    }
                    let hdr = FrameHeader::new(
                        qos,
                        0,
                        opcode,
                        stream_id,
                        chunk.len() as u32,
                        (DEFAULT_WINDOW_BYTES / CREDIT_UNIT_BYTES) as u16,
                    )?;
                    write_quic_frame(&mut send, hdr, &chunk).await?;
                }
                let fin = FrameHeader::new(
                    qos,
                    FLAG_FIN,
                    opcode,
                    stream_id,
                    0,
                    (DEFAULT_WINDOW_BYTES / CREDIT_UNIT_BYTES) as u16,
                )?;
                write_quic_frame(&mut send, fin, &[]).await?;
                let _ = send.finish();
                Ok(())
            });
            let resp = read_quic_response(recv, stream_id, timeout).await;
            if resp.is_err() {
                writer.abort();
            } else if let Ok(Err(e)) = writer.await {
                return Err(e);
            }
            return resp;
        }
    } else {
        let body = inline_body.unwrap_or_default();
        if head_bytes.len() + body.len() <= MAX_FRAME_BODY {
            let mut combined = Vec::with_capacity(head_bytes.len() + body.len());
            combined.extend_from_slice(&head_bytes);
            combined.extend_from_slice(&body);
            let hdr = FrameHeader::new(
                qos,
                FLAG_FIN,
                opcode,
                stream_id,
                combined.len() as u32,
                (DEFAULT_WINDOW_BYTES / CREDIT_UNIT_BYTES) as u16,
            )?;
            write_quic_frame(&mut send, hdr, &combined).await?;
        } else {
            let first_hdr = FrameHeader::new(
                qos,
                0,
                opcode,
                stream_id,
                head_bytes.len() as u32,
                (DEFAULT_WINDOW_BYTES / CREDIT_UNIT_BYTES) as u16,
            )?;
            write_quic_frame(&mut send, first_hdr, &head_bytes).await?;
            let chunks: Vec<&[u8]> = body.chunks(STREAM_CHUNK_BYTES).collect();
            for (idx, chunk) in chunks.iter().enumerate() {
                let fin = if idx + 1 == chunks.len() { FLAG_FIN } else { 0 };
                let hdr = FrameHeader::new(
                    qos,
                    fin,
                    opcode,
                    stream_id,
                    chunk.len() as u32,
                    (DEFAULT_WINDOW_BYTES / CREDIT_UNIT_BYTES) as u16,
                )?;
                write_quic_frame(&mut send, hdr, chunk).await?;
            }
        }
        let _ = send.finish();
    }

    read_quic_response(recv, stream_id, timeout).await
}

async fn read_quic_response(
    mut recv: quinn::RecvStream,
    expected_stream: u32,
    timeout: Duration,
) -> Result<RpcResponse> {
    let (hdr, payload) = loop {
        let (h, p) = read_quic_frame(&mut recv, timeout).await?;
        if h.is_credit() {
            continue;
        }
        break (h, p);
    };
    if !hdr.is_response() || hdr.stream_id != expected_stream {
        return Err(Error::Corruption(
            "invalid GJRPC01 QUIC response frame".into(),
        ));
    }
    let (resp_head, consumed) = ResponseHead::decode(&payload)?;
    let headers: HeaderMap = resp_head.to_header_map()?;
    let first_body = payload.slice(consumed..);

    if hdr.is_fin() {
        return Ok(RpcResponse::buffered(resp_head.status, headers, first_body));
    }

    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Bytes>>(4);
    if !first_body.is_empty() && tx.send(Ok(first_body)).is_err() {
        return Err(Error::OutcomeUnknown("RPC response receiver closed".into()));
    }
    tokio::spawn(async move {
        loop {
            match read_quic_frame(&mut recv, timeout).await {
                Ok((frame_hdr, data)) => {
                    if frame_hdr.is_credit() {
                        continue;
                    }
                    if !frame_hdr.is_response() || frame_hdr.stream_id != expected_stream {
                        let _ = tx.send(Err(Error::Corruption(
                            "mismatched GJRPC01 QUIC response frame".into(),
                        )));
                        return;
                    }
                    if !data.is_empty() && tx.send(Ok(data)).is_err() {
                        return;
                    }
                    if frame_hdr.is_fin() {
                        return;
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(err));
                    return;
                }
            }
        }
    });

    Ok(RpcResponse {
        status: resp_head.status,
        headers,
        body: RpcResponseBody::stream(rx),
    })
}
