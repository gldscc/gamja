//! Primary QUIC TLS 1.3 mTLS transport for `:7000` `GJRPC01` multiplexed streams.

use super::{
    RpcResponse,
    frame::{
        CREDIT_UNIT_BYTES, DEFAULT_WINDOW_BYTES, FLAG_FIN, FrameHeader, QosTier, STREAM_CHUNK_BYTES,
    },
    protocol::{
        FrameEmit, FrameParts, FrameReadErrorMessages, InlineRequest, ResponseOpen,
        decode_inbound_request, emit_inline_request, forward_response_frame,
        next_upload_first_frame, open_response_stream, read_frame_with_buf, stream_response_frames,
    },
    qos::{CreditGate, tier_for_request},
};
use crate::{
    pki::extract_peer_principal,
    server::{PeerConnection, ResponseBody, ServerState, dispatch, limits::InboundBody},
};
use bytes::{Bytes, BytesMut};
use hyper::Response;
use model::{Error, Result};
use rustls::pki_types::CertificateDer;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc;

const QUIC_HANDSHAKE_MAX_WAIT: Duration = Duration::from_millis(500);
const QUIC_STREAM_RECEIVE_WINDOW_BYTES: u32 = 4 * 1024 * 1024;
const QUIC_RECEIVE_WINDOW_BYTES: u32 = 32 * 1024 * 1024;
const QUIC_SEND_WINDOW_BYTES: u64 = 32 * 1024 * 1024;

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
    // Bound datacenter QUIC flow-control windows so high-BDP and concurrent streams avoid stalling.
    cfg.stream_receive_window(quinn::VarInt::from_u32(QUIC_STREAM_RECEIVE_WINDOW_BYTES));
    cfg.receive_window(quinn::VarInt::from_u32(QUIC_RECEIVE_WINDOW_BYTES));
    cfg.send_window(QUIC_SEND_WINDOW_BYTES);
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
    let peer = peer.map(Arc::new);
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

const QUIC_FRAME_ERRORS: FrameReadErrorMessages = FrameReadErrorMessages {
    header_timeout: "GJRPC01 QUIC frame header timed out",
    header_eof: "GJRPC01 QUIC stream interrupted",
    body_timeout: "GJRPC01 QUIC frame body timed out",
    body_eof: "GJRPC01 QUIC body interrupted",
};

async fn read_quic_frame(
    recv: &mut quinn::RecvStream,
    buf: &mut BytesMut,
    timeout: Duration,
) -> Result<(FrameHeader, Bytes)> {
    read_frame_with_buf(recv, buf, timeout, &QUIC_FRAME_ERRORS).await
}

impl FrameEmit for quinn::SendStream {
    async fn emit(&mut self, parts: FrameParts) -> Result<()> {
        write_quic_frame_parts(self, parts).await
    }
}

async fn write_quic_frame_parts(send: &mut quinn::SendStream, parts: FrameParts) -> Result<()> {
    let raw = parts.header.encode();
    let hdr_bytes = Bytes::copy_from_slice(&raw);
    match (parts.head.is_empty(), parts.body.is_empty()) {
        (true, true) => {
            send.write_all(&raw)
                .await
                .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC write failed".into()))?;
        }
        (false, true) => {
            let mut chunks = [hdr_bytes, parts.head];
            send.write_all_chunks(&mut chunks)
                .await
                .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC write failed".into()))?;
        }
        (true, false) => {
            let mut chunks = [hdr_bytes, parts.body];
            send.write_all_chunks(&mut chunks)
                .await
                .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC write failed".into()))?;
        }
        (false, false) => {
            let mut chunks = [hdr_bytes, parts.head, parts.body];
            send.write_all_chunks(&mut chunks)
                .await
                .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC write failed".into()))?;
        }
    }
    Ok(())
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
        body,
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
    stream_response_frames(send, req_hdr, response, credit_gate).await?;
    let _ = send.finish();
    Ok(())
}

pub(crate) struct QuicCallSpec {
    pub(crate) stream_id: u32,
    pub(crate) opcode: u8,
    pub(crate) qos: QosTier,
    pub(crate) head_bytes: Bytes,
    pub(crate) timeout: Duration,
}

pub(crate) async fn execute_unary_or_stream(
    conn: quinn::Connection,
    spec: QuicCallSpec,
    upload_rx: Option<mpsc::Receiver<Result<Bytes>>>,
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

    let window = (DEFAULT_WINDOW_BYTES / CREDIT_UNIT_BYTES) as u16;
    if let Some(mut rx) = upload_rx {
        let (first_parts, overflow, eof) =
            next_upload_first_frame(qos, opcode, stream_id, window, head_bytes, &mut rx).await?;
        write_quic_frame_parts(&mut send, first_parts).await?;
        if eof {
            let _ = send.finish();
        } else {
            let writer = tokio::spawn(async move {
                if let Some(chunk) = overflow {
                    send_quic_upload_chunk(&mut send, qos, opcode, stream_id, window, chunk)
                        .await?;
                }
                while let Some(item) = rx.recv().await {
                    let Ok(chunk) = item else {
                        let _ = send.reset(1u32.into());
                        return Err(Error::OutcomeUnknown("upload reader failed".into()));
                    };
                    send_quic_upload_chunk(&mut send, qos, opcode, stream_id, window, chunk)
                        .await?;
                }
                let fin = FrameHeader::new(qos, FLAG_FIN, opcode, stream_id, 0, window)?;
                write_quic_frame_parts(&mut send, FrameParts::empty(fin)).await?;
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
        emit_inline_request(
            &mut send,
            InlineRequest {
                qos,
                opcode,
                stream_id,
                head_bytes,
                body,
            },
            || window,
        )
        .await?;
        let _ = send.finish();
    }

    read_quic_response(recv, stream_id, timeout).await
}

async fn send_quic_upload_chunk(
    send: &mut quinn::SendStream,
    qos: QosTier,
    opcode: u8,
    stream_id: u32,
    window: u16,
    chunk: Bytes,
) -> Result<()> {
    let mut offset = 0usize;
    let total = chunk.len();
    while offset < total {
        let end = (offset + STREAM_CHUNK_BYTES).min(total);
        let hdr = FrameHeader::new(qos, 0, opcode, stream_id, (end - offset) as u32, window)?;
        write_quic_frame_parts(send, FrameParts::single(hdr, chunk.slice(offset..end))).await?;
        offset = end;
    }
    Ok(())
}

async fn read_quic_response(
    mut recv: quinn::RecvStream,
    expected_stream: u32,
    timeout: Duration,
) -> Result<RpcResponse> {
    let mut read_buf = BytesMut::new();
    let (hdr, payload) = loop {
        let (h, p) = read_quic_frame(&mut recv, &mut read_buf, timeout).await?;
        if h.is_credit() {
            continue;
        }
        break (h, p);
    };
    match open_response_stream(hdr, payload, expected_stream)? {
        ResponseOpen::Buffered(resp) => Ok(resp),
        ResponseOpen::Streaming { tx, response } => {
            tokio::spawn(async move {
                loop {
                    match read_quic_frame(&mut recv, &mut read_buf, timeout).await {
                        Ok((frame_hdr, data)) => {
                            if frame_hdr.is_credit() {
                                continue;
                            }
                            if forward_response_frame(
                                &tx,
                                &frame_hdr,
                                data,
                                expected_stream,
                                "mismatched GJRPC01 QUIC response frame",
                            )
                            .await
                            {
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
            Ok(response)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CaAuthority, LeafCertSpec, PeerRole, ServerConfig,
        control::Request as ControlRequest,
        generate_keypair_and_pop,
        rpc::{RpcClient, RpcRequestBody},
        server::{MultiplexServices, ObjectServices},
        start_multiplex_tls, unix_now_secs, wire,
    };
    use hyper::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
    use std::num::NonZeroU64;

    #[test]
    fn quic_single_frame_fin_inline_rpc_and_window_config() -> Result<()> {
        // Verify datacenter bounded flow-control windows compile and validate on both configs.
        let now = unix_now_secs();
        let (ca_mat, ca) = CaAuthority::generate("quic-inline-test-ca", now)?;
        let srv_kp = generate_keypair_and_pop(|_| Vec::new())?;
        let srv_cert = ca.sign_leaf(&LeafCertSpec {
            serial: 1,
            role: PeerRole::Agent,
            node_id: "quic-inline-srv",
            pubkey_sec1: &srv_kp.pubkey_sec1,
            dns_names: &["localhost".to_owned()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ttl_secs: 3600,
            now_unix_secs: now,
        })?;
        let cli_kp = generate_keypair_and_pop(|_| Vec::new())?;
        let cli_cert = ca.sign_leaf(&LeafCertSpec {
            serial: 2,
            role: PeerRole::Agent,
            node_id: "quic-inline-cli",
            pubkey_sec1: &cli_kp.pubkey_sec1,
            dns_names: &[],
            ip_addrs: &[],
            ttl_secs: 3600,
            now_unix_secs: now,
        })?;

        let mut srv_cfg = ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        srv_cfg.request_timeout = Duration::from_secs(5);
        srv_cfg.object_activation_digest = Some([0x77u8; 32]);
        let server = start_multiplex_tls(
            srv_cfg,
            MultiplexServices::default()
                .with_objects(ObjectServices::default().with_epoch(NonZeroU64::new(9).unwrap()))
                .with_control(Arc::new(|req| {
                    assert!(matches!(req, ControlRequest::Probe));
                    Ok(())
                })),
            srv_cert.cert_pem.as_bytes(),
            srv_kp.key_pem.as_bytes(),
            ca_mat.cert_pem.as_bytes(),
        )?;

        let tls_cfg = crate::tls::client(
            ca_mat.cert_pem.as_bytes(),
            cli_cert.cert_pem.as_bytes(),
            cli_kp.key_pem.as_bytes(),
        )?;
        let rpc = RpcClient::new(
            server.address(),
            "127.0.0.1".to_owned(),
            Some(tls_cfg),
            Duration::from_secs(5),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-gamja-rpc"),
        );
        headers.insert(
            wire::OBJECT_OWNER_EPOCH_HEADER,
            HeaderValue::from_static("9"),
        );
        headers.insert(wire::OBJECT_SCOPE_HEADER, HeaderValue::from_static("user"));

        // 1. Empty single-frame FIN RPC over QUIC (`InboundBody::Inline(None)`).
        let empty_resp = rpc.send(
            wire::OBJECT_ACTIVATION_PATH,
            &headers,
            RpcRequestBody::Bytes(&[]),
            Some(0),
        )?;
        assert_eq!(empty_resp.status, 200);
        assert!(rpc.is_quic_active());

        // 2. Non-empty single-frame FIN RPC (`InboundBody::Inline(Some(bytes))`) on activation -> 400.
        let bad_activation = rpc.send(
            wire::OBJECT_ACTIVATION_PATH,
            &headers,
            RpcRequestBody::Bytes(b"non-empty"),
            Some(9),
        )?;
        assert_eq!(bad_activation.status, 400);

        // 3. Non-empty single-frame FIN RPC (`InboundBody::Inline(Some(bytes))`) on `/v1/control` -> 200.
        let probe_json = serde_json::to_vec(&ControlRequest::Probe).unwrap();
        let mut enc = wire::Encoder::request(1);
        enc.metadata(&probe_json)?;
        let req_bytes = enc.finish()?;
        let ok_resp = rpc.send(
            crate::control::PATH,
            &headers,
            RpcRequestBody::Owned(Bytes::from(req_bytes.clone())),
            Some(req_bytes.len() as u64),
        )?;
        assert_eq!(ok_resp.status, 200);

        // 4. Single-frame FIN RPC with `declared_len: None` -> 200.
        let no_len_resp = rpc.send(
            crate::control::PATH,
            &headers,
            RpcRequestBody::Owned(Bytes::from(req_bytes)),
            None,
        )?;
        assert_eq!(no_len_resp.status, 200);

        server.shutdown()?;
        Ok(())
    }
}
