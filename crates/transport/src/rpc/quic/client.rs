//! QUIC TLS 1.3 client connect, unary/streaming call execution, and response reader.

use super::{
    super::{
        RpcResponse,
        frame::{
            CREDIT_UNIT_BYTES, DEFAULT_WINDOW_BYTES, FLAG_FIN, FrameHeader, QosTier,
            STREAM_CHUNK_BYTES,
        },
        protocol::{
            FrameParts, InlineRequest, ResponseOpen, emit_inline_request, forward_response_frame,
            next_upload_first_frame, open_response_stream,
        },
    },
    QuicConnectFailure, QuicProfile, quic_priority, read_quic_frame, transport_config,
    write_quic_frame_parts,
};
use bytes::{Bytes, BytesMut};
use model::{Error, Result};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc;

const QUIC_HANDSHAKE_MAX_WAIT: Duration = Duration::from_millis(500);

pub(crate) fn build_client_config(
    tls: Arc<rustls::ClientConfig>,
    idle_timeout: Duration,
    profile: QuicProfile,
) -> Result<quinn::ClientConfig> {
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|_| Error::InvalidArgument("invalid QUIC client TLS config".into()))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_tls));
    client.transport_config(Arc::new(transport_config(idle_timeout, profile)));
    Ok(client)
}

pub(crate) async fn connect_client(
    addr: SocketAddr,
    server_name: &str,
    tls: Arc<rustls::ClientConfig>,
    timeout: Duration,
    profile: QuicProfile,
) -> std::result::Result<(quinn::Endpoint, quinn::Connection), QuicConnectFailure> {
    let bind_addr = match addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let Ok(mut endpoint) = quinn::Endpoint::client(bind_addr) else {
        return Err(QuicConnectFailure::Unreachable);
    };
    let Ok(client_cfg) = build_client_config(tls, timeout, profile) else {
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
            if is_tls_auth_rejection(&err) {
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

fn is_tls_auth_rejection(err: &quinn::ConnectionError) -> bool {
    match err {
        quinn::ConnectionError::ConnectionClosed(close) => is_tls_auth_code(close.error_code),
        quinn::ConnectionError::TransportError(t) => is_tls_auth_code(t.code),
        _ => false,
    }
}

/// Whether a QUIC close code reports a TLS peer-authentication rejection.
///
/// QUIC carries TLS alerts as `CRYPTO_ERROR` codes `0x0100 + alert`
/// (RFC 9001 section 4.8). Only certificate/authentication alerts are
/// `Unauthorized`; other crypto failures (protocol, decode, negotiation such
/// as a missing ALPN) are treated as an unreachable endpoint.
fn is_tls_auth_code(code: quinn::TransportErrorCode) -> bool {
    let raw = u64::from(code);
    (0x0100..=0x01ff).contains(&raw)
        && crate::http_client::is_tls_auth_alert(rustls::AlertDescription::from(
            (raw - 0x0100) as u8,
        ))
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
            match resp {
                Ok(r) if r.is_success() => {
                    if let Ok(Err(e)) = writer.await {
                        return Err(e);
                    }
                    return Ok(r);
                }
                other => {
                    writer.abort();
                    return other;
                }
            }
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
            let lifetime_token = crate::rpc::runtime::current_rpc_lifetime_token();
            tokio::spawn(async move {
                let _lifetime_token = lifetime_token;
                loop {
                    let next = tokio::select! {
                        _ = tx.closed() => return,
                        res = read_quic_frame(&mut recv, &mut read_buf, timeout) => res,
                    };
                    match next {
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
    use rustls::AlertDescription as A;

    #[test]
    fn only_certificate_alerts_are_authentication_rejections() {
        for alert in [
            A::BadCertificate,
            A::UnknownCA,
            A::CertificateExpired,
            A::CertificateRequired,
        ] {
            assert!(is_tls_auth_code(quinn::TransportErrorCode::crypto(
                u8::from(alert)
            )));
        }
        for alert in [
            A::NoApplicationProtocol,
            A::HandshakeFailure,
            A::DecodeError,
            A::InternalError,
            A::ProtocolVersion,
        ] {
            assert!(!is_tls_auth_code(quinn::TransportErrorCode::crypto(
                u8::from(alert)
            )));
        }
        assert!(!is_tls_auth_code(
            quinn::TransportErrorCode::PROTOCOL_VIOLATION
        ));
    }
}
