//! Primary QUIC TLS 1.3 mTLS transport for `:7000` `GJRPC01` multiplexed streams.

mod client;
mod server;

pub(crate) use client::{QuicCallSpec, connect_client, execute_unary_or_stream};
pub(crate) use server::{accept_connection, bind_server_endpoint, build_server_config};

use super::{
    frame::{FrameHeader, QosTier},
    protocol::{FrameEmit, FrameParts, FrameReadErrorMessages, read_frame_with_buf},
};
use bytes::{Bytes, BytesMut};
use model::{Error, Result};
use std::time::Duration;

const QUIC_STREAM_RECEIVE_WINDOW_BYTES: u32 = 4 * 1024 * 1024;
const QUIC_RECEIVE_WINDOW_BYTES: u32 = 32 * 1024 * 1024;
const QUIC_SEND_WINDOW_BYTES: u64 = 32 * 1024 * 1024;

const QUIC_FRAME_ERRORS: FrameReadErrorMessages = FrameReadErrorMessages {
    header_timeout: "GJRPC01 QUIC frame header timed out",
    header_eof: "GJRPC01 QUIC stream interrupted",
    body_timeout: "GJRPC01 QUIC frame body timed out",
    body_eof: "GJRPC01 QUIC body interrupted",
};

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ServerConfig,
        control::Request as Ctrl,
        rpc::{RpcClient, RpcRequestBody},
        server::{MultiplexServices, ObjectServices},
        start_multiplex_tls, wire,
    };
    use hyper::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
    use pki::PeerRole;
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        num::NonZeroU64,
        sync::Arc,
    };

    #[test]
    fn quic_single_frame_fin_inline_rpc_and_window_config() -> Result<()> {
        let p = crate::tests::mtls_pair("quic-inline-test-ca", PeerRole::Agent, PeerRole::Agent)?;
        let mut cfg = ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        (cfg.request_timeout, cfg.object_activation_digest) =
            (Duration::from_secs(5), Some([0x77; 32]));
        let srv = start_multiplex_tls(
            cfg,
            MultiplexServices::default()
                .with_objects(ObjectServices::default().with_epoch(NonZeroU64::new(9).unwrap()))
                .with_control(Arc::new(|r| {
                    assert!(matches!(r, Ctrl::Probe));
                    Ok(())
                })),
            &p.srv_cert,
            &p.srv_key,
            &p.ca_pem,
        )?;
        let tls = pki::tls::client(&p.ca_pem, &p.cli_cert, &p.cli_key)?;
        let rpc = RpcClient::new(
            srv.address(),
            "127.0.0.1".into(),
            Some(tls),
            Duration::from_secs(5),
        );
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-gamja-rpc"),
        );
        h.insert(
            contracts::headers::OWNER_EPOCH,
            HeaderValue::from_static("9"),
        );
        h.insert(
            contracts::headers::OBJECT_SCOPE,
            HeaderValue::from_static("user"),
        );

        assert_eq!(
            rpc.send(
                wire::OBJECT_ACTIVATION_PATH,
                &h,
                RpcRequestBody::Bytes(&[]),
                Some(0)
            )?
            .status,
            200
        );
        assert!(rpc.is_quic_active());
        assert_eq!(
            rpc.send(
                wire::OBJECT_ACTIVATION_PATH,
                &h,
                RpcRequestBody::Bytes(b"non-empty"),
                Some(9)
            )?
            .status,
            400
        );
        let mut enc = wire::Encoder::request(1);
        enc.metadata(&serde_json::to_vec(&Ctrl::Probe).unwrap())?;
        let req = Bytes::from(enc.finish()?);
        for decl in [Some(req.len() as u64), None] {
            assert_eq!(
                rpc.send(
                    crate::control::PATH,
                    &h,
                    RpcRequestBody::Owned(req.clone()),
                    decl
                )?
                .status,
                200
            );
        }
        srv.shutdown()
    }
}
