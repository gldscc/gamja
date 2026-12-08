use super::*;
use crate::{
    DirectPeerPool, ServerConfig,
    control::Request as Ctrl,
    rpc::{
        RpcClient, RpcRequestBody,
        frame::{FLAG_FIN, FLAG_RESPONSE, MAX_FRAME_BODY, opcode},
    },
    server::{MultiplexServices, ObjectServices},
    start_multiplex_tls, wire,
};
use hyper::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use pki::PeerRole;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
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

#[test]
fn quic_memory_budget_enforces_invariants_across_profiles_and_bounds() {
    let control = QuicMemoryBudget::for_profile(QuicProfile::Control);
    let bulk = QuicMemoryBudget::for_profile(QuicProfile::BulkData);

    assert_eq!(control.connection_budget(), 4 * 1024 * 1024);
    assert_eq!(bulk.connection_budget(), 16 * 1024 * 1024);
    assert!(control.connection_budget() < bulk.connection_budget());
    assert!(control.receive_window() < bulk.receive_window());
    assert!(control.stream_receive_window() < bulk.stream_receive_window());
    assert!(control.max_concurrent_bidi_streams() < bulk.max_concurrent_bidi_streams());

    let samples = [
        control,
        bulk,
        QuicMemoryBudget::from_connection_budget(0),
        QuicMemoryBudget::from_connection_budget(1),
        QuicMemoryBudget::from_connection_budget(MIN_CONNECTION_BUDGET_BYTES),
        QuicMemoryBudget::from_connection_budget(8 * 1024 * 1024),
        QuicMemoryBudget::from_connection_budget(MAX_CONNECTION_BUDGET_BYTES),
        QuicMemoryBudget::from_connection_budget(u32::MAX),
    ];

    for budget in samples {
        assert!(
            (budget.receive_window() as u64) + budget.send_window()
                <= budget.connection_budget() as u64
        );
        assert!(budget.stream_receive_window() <= budget.receive_window());
        assert!(budget.stream_receive_window() >= STREAM_CHUNK_BYTES as u32);
        assert!(budget.max_concurrent_bidi_streams() >= MIN_CONCURRENT_BIDI_STREAMS);
        assert!(budget.max_concurrent_bidi_streams() <= MAX_CONCURRENT_BIDI_STREAMS);
        assert!(budget.connection_budget() >= MIN_CONNECTION_BUDGET_BYTES);
        assert!(budget.connection_budget() <= MAX_CONNECTION_BUDGET_BYTES);
    }

    let _ = transport_config(Duration::from_secs(5), QuicProfile::Control);
    let _ = transport_config(Duration::from_secs(5), QuicProfile::BulkData);
}

#[test]
fn quic_control_endpoint_enforces_control_budget_through_bind_connect_and_tls_reload() -> Result<()>
{
    let p = crate::tests::mtls_pair(
        "quic-control-profile-ca",
        PeerRole::Agent,
        PeerRole::Controller,
    )?;
    let mut cfg = ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .with_quic_profile(QuicProfile::Control);
    cfg.request_timeout = Duration::from_secs(5);
    let srv = start_multiplex_tls(
        cfg,
        MultiplexServices::default().with_control(Arc::new(|r| {
            assert!(matches!(r, Ctrl::Probe));
            Ok(())
        })),
        &p.srv_cert,
        &p.srv_key,
        &p.ca_pem,
    )?;
    assert_eq!(srv.quic_profile(), QuicProfile::Control);

    // Control DirectPeerPool carries QuicProfile::Control through reload_mtls.
    let pool = DirectPeerPool::new_mtls_with_profile(
        &p.ca_pem,
        &p.cli_cert,
        &p.cli_key,
        QuicProfile::Control,
    )?;
    assert_eq!(pool.quic_profile(), QuicProfile::Control);
    pool.reload_mtls(&p.ca_pem, &p.cli_cert, &p.cli_key)?;
    assert_eq!(pool.quic_profile(), QuicProfile::Control);

    let tls = pki::tls::client(&p.ca_pem, &p.cli_cert, &p.cli_key)?;
    let control_cap =
        QuicMemoryBudget::for_profile(QuicProfile::Control).max_concurrent_bidi_streams() as usize;
    let bulk_cap =
        QuicMemoryBudget::for_profile(QuicProfile::BulkData).max_concurrent_bidi_streams() as usize;
    assert!(control_cap < bulk_cap);

    let addr = srv.address();
    let assert_control_stream_cap = |rpc_tls: Arc<rustls::ClientConfig>| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (ep, conn) = match connect_client(
                addr,
                "127.0.0.1",
                rpc_tls,
                Duration::from_secs(5),
                QuicProfile::Control,
            )
            .await
            {
                Ok(pair) => pair,
                Err(_) => panic!("control QUIC connect should succeed"),
            };

            // Opening up to the Control profile's concurrent bidi stream cap succeeds immediately.
            let mut held = Vec::with_capacity(control_cap);
            for _ in 0..control_cap {
                let pair = tokio::time::timeout(Duration::from_secs(2), conn.open_bi())
                    .await
                    .expect("within control cap")
                    .expect("open_bi");
                held.push(pair);
            }

            // The next stream beyond Control's 64-stream cap MUST block (proving BulkData's
            // 256-stream budget was NOT selected).
            let over = tokio::time::timeout(Duration::from_millis(80), conn.open_bi()).await;
            assert!(
                over.is_err(),
                "expected 65th concurrent bidi stream to block under QuicProfile::Control"
            );

            drop(held);
            conn.close(0u32.into(), b"done");
            ep.close(0u32.into(), b"done");
        });
    };

    // 1. Verify initial bind selected QuicProfile::Control.
    assert_control_stream_cap(tls.rpc_config.clone());

    // 2. Reload server TLS and verify live reload preserves QuicProfile::Control.
    srv.reload_tls(&p.srv_cert, &p.srv_key, &p.ca_pem)?;
    assert_eq!(srv.quic_profile(), QuicProfile::Control);
    assert_control_stream_cap(tls.rpc_config);

    srv.shutdown()
}

#[test]
fn quic_bulk_rpc_transfers_maximum_size_frame() -> Result<()> {
    let p = crate::tests::mtls_pair("quic-max-frame-ca", PeerRole::Agent, PeerRole::Agent)?;
    let srv_tls = pki::tls::server_rpc_config(&p.srv_cert, &p.srv_key, &p.ca_pem, false)?;
    let cli_tls = pki::tls::client(&p.ca_pem, &p.cli_cert, &p.cli_key)?;
    let udp = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    let addr = udp.local_addr()?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let srv_ep =
            bind_server_endpoint(udp, srv_tls, Duration::from_secs(10), QuicProfile::BulkData)?;
        let srv_task = tokio::spawn({
            let srv_ep = srv_ep.clone();
            async move {
                let incoming = srv_ep.accept().await.expect("incoming QUIC conn");
                let conn = incoming.await.expect("QUIC handshake");
                let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
                let mut rbuf = BytesMut::new();
                let (hdr, body) =
                    read_quic_frame(&mut recv, &mut rbuf, Duration::from_secs(15)).await?;
                assert_eq!(body.len(), MAX_FRAME_BODY);
                assert_eq!(hdr.payload_len as usize, MAX_FRAME_BODY);
                let resp_hdr = FrameHeader {
                    qos: QosTier::P1,
                    flags: FLAG_RESPONSE | FLAG_FIN,
                    opcode: opcode::OBJECTS,
                    stream_id: hdr.stream_id,
                    payload_len: body.len() as u32,
                    credit_window: 0,
                };
                write_quic_frame_parts(
                    &mut send,
                    FrameParts {
                        header: resp_hdr,
                        head: Bytes::new(),
                        body,
                    },
                )
                .await?;
                let _ = send.finish();
                let _ = send.stopped().await;
                Ok::<_, Error>(())
            }
        });

        let (cli_ep, cli_conn) = match connect_client(
            addr,
            "127.0.0.1",
            cli_tls.rpc_config,
            Duration::from_secs(10),
            QuicProfile::BulkData,
        )
        .await
        {
            Ok(pair) => pair,
            Err(_) => panic!("bulk QUIC connect should succeed"),
        };

        // Construct a maximum-size GJRPC01 frame (16 MiB > 2 MiB stream window & 8 MiB conn window).
        let payload = Bytes::from(vec![0xABu8; MAX_FRAME_BODY]);
        let (mut send, mut recv) = cli_conn
            .open_bi()
            .await
            .map_err(|e| Error::backend_message(format!("open_bi failed: {e}")))?;
        let req_hdr = FrameHeader {
            qos: QosTier::P1,
            flags: FLAG_FIN,
            opcode: opcode::OBJECTS,
            stream_id: 1,
            payload_len: payload.len() as u32,
            credit_window: 0,
        };
        let send_task = tokio::spawn({
            let payload = payload.clone();
            async move {
                write_quic_frame_parts(
                    &mut send,
                    FrameParts {
                        header: req_hdr,
                        head: Bytes::new(),
                        body: payload,
                    },
                )
                .await?;
                let _ = send.finish();
                Ok::<_, Error>(())
            }
        });

        let mut resp_buf = BytesMut::new();
        let (resp_hdr, echoed) =
            read_quic_frame(&mut recv, &mut resp_buf, Duration::from_secs(15)).await?;
        send_task.await.unwrap()?;
        assert_eq!(resp_hdr.payload_len as usize, MAX_FRAME_BODY);
        assert_eq!(echoed.len(), MAX_FRAME_BODY);
        assert_eq!(echoed[0], 0xAB);
        assert_eq!(echoed[MAX_FRAME_BODY - 1], 0xAB);

        cli_conn.close(0u32.into(), b"done");
        cli_ep.close(0u32.into(), b"done");
        srv_ep.close(0u32.into(), b"done");
        srv_task.await.unwrap()?;
        Ok::<_, Error>(())
    })
}
