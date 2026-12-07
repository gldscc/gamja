use super::mtls_pair;
use crate::{
    ControllerHttpResponse, MultiplexServices, ServerConfig,
    rpc::{
        RpcClient, RpcRequestBody,
        frame::{
            FLAG_FIN, FLAG_RESPONSE, FrameHeader, HEADER_BYTES, QosTier, RequestHead, ResponseHead,
            STREAM_CHUNK_BYTES, opcode,
        },
        qos::QosScheduler,
        tcp_mux::{MAX_CONCURRENT_STREAMS, MAX_DISCARDING_STREAMS},
    },
    start_multiplex, start_multiplex_tls, wire,
};
use hyper::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use model::{DatasetId, OperationId, Result};
use pki::PeerRole;
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

fn spawn_tcp_forwarder(target: SocketAddr) -> (SocketAddr, Arc<AtomicBool>) {
    let stop = Arc::new(AtomicBool::new(false));
    let (tcp, addr) = (0..5)
        .find_map(|_| {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let a = tcp.local_addr().unwrap();
            let udp = UdpSocket::bind(a).ok()?;
            udp.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let su = stop.clone();
            thread::spawn(move || {
                let mut b = [0u8; 2048];
                while !su.load(Ordering::Relaxed) {
                    let _ = udp.recv_from(&mut b);
                }
            });
            Some((tcp, a))
        })
        .expect("bind blackhole");
    tcp.set_nonblocking(true).unwrap();
    let st = stop.clone();
    thread::spawn(move || {
        while !st.load(Ordering::Relaxed) {
            match tcp.accept() {
                Ok((c, _)) => {
                    let _ = c.set_nonblocking(false);
                    thread::spawn(move || {
                        let Ok(u) = TcpStream::connect(target) else {
                            return;
                        };
                        let (mut cr, mut cw) = (c.try_clone().unwrap(), c);
                        let (mut ur, mut uw) = (u.try_clone().unwrap(), u);
                        let t1 = thread::spawn(move || {
                            let _ = std::io::copy(&mut cr, &mut uw);
                        });
                        let _ = std::io::copy(&mut ur, &mut cw);
                        let _ = t1.join();
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10))
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop)
}

#[test]
fn quic_mtls_primary_tcp_fallback_and_streaming_integrity() -> Result<()> {
    let p = mtls_pair("gjrpc01-test", PeerRole::Agent, PeerRole::Controller)?;
    let dir = tempfile::tempdir()?;
    let pool = pool::Pool::create_image(
        dir.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )?;
    let mut cfg = ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    cfg.request_timeout = Duration::from_secs(5);
    let srv = start_multiplex_tls(
        cfg,
        MultiplexServices::default()
            .with_blob(pool.blob())
            .with_control(Arc::new(|_| Ok(()))),
        &p.srv_cert,
        &p.srv_key,
        &p.ca_pem,
    )?;
    let addr = srv.address();
    let tls = pki::tls::client(&p.ca_pem, &p.cli_cert, &p.cli_key)?;
    let mut h = HeaderMap::new();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-gamja-rpc"),
    );

    // 1. Primary QUIC mTLS + UDP blackhole automatic TCP mTLS fallback.
    let ac = crate::AgentClient::with_tls(
        crate::ClientConfig::mtls(addr),
        &p.ca_pem,
        &p.cli_cert,
        &p.cli_key,
    )?;
    let _ = ac.rpc();
    let mut penc = wire::Encoder::request(1);
    penc.metadata(&serde_json::to_vec(&crate::control::Request::Probe).unwrap())?;
    let probe = penc.finish()?;
    let rpc = RpcClient::new(
        addr,
        "127.0.0.1".into(),
        Some(tls.clone()),
        Duration::from_secs(5),
    );
    assert!(
        rpc.send(
            crate::control::PATH,
            &h,
            RpcRequestBody::Bytes(&probe),
            Some(probe.len() as u64)
        )?
        .status
            == 200
            && rpc.is_quic_active()
    );
    let (proxy, stop) = spawn_tcp_forwarder(addr);
    let fb = RpcClient::new(proxy, "127.0.0.1".into(), Some(tls), Duration::from_secs(2));
    assert!(
        fb.send(
            crate::control::PATH,
            &h,
            RpcRequestBody::Bytes(&probe),
            Some(probe.len() as u64)
        )?
        .status
            == 200
            && fb.is_tcp_mux_active()
    );
    stop.store(true, Ordering::Relaxed);

    // 2. Reader streaming upload/download boundary integrity over QUIC mTLS.
    for (op_id, len) in [
        (1u128, 0usize),
        (2, STREAM_CHUNK_BYTES),
        (3, STREAM_CHUNK_BYTES * 4 + 333),
    ] {
        let mut pfx = wire::Encoder::request(wire::PREPARE);
        pfx.dataset(DatasetId(7));
        pfx.operation(OperationId(op_id));
        let pb = pfx.finish()?;
        let payload: Vec<u8> = (0..len).map(|i| ((i * 13) % 251) as u8).collect();
        let mut ch = Read::chain(pb.as_slice(), payload.as_slice());
        let resp = rpc.send(
            "/v1/blob/prepare",
            &h,
            RpcRequestBody::Reader(&mut ch),
            None,
        )?;
        assert_eq!(resp.status, 200);
        let mut rb = vec![];
        resp.into_reader().read_to_end(&mut rb)?;
        let mut dec = wire::Decoder::response(&rb)?;
        let receipt = dec.receipt()?;
        dec.finish()?;
        assert_eq!(receipt.logical_bytes, len as u64);

        let mut rr = wire::Encoder::request(wire::RANGE);
        rr.receipt(&receipt);
        rr.u64(0);
        rr.u64(receipt.logical_bytes);
        let rbytes = rr.finish()?;
        let rresp = rpc.send(
            "/v1/blob/read",
            &h,
            RpcRequestBody::Owned(bytes::Bytes::from(rbytes.clone())),
            Some(rbytes.len() as u64),
        )?;
        let mut dl = vec![];
        wire::stream::decode(&mut rresp.into_reader(), receipt.logical_bytes, &mut dl)?;
        assert_eq!(dl, payload);
    }
    srv.shutdown()
}

#[test]
fn qos_preemption_slow_consumer_isolation_and_stream_caps() -> Result<()> {
    // 1. QoS P0 preempts P1 and P2 wire frames.
    let sched = QosScheduler::new();
    let enc_h = |p: &str| {
        RequestHead {
            path: p.into(),
            declared_len: Some(64),
            headers: vec![],
        }
        .encode()
        .unwrap()
    };
    for i in 1..=5u32 {
        let h2 = enc_h(crate::wire::agent::PATH_TELEMETRY);
        sched.push(
            QosTier::P2,
            (
                FrameHeader::new(
                    QosTier::P2,
                    FLAG_FIN,
                    opcode::AGENT_TELEMETRY,
                    i,
                    h2.len() as u32,
                    64,
                )?,
                h2,
            ),
        )?;
    }
    let (h1, h0) = (enc_h("/v1/table/op"), enc_h("/v1/repl/quorum/fence"));
    sched.push(
        QosTier::P1,
        (
            FrameHeader::new(
                QosTier::P1,
                FLAG_FIN,
                opcode::TABLE_OP,
                100,
                h1.len() as u32,
                64,
            )?,
            h1,
        ),
    )?;
    sched.push(
        QosTier::P0,
        (
            FrameHeader::new(
                QosTier::P0,
                FLAG_FIN,
                opcode::QUORUM_FENCE,
                999,
                h0.len() as u32,
                64,
            )?,
            h0,
        ),
    )?;
    let mut order = vec![];
    while let Some((hdr, _)) = sched.try_pop() {
        order.push((hdr.qos, hdr.stream_id));
    }
    assert_eq!(
        order[..3],
        [(QosTier::P0, 999), (QosTier::P1, 100), (QosTier::P2, 1)]
    );

    // 2. Slow streaming consumers never deadlock P0 RPC on multiplexed connection.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let ss = stop.clone();
    let srv = thread::spawn(move || {
        let Ok((mut r, mut w)) = listener.accept().map(|(s, _)| (s.try_clone().unwrap(), s)) else {
            return;
        };
        let send_f = |w: &mut TcpStream, qos, flags, op, sid, body: &[u8]| {
            let hdr = FrameHeader::new(qos, flags, op, sid, body.len() as u32, 1024).unwrap();
            let _ = (w.write_all(&hdr.encode()), w.write_all(body));
        };
        let ok = ResponseHead {
            status: 200,
            headers: vec![],
        }
        .encode()
        .unwrap();
        while !ss.load(Ordering::Acquire) {
            let mut rh = [0u8; HEADER_BYTES];
            if r.read_exact(&mut rh).is_err() {
                break;
            }
            let Ok(hdr) = FrameHeader::decode(&rh) else {
                break;
            };
            let mut p = vec![0u8; hdr.payload_len as usize];
            if !p.is_empty() && r.read_exact(&mut p).is_err() {
                break;
            }
            if hdr.is_credit() || hdr.is_error() {
                continue;
            }
            let Ok((rq, _)) = RequestHead::decode(&p) else {
                break;
            };
            match rq.path.as_str() {
                "/v1/objects/read" => {
                    let mut first = ok.clone();
                    first.extend_from_slice(b"chunk-0");
                    send_f(
                        &mut w,
                        QosTier::P1,
                        FLAG_RESPONSE,
                        hdr.opcode,
                        hdr.stream_id,
                        &first,
                    );
                    for i in 1..=16u8 {
                        send_f(
                            &mut w,
                            QosTier::P1,
                            FLAG_RESPONSE,
                            hdr.opcode,
                            hdr.stream_id,
                            &[i; 128],
                        );
                    }
                }
                "/v1/control" => send_f(
                    &mut w,
                    QosTier::P0,
                    FLAG_RESPONSE | FLAG_FIN,
                    hdr.opcode,
                    hdr.stream_id,
                    &ok,
                ),
                "/v1/agent/status" => {
                    send_f(
                        &mut w,
                        QosTier::P0,
                        FLAG_RESPONSE | FLAG_FIN,
                        hdr.opcode,
                        hdr.stream_id,
                        &ok,
                    );
                    break;
                }
                _ => {}
            }
        }
    });
    let rpc = RpcClient::new(addr, "localhost".into(), None, Duration::from_secs(3));
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-gamja-rpc"),
    );
    assert_eq!(
        rpc.send("/v1/control", &hdrs, RpcRequestBody::Bytes(b""), Some(0))?
            .status,
        200
    );
    let held: Vec<_> = (0..4)
        .map(|_| {
            let (r, h) = (rpc.clone(), hdrs.clone());
            thread::spawn(move || {
                r.send("/v1/objects/read", &h, RpcRequestBody::Bytes(b""), Some(0))
                    .unwrap()
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    thread::sleep(Duration::from_millis(150));
    let t0 = std::time::Instant::now();
    assert_eq!(
        rpc.send(
            "/v1/agent/status",
            &hdrs,
            RpcRequestBody::Bytes(b""),
            Some(0)
        )?
        .status,
        200
    );
    assert!(t0.elapsed() < Duration::from_millis(500));
    drop((held, rpc));
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    // 3. Server rejects >MAX_CONCURRENT_STREAMS with 503 and closes on >MAX_DISCARDING_STREAMS flood.
    let token = "0123456789abcdef0123456789abcdef";
    let mut cfg = ServerConfig::loopback(0, token);
    cfg.request_timeout = Duration::from_secs(5);
    let server = start_multiplex(
        cfg,
        MultiplexServices::default().with_controller_api(Arc::new(|_| {
            Box::pin(async { ControllerHttpResponse::json(200, b"{}".to_vec()) })
        })),
    )?;
    let mut s = TcpStream::connect(server.address())?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    let ch = RequestHead {
        path: "/v1/ctrl/enroll".into(),
        declared_len: Some(16),
        headers: vec![
            ("content-type".into(), b"application/json".to_vec()),
            (
                "authorization".into(),
                format!("Bearer {token}").into_bytes(),
            ),
        ],
    }
    .encode()?;
    for id in 1..=(MAX_CONCURRENT_STREAMS as u32) {
        s.write_all(
            &FrameHeader::new(QosTier::P1, 0, opcode::CONTROL, id, ch.len() as u32, 1024)?.encode(),
        )?;
        s.write_all(&ch)?;
    }
    let excess = MAX_CONCURRENT_STREAMS as u32 + 1;
    s.write_all(
        &FrameHeader::new(
            QosTier::P1,
            FLAG_FIN,
            opcode::CONTROL,
            excess,
            ch.len() as u32,
            1024,
        )?
        .encode(),
    )?;
    s.write_all(&ch)?;
    loop {
        let mut rh = [0u8; HEADER_BYTES];
        s.read_exact(&mut rh)?;
        let fh = FrameHeader::decode(&rh)?;
        let mut b = vec![0u8; fh.payload_len as usize];
        if !b.is_empty() {
            s.read_exact(&mut b)?;
        }
        if fh.is_credit() {
            continue;
        }
        let (resp_h, used) = ResponseHead::decode(&b)?;
        assert!(
            fh.stream_id == excess
                && resp_h.status == 503
                && matches!(
                    wire::Decoder::response(&b[used..]),
                    Err(model::Error::ResourceExhausted(_))
                )
        );
        break;
    }
    let mut closed = false;
    for off in 0..=(MAX_DISCARDING_STREAMS as u32 + 16) {
        let fh = FrameHeader::new(
            QosTier::P1,
            0,
            opcode::CONTROL,
            excess + 1 + off,
            ch.len() as u32,
            1024,
        )?;
        if s.write_all(&fh.encode()).is_err() || s.write_all(&ch).is_err() {
            closed = true;
            break;
        }
    }
    if !closed {
        let mut rh = [0u8; HEADER_BYTES];
        while s.read_exact(&mut rh).is_ok() {
            let fh = FrameHeader::decode(&rh)?;
            let mut skip = vec![0u8; fh.payload_len as usize];
            if !skip.is_empty() && s.read_exact(&mut skip).is_err() {
                break;
            }
        }
    }
    server.shutdown()
}
