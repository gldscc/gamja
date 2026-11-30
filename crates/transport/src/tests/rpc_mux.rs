use crate::{
    AgentClient, CaAuthority, ClientConfig, LeafCertSpec, MultiplexServices, PeerRole,
    ServerConfig, generate_keypair_and_pop,
    rpc::frame::{FLAG_FIN, FrameHeader, HEADER_BYTES, QosTier, RequestHead, opcode},
    rpc::qos::QosScheduler,
    start_multiplex_tls, unix_now_secs,
};
use contracts::agent::{
    AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome, DeviceOpRequest,
    DiskGcStats, ElasticMemoryStats, NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest,
    PromoteTermReply, PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply,
    StepDownRequest, StoreActivity,
};
use contracts::replication::{AuthorityTerm, ReplicaId, ReplicaRole, ReplicationStatus};
use model::Result;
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

struct MockAgent;

impl AgentAdmin for MockAgent {
    fn status(&self) -> Result<AgentStatus> {
        Ok(AgentStatus {
            replica_id: ReplicaId([1; 16]),
            pool_id: "pool-1".to_owned(),
            node_id: "quic-agent-1".to_owned(),
            rack: "rack-a".to_owned(),
            node_state: NodeState::Active,
            role: ReplicaRole::Primary,
            group_id: None,
            last_term: AuthorityTerm(1),
            last_order: 0,
            committed_order: 0,
            applied_order: 0,
            generation: 1,
            uptime_secs: 7,
            version: "0.1.0".to_owned(),
            disk: DiskGcStats::default(),
            memory: ElasticMemoryStats::default(),
            replication: None,
            activity: StoreActivity::default(),
            rpc_addr: "127.0.0.1:7000".to_owned(),
            metrics_addr: None,
            in_flight_maintenance: Vec::new(),
        })
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        unreachable!()
    }
    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        Ok(None)
    }
    fn trigger_online_gc(&self, _: OnlineGcRequest) -> Result<OnlineGcReport> {
        unreachable!()
    }
    fn trigger_reconcile(&self) -> Result<contracts::replication::ReconcileReport> {
        unreachable!()
    }
    fn set_node_state(&self, _: NodeStateRequest) -> Result<NodeState> {
        unreachable!()
    }
    fn planned_step_down(&self, _: StepDownRequest) -> Result<StepDownReply> {
        unreachable!()
    }
    fn promote_term(&self, _: PromoteTermRequest) -> Result<PromoteTermReply> {
        unreachable!()
    }
    fn seal_segment(&self, _: SealSegmentRequest) -> Result<SealSegmentReport> {
        unreachable!()
    }
    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        unreachable!()
    }
    fn device_op(&self, _: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        unreachable!()
    }
}

fn spawn_tcp_forwarder(
    target: SocketAddr,
    with_udp_blackhole: bool,
) -> (SocketAddr, Arc<AtomicBool>) {
    let stop = Arc::new(AtomicBool::new(false));
    let (tcp, addr, _udp_guard) = if with_udp_blackhole {
        let mut bound = None;
        for _ in 0..5 {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let addr = tcp.local_addr().unwrap();
            if let Ok(udp) = UdpSocket::bind(addr) {
                udp.set_read_timeout(Some(Duration::from_millis(50)))
                    .unwrap();
                let stop_u = stop.clone();
                thread::spawn(move || {
                    let mut buf = [0u8; 2048];
                    while !stop_u.load(Ordering::Relaxed) {
                        let _ = udp.recv_from(&mut buf);
                    }
                });
                bound = Some((tcp, addr));
                break;
            }
        }
        let (tcp, addr) = bound.expect("bind TCP+UDP blackhole proxy");
        (tcp, addr, ())
    } else {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = tcp.local_addr().unwrap();
        (tcp, addr, ())
    };

    tcp.set_nonblocking(true).unwrap();
    let stop_t = stop.clone();
    thread::spawn(move || {
        while !stop_t.load(Ordering::Relaxed) {
            match tcp.accept() {
                Ok((client, _)) => {
                    let _ = client.set_nonblocking(false);
                    thread::spawn(move || {
                        let Ok(upstream) = TcpStream::connect(target) else {
                            return;
                        };
                        let _ = client.set_nodelay(true);
                        let _ = upstream.set_nodelay(true);
                        let (mut c_r, mut c_w) = (client.try_clone().unwrap(), client);
                        let (mut u_r, mut u_w) = (upstream.try_clone().unwrap(), upstream);
                        let t1 = thread::spawn(move || {
                            let mut buf = [0u8; 8192];
                            while let Ok(n) = c_r.read(&mut buf) {
                                if n == 0 || u_w.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        });
                        let mut buf = [0u8; 8192];
                        while let Ok(n) = u_r.read(&mut buf) {
                            if n == 0 || c_w.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        let _ = t1.join();
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop)
}

#[test]
fn quic_mtls_primary_and_automatic_tcp_mtls_fallback() -> Result<()> {
    let now = unix_now_secs();
    let (ca_mat, ca) = CaAuthority::generate("gjrpc01-test-cluster", now)?;
    let srv_kp = generate_keypair_and_pop(|_| Vec::new())?;
    let dns_localhost = vec!["localhost".to_owned()];
    let ip_loopback = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let srv_cert = ca.sign_leaf(&LeafCertSpec {
        serial: 1,
        role: PeerRole::Agent,
        node_id: "agent-1",
        pubkey_sec1: &srv_kp.pubkey_sec1,
        dns_names: &dns_localhost,
        ip_addrs: &ip_loopback,
        ttl_secs: 3600,
        now_unix_secs: now,
    })?;
    let cli_kp = generate_keypair_and_pop(|_| Vec::new())?;
    let cli_cert = ca.sign_leaf(&LeafCertSpec {
        serial: 2,
        role: PeerRole::Controller,
        node_id: "ctrl-1",
        pubkey_sec1: &cli_kp.pubkey_sec1,
        dns_names: &[],
        ip_addrs: &[],
        ttl_secs: 3600,
        now_unix_secs: now,
    })?;

    let server = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        MultiplexServices::default().with_agent_admin(Arc::new(MockAgent)),
        srv_cert.cert_pem.as_bytes(),
        srv_kp.key_pem.as_bytes(),
        ca_mat.cert_pem.as_bytes(),
    )?;
    let addr = server.address();

    // 1. Primary path uses QUIC TLS 1.3 mTLS directly on :7000.
    let quic_client = AgentClient::with_tls(
        ClientConfig::mtls(addr),
        ca_mat.cert_pem.as_bytes(),
        cli_cert.cert_pem.as_bytes(),
        cli_kp.key_pem.as_bytes(),
    )?;
    assert_eq!(quic_client.status()?.node_id, "quic-agent-1");
    assert!(
        quic_client.rpc().is_quic_active(),
        "expected primary RPC connection to use QUIC TLS 1.3"
    );

    // 2. UDP Port Unreachable -> automatic TCP mTLS fallback.
    let (proxy_unreachable, stop_a) = spawn_tcp_forwarder(addr, false);
    let mut cfg_a = ClientConfig::mtls(proxy_unreachable);
    cfg_a.timeout = Duration::from_secs(2);
    let fallback_unreachable = AgentClient::with_tls(
        cfg_a,
        ca_mat.cert_pem.as_bytes(),
        cli_cert.cert_pem.as_bytes(),
        cli_kp.key_pem.as_bytes(),
    )?;
    assert_eq!(fallback_unreachable.status()?.node_id, "quic-agent-1");
    assert!(
        fallback_unreachable.rpc().is_tcp_mux_active(),
        "expected automatic TCP mTLS fallback when QUIC UDP port is unreachable"
    );
    stop_a.store(true, Ordering::Relaxed);

    // 3. UDP Firewall Blackhole (packet drop timeout) -> automatic TCP mTLS fallback.
    let (proxy_blackhole, stop_b) = spawn_tcp_forwarder(addr, true);
    let mut cfg_b = ClientConfig::mtls(proxy_blackhole);
    cfg_b.timeout = Duration::from_secs(2);
    let fallback_blackhole = AgentClient::with_tls(
        cfg_b,
        ca_mat.cert_pem.as_bytes(),
        cli_cert.cert_pem.as_bytes(),
        cli_kp.key_pem.as_bytes(),
    )?;
    assert_eq!(fallback_blackhole.status()?.node_id, "quic-agent-1");
    assert!(
        fallback_blackhole.rpc().is_tcp_mux_active(),
        "expected automatic TCP mTLS fallback when QUIC UDP packets are dropped"
    );
    stop_b.store(true, Ordering::Relaxed);

    server.shutdown()?;
    Ok(())
}

#[test]
fn gjrpc01_qos_p0_preempts_p2_and_p1_wire_frames() -> Result<()> {
    let sched = QosScheduler::new();
    let head_p2 = RequestHead {
        path: "/v1/repl/shard/put".to_owned(),
        declared_len: Some(64),
        headers: Vec::new(),
    }
    .encode()?;
    let head_p1 = RequestHead {
        path: "/v1/table/op".to_owned(),
        declared_len: Some(64),
        headers: Vec::new(),
    }
    .encode()?;
    let head_p0 = RequestHead {
        path: "/v1/repl/quorum/fence".to_owned(),
        declared_len: Some(16),
        headers: Vec::new(),
    }
    .encode()?;

    for i in 1..=5u32 {
        sched.push(
            QosTier::P2,
            (
                FrameHeader::new(
                    QosTier::P2,
                    FLAG_FIN,
                    opcode::SHARD_PUT,
                    i,
                    head_p2.len() as u32,
                    64,
                )?,
                head_p2.clone(),
            ),
        )?;
    }
    sched.push(
        QosTier::P1,
        (
            FrameHeader::new(
                QosTier::P1,
                FLAG_FIN,
                opcode::TABLE_OP,
                100,
                head_p1.len() as u32,
                64,
            )?,
            head_p1,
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
                head_p0.len() as u32,
                64,
            )?,
            head_p0,
        ),
    )?;

    let mut wire = Vec::new();
    while let Some((hdr, body)) = sched.try_pop() {
        let mut frame = hdr.encode().to_vec();
        frame.extend_from_slice(&body);
        wire.push(frame);
    }
    assert_eq!(wire.len(), 7);
    let first_hdr = FrameHeader::decode(&wire[0][..HEADER_BYTES].try_into().unwrap())?;
    let second_hdr = FrameHeader::decode(&wire[1][..HEADER_BYTES].try_into().unwrap())?;
    let third_hdr = FrameHeader::decode(&wire[2][..HEADER_BYTES].try_into().unwrap())?;
    assert_eq!((first_hdr.qos, first_hdr.stream_id), (QosTier::P0, 999));
    assert_eq!((second_hdr.qos, second_hdr.stream_id), (QosTier::P1, 100));
    assert_eq!((third_hdr.qos, third_hdr.stream_id), (QosTier::P2, 1));
    Ok(())
}

#[test]
fn four_slow_streaming_consumers_do_not_deadlock_rpc_runtime_p0_rpc() -> Result<()> {
    use crate::rpc::{
        RpcClient, RpcRequestBody,
        frame::{FLAG_RESPONSE, ResponseHead},
    };
    use hyper::header::{CONTENT_TYPE, HeaderMap, HeaderValue};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = stop.clone();

    let srv = thread::spawn(move || {
        let Ok((mut srv_r, _)) = listener.accept() else {
            return;
        };
        let _ = srv_r.set_nodelay(true);
        let mut srv_w = srv_r.try_clone().unwrap();
        let (frame_tx, frame_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let writer_thread = thread::spawn(move || {
            while let Ok(bytes) = frame_rx.recv() {
                if srv_w.write_all(&bytes).is_err() {
                    break;
                }
            }
        });

        while !stop_srv.load(Ordering::Acquire) {
            let mut raw_hdr = [0u8; HEADER_BYTES];
            if srv_r.read_exact(&mut raw_hdr).is_err() {
                break;
            }
            let Ok(hdr) = FrameHeader::decode(&raw_hdr) else {
                break;
            };
            let mut payload = vec![0u8; hdr.payload_len as usize];
            if !payload.is_empty() && srv_r.read_exact(&mut payload).is_err() {
                break;
            }
            if hdr.is_credit() {
                continue;
            }
            let Ok((req_head, _)) = RequestHead::decode(&payload) else {
                break;
            };
            if req_head.path == "/v1/objects/read" {
                let resp_head = ResponseHead {
                    status: 200,
                    headers: Vec::new(),
                }
                .encode()
                .unwrap();
                let mut first = resp_head;
                first.extend_from_slice(b"chunk-0");
                let first_hdr = FrameHeader::new(
                    QosTier::P1,
                    FLAG_RESPONSE,
                    hdr.opcode,
                    hdr.stream_id,
                    first.len() as u32,
                    1024,
                )
                .unwrap();
                let mut msg = first_hdr.encode().to_vec();
                msg.extend_from_slice(&first);
                let _ = frame_tx.send(msg);

                // Push 16 additional chunks (exceeding channel(4) + client resp_tx(8)) without FIN.
                for i in 1..=16u8 {
                    let chunk = vec![i; 128];
                    let chunk_hdr = FrameHeader::new(
                        QosTier::P1,
                        FLAG_RESPONSE,
                        hdr.opcode,
                        hdr.stream_id,
                        chunk.len() as u32,
                        1024,
                    )
                    .unwrap();
                    let mut msg = chunk_hdr.encode().to_vec();
                    msg.extend_from_slice(&chunk);
                    let _ = frame_tx.send(msg);
                }
            } else if req_head.path == "/v1/control" {
                let resp_head = ResponseHead {
                    status: 200,
                    headers: Vec::new(),
                }
                .encode()
                .unwrap();
                let p0_hdr = FrameHeader::new(
                    QosTier::P0,
                    FLAG_RESPONSE | FLAG_FIN,
                    hdr.opcode,
                    hdr.stream_id,
                    resp_head.len() as u32,
                    1024,
                )
                .unwrap();
                let mut msg = p0_hdr.encode().to_vec();
                msg.extend_from_slice(&resp_head);
                let _ = frame_tx.send(msg);
            } else if req_head.path == "/v1/agent/status" {
                let resp_head = ResponseHead {
                    status: 200,
                    headers: Vec::new(),
                }
                .encode()
                .unwrap();
                let p0_hdr = FrameHeader::new(
                    QosTier::P0,
                    FLAG_RESPONSE | FLAG_FIN,
                    hdr.opcode,
                    hdr.stream_id,
                    resp_head.len() as u32,
                    1024,
                )
                .unwrap();
                let mut msg = p0_hdr.encode().to_vec();
                msg.extend_from_slice(&resp_head);
                let _ = frame_tx.send(msg);
                break;
            }
        }
        drop(frame_tx);
        let _ = writer_thread.join();
    });

    let rpc = RpcClient::new(addr, "localhost".to_owned(), None, Duration::from_secs(3));
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-gamja-rpc"),
    );

    // Warm up the persistent multiplexed connection so all 4 slow streams + P0 share one socket.
    let warmup = rpc.send("/v1/control", &headers, RpcRequestBody::Bytes(b""), Some(0))?;
    assert_eq!(warmup.status, 200);

    // Open 4 concurrent streaming responses on RPC_RUNTIME and intentionally never read them.
    let mut slow_handles = Vec::new();
    for _ in 0..4 {
        let rpc_c = rpc.clone();
        let headers_c = headers.clone();
        slow_handles.push(thread::spawn(move || {
            rpc_c
                .send(
                    "/v1/objects/read",
                    &headers_c,
                    RpcRequestBody::Bytes(b""),
                    Some(0),
                )
                .unwrap()
        }));
    }
    let held_responses: Vec<_> = slow_handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();

    // Give the mock server & reader loop > READER_BACKPRESSURE_TIMEOUT to saturate & isolate all 4 streams.
    thread::sleep(Duration::from_millis(200));

    let started = std::time::Instant::now();
    let p0_resp = rpc.send(
        "/v1/agent/status",
        &headers,
        RpcRequestBody::Bytes(b""),
        Some(0),
    )?;
    assert_eq!(p0_resp.status, 200);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "P0 RPC on 2-thread RPC_RUNTIME must not block behind 4 slow streaming consumers"
    );

    drop(held_responses);
    stop.store(true, Ordering::Release);
    drop(rpc);
    let _ = srv.join();
    Ok(())
}

#[test]
fn server_rejects_excess_concurrent_streams_and_bounds_discarding_streams() -> Result<()> {
    use crate::{
        ControllerHttpResponse,
        rpc::{
            frame::ResponseHead,
            tcp_mux::{MAX_CONCURRENT_STREAMS, MAX_DISCARDING_STREAMS},
        },
        start_multiplex, wire,
    };

    let token = "0123456789abcdef0123456789abcdef";
    let mut cfg = ServerConfig::loopback(0, token);
    cfg.request_timeout = Duration::from_secs(5);
    let server = start_multiplex(
        cfg,
        MultiplexServices::default()
            .with_agent_admin(Arc::new(MockAgent))
            .with_controller_api(Arc::new(|_| {
                Box::pin(async { ControllerHttpResponse::json(200, b"{}".to_vec()) })
            })),
    )?;

    let mut stream = TcpStream::connect(server.address())?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;

    let ctrl_head = RequestHead {
        path: "/v1/ctrl/enroll".to_owned(),
        declared_len: Some(16),
        headers: vec![
            ("content-type".to_owned(), b"application/json".to_vec()),
            (
                "authorization".to_owned(),
                format!("Bearer {token}").into_bytes(),
            ),
        ],
    }
    .encode()?;

    // 1. Open MAX_CONCURRENT_STREAMS (1024) non-FIN streams awaiting request body.
    for id in 1..=(MAX_CONCURRENT_STREAMS as u32) {
        let hdr = FrameHeader::new(
            QosTier::P1,
            0,
            opcode::CONTROL,
            id,
            ctrl_head.len() as u32,
            1024,
        )?;
        stream.write_all(&hdr.encode())?;
        stream.write_all(&ctrl_head)?;
    }

    // 2. The 1025th stream must be rejected immediately with ResourceExhausted (503).
    let excess_id = MAX_CONCURRENT_STREAMS as u32 + 1;
    let excess_hdr = FrameHeader::new(
        QosTier::P1,
        FLAG_FIN,
        opcode::CONTROL,
        excess_id,
        ctrl_head.len() as u32,
        1024,
    )?;
    stream.write_all(&excess_hdr.encode())?;
    stream.write_all(&ctrl_head)?;
    stream.flush()?;

    loop {
        let mut raw_hdr = [0u8; HEADER_BYTES];
        stream.read_exact(&mut raw_hdr)?;
        let resp_hdr = FrameHeader::decode(&raw_hdr)?;
        let mut body = vec![0u8; resp_hdr.payload_len as usize];
        if !body.is_empty() {
            stream.read_exact(&mut body)?;
        }
        if resp_hdr.is_credit() {
            continue;
        }
        assert_eq!(resp_hdr.stream_id, excess_id);
        let (resp_head, consumed) = ResponseHead::decode(&body)?;
        assert_eq!(resp_head.status, 503);
        assert!(matches!(
            wire::Decoder::response(&body[consumed..]),
            Err(model::Error::ResourceExhausted(_))
        ));
        break;
    }

    // 3. Flooding > MAX_DISCARDING_STREAMS non-FIN rejected streams terminates the connection cleanly.
    let mut connection_closed = false;
    for offset in 0..=(MAX_DISCARDING_STREAMS as u32 + 16) {
        let id = excess_id + 1 + offset;
        let hdr = FrameHeader::new(
            QosTier::P1,
            0,
            opcode::CONTROL,
            id,
            ctrl_head.len() as u32,
            1024,
        )?;
        if stream.write_all(&hdr.encode()).is_err() || stream.write_all(&ctrl_head).is_err() {
            connection_closed = true;
            break;
        }
    }
    if !connection_closed {
        let mut buf = [0u8; HEADER_BYTES];
        loop {
            match stream.read_exact(&mut buf) {
                Ok(()) => {
                    let hdr = FrameHeader::decode(&buf)?;
                    let mut skip = vec![0u8; hdr.payload_len as usize];
                    if !skip.is_empty() && stream.read_exact(&mut skip).is_err() {
                        connection_closed = true;
                        break;
                    }
                }
                Err(_) => {
                    connection_closed = true;
                    break;
                }
            }
        }
    }
    assert!(
        connection_closed,
        "server must terminate connection once Discarding entries exceed MAX_DISCARDING_STREAMS"
    );

    server.shutdown()?;
    Ok(())
}

#[test]
fn quic_mtls_streaming_upload_and_owned_body_boundary_integrity() -> Result<()> {
    use crate::{
        rpc::{RpcClient, RpcRequestBody, frame::STREAM_CHUNK_BYTES},
        wire,
    };
    use hyper::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
    use model::{DatasetId, OperationId};

    let now = unix_now_secs();
    let (ca_mat, ca) = CaAuthority::generate("gjrpc01-stream-test-cluster", now)?;
    let srv_kp = generate_keypair_and_pop(|_| Vec::new())?;
    let dns_localhost = vec!["localhost".to_owned()];
    let ip_loopback = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let srv_cert = ca.sign_leaf(&LeafCertSpec {
        serial: 1,
        role: PeerRole::Agent,
        node_id: "agent-stream-1",
        pubkey_sec1: &srv_kp.pubkey_sec1,
        dns_names: &dns_localhost,
        ip_addrs: &ip_loopback,
        ttl_secs: 3600,
        now_unix_secs: now,
    })?;
    let cli_kp = generate_keypair_and_pop(|_| Vec::new())?;
    let cli_cert = ca.sign_leaf(&LeafCertSpec {
        serial: 2,
        role: PeerRole::Controller,
        node_id: "ctrl-stream-1",
        pubkey_sec1: &cli_kp.pubkey_sec1,
        dns_names: &[],
        ip_addrs: &[],
        ttl_secs: 3600,
        now_unix_secs: now,
    })?;

    let parent = tempfile::tempdir()?;
    let pool = pool::Pool::create_image(
        parent.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )?;
    let backend = pool.blob();

    let mut srv_cfg = ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    srv_cfg.request_timeout = Duration::from_secs(5);
    let server = start_multiplex_tls(
        srv_cfg,
        MultiplexServices::default()
            .with_agent_admin(Arc::new(MockAgent))
            .with_blob(backend),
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

    // 1. Owned(Bytes) over QUIC mTLS (single-frame dispatch via work::message_class).
    let status_req = wire::Encoder::request(wire::agent::CMD_STATUS).finish()?;
    let owned_resp = rpc.send(
        "/v1/agent/status",
        &headers,
        RpcRequestBody::Owned(bytes::Bytes::from(status_req.clone())),
        Some(status_req.len() as u64),
    )?;
    assert_eq!(owned_resp.status, 200);
    assert!(rpc.is_quic_active());

    // 2. Streaming uploads & downloads over QUIC: 0-byte, exact 64 KiB, and >256 KiB multi-chunk.
    for (op_id, len) in [
        (1u128, 0usize),
        (2, STREAM_CHUNK_BYTES),
        (3, STREAM_CHUNK_BYTES * 4 + 333),
    ] {
        let mut prefix = wire::Encoder::request(wire::PREPARE);
        prefix.dataset(DatasetId(7));
        prefix.operation(OperationId(op_id));
        let prefix_bytes = prefix.finish()?;
        let payload: Vec<u8> = (0..len).map(|i| ((i * 13) % 251) as u8).collect();
        let mut chained = std::io::Read::chain(prefix_bytes.as_slice(), payload.as_slice());

        let prep_resp = rpc.send(
            "/v1/blob/prepare",
            &headers,
            RpcRequestBody::Reader(&mut chained),
            None,
        )?;
        assert_eq!(prep_resp.status, 200);
        let mut resp_bytes = Vec::new();
        prep_resp.into_reader().read_to_end(&mut resp_bytes)?;
        let mut dec = wire::Decoder::response(&resp_bytes)?;
        let receipt = dec.receipt()?;
        dec.finish()?;
        assert_eq!(receipt.logical_bytes, len as u64);

        let mut range_req = wire::Encoder::request(wire::RANGE);
        range_req.receipt(&receipt);
        range_req.u64(0);
        range_req.u64(receipt.logical_bytes);
        let range_bytes = range_req.finish()?;
        let read_resp = rpc.send(
            "/v1/blob/read",
            &headers,
            RpcRequestBody::Owned(bytes::Bytes::from(range_bytes.clone())),
            Some(range_bytes.len() as u64),
        )?;
        assert_eq!(read_resp.status, 200);
        let mut downloaded = Vec::new();
        wire::stream::decode(
            &mut read_resp.into_reader(),
            receipt.logical_bytes,
            &mut downloaded,
        )?;
        assert_eq!(downloaded, payload);
    }

    server.shutdown()?;
    Ok(())
}
