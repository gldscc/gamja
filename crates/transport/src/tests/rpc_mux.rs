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
