use contracts::{
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, DiskGcStats, ElasticMemoryStats, IoTelemetryCounters, NodeState,
        NodeStateRequest, OnlineGcReport, OnlineGcRequest, PromoteTermReply, PromoteTermRequest,
        SealSegmentReport, SealSegmentRequest, StepDownReply, StepDownRequest, StoreActivity,
    },
    replication::{
        AuthorityTerm, ReconcileReport, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicationStatus,
    },
};
use gamja_controller::{
    ControllerNode,
    config::{
        ClusterInitOutput, ControllerConfig, ControllerPeerConfig, DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        DEFAULT_ELECTION_TIMEOUT_MIN_MS, DEFAULT_HEARTBEAT_INTERVAL_MS,
        DEFAULT_STATE_CAPACITY_BYTES, init_cluster,
    },
};
use model::Result;
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

pub fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind ephemeral loopback port")
        .local_addr()
        .expect("ephemeral local addr")
        .port()
}

pub fn replica_id(n: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaId(b)
}

pub fn group_id(n: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaGroupId(b)
}

pub fn build_single_node_cluster(
    root: &Path,
    cluster_id: &str,
) -> Result<(ControllerConfig, ClusterInitOutput)> {
    let port = free_port();
    let metrics_port = free_port();
    let cfg = ControllerConfig {
        cluster_id: cluster_id.to_owned(),
        group_id: group_id(1),
        replica_id: replica_id(1),
        node_id: "ctrl-1".to_owned(),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        advertise_addr: format!("https://127.0.0.1:{port}"),
        metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, metrics_port))),
        state_dir: root.join("ctrl-1"),
        peers: Vec::new(),
        cert_dns_names: vec!["localhost".to_owned(), "ctrl-1.gamja.local".to_owned()],
        cert_ip_addrs: vec!["127.0.0.1".to_owned()],
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: gamja_controller::config::DEFAULT_FAILOVER_GRACE_MS,
        failover_check_interval_ms: gamja_controller::config::DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
    };
    let init = init_cluster(std::slice::from_ref(&cfg))?;
    Ok((cfg, init))
}

pub fn build_three_node_cluster(
    root: &Path,
    cluster_id: &str,
) -> Result<(Vec<ControllerConfig>, ClusterInitOutput)> {
    let ports = [free_port(), free_port(), free_port()];
    let mports = [free_port(), free_port(), free_port()];
    let ids = [replica_id(1), replica_id(2), replica_id(3)];
    let names = ["ctrl-1", "ctrl-2", "ctrl-3"];
    let addrs = [
        format!("https://127.0.0.1:{}", ports[0]),
        format!("https://127.0.0.1:{}", ports[1]),
        format!("https://127.0.0.1:{}", ports[2]),
    ];

    let mut configs = Vec::with_capacity(3);
    for i in 0..3 {
        let mut peers = Vec::with_capacity(2);
        for j in 0..3 {
            if i != j {
                peers.push(ControllerPeerConfig {
                    replica_id: ids[j],
                    node_id: names[j].to_owned(),
                    addr: addrs[j].clone(),
                });
            }
        }
        configs.push(ControllerConfig {
            cluster_id: cluster_id.to_owned(),
            group_id: group_id(7),
            replica_id: ids[i],
            node_id: names[i].to_owned(),
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, ports[i])),
            advertise_addr: addrs[i].clone(),
            metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, mports[i]))),
            state_dir: root.join(names[i]),
            peers,
            cert_dns_names: vec!["localhost".to_owned(), format!("{}.gamja.local", names[i])],
            cert_ip_addrs: vec!["127.0.0.1".to_owned()],
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
            election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
            failover_grace_ms: gamja_controller::config::DEFAULT_FAILOVER_GRACE_MS,
            failover_check_interval_ms:
                gamja_controller::config::DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
            state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        });
    }
    let init = init_cluster(&configs)?;
    Ok((configs, init))
}

pub fn wait_for_leader(nodes: &[Option<ControllerNode>], timeout: Duration) -> Option<usize> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        for (idx, slot) in nodes.iter().enumerate() {
            if let Some(node) = slot
                && node.is_leader()
                && node.store().get_ca_root().ok().flatten().is_some()
            {
                return Some(idx);
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    None
}

pub fn sample_agent_status(
    rep: ReplicaId,
    node_id: &str,
    rpc_addr: SocketAddr,
    role: ReplicaRole,
    state: NodeState,
) -> AgentStatus {
    AgentStatus {
        replica_id: rep,
        pool_id: rep.to_hex(),
        node_id: node_id.to_owned(),
        rack: "rack-a".to_owned(),
        node_state: state,
        role,
        group_id: Some(group_id(1)),
        last_term: AuthorityTerm(1),
        last_order: 10,
        committed_order: 10,
        applied_order: 10,
        generation: 42,
        uptime_secs: 120,
        version: "0.1.0-test".to_owned(),
        disk: DiskGcStats::default(),
        memory: ElasticMemoryStats::default(),
        replication: None,
        activity: StoreActivity::default(),
        rpc_addr: rpc_addr.to_string(),
        metrics_addr: None,
        in_flight_maintenance: Vec::new(),
    }
}

pub fn sample_heartbeat(status: AgentStatus) -> contracts::controller::HeartbeatRequest {
    contracts::controller::HeartbeatRequest {
        status,
        in_flight_maintenance: Vec::new(),
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    }
}

pub fn http_get_plain(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect metrics port");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, raw)
}

/// Minimal mock `AgentAdmin` backend used to exercise `/v1/ctrl/admin/execute` and `GAMJA_AGENT` mode.
pub struct MockAgentAdmin {
    replica: ReplicaId,
    node_id: String,
    rpc_addr: Mutex<String>,
    node_state: Mutex<NodeState>,
    gc_runs: Mutex<u64>,
}

impl MockAgentAdmin {
    pub fn new(replica: ReplicaId, node_id: &str, rpc_addr: &str) -> Arc<Self> {
        Arc::new(Self {
            replica,
            node_id: node_id.to_owned(),
            rpc_addr: Mutex::new(rpc_addr.to_owned()),
            node_state: Mutex::new(NodeState::Active),
            gc_runs: Mutex::new(0),
        })
    }

    pub fn set_rpc_addr(&self, addr: SocketAddr) {
        *self.rpc_addr.lock().unwrap() = addr.to_string();
    }
}

impl AgentAdmin for MockAgentAdmin {
    fn status(&self) -> Result<AgentStatus> {
        let addr: SocketAddr = self.rpc_addr.lock().unwrap().parse().unwrap();
        Ok(sample_agent_status(
            self.replica,
            &self.node_id,
            addr,
            ReplicaRole::Primary,
            *self.node_state.lock().unwrap(),
        ))
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        Ok(AgentTelemetry {
            status: self.status()?,
            io: IoTelemetryCounters::default(),
            devices: Vec::new(),
        })
    }

    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        Ok(None)
    }

    fn trigger_online_gc(&self, _request: OnlineGcRequest) -> Result<OnlineGcReport> {
        let mut runs = self.gc_runs.lock().unwrap();
        *runs += 1;
        Ok(OnlineGcReport {
            ran: true,
            generation: 42 + *runs,
            free_segments: 2,
            retained_segments: 4,
            reclaimed_bytes: 16 * 1024 * 1024,
            detail: "mock online gc completed".into(),
        })
    }

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        Ok(ReconcileReport::default())
    }

    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        let mut st = self.node_state.lock().unwrap();
        *st = request.state;
        Ok(*st)
    }

    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        Ok(StepDownReply {
            fenced_term: request.expected_term,
            final_order: 10,
        })
    }

    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        Ok(PromoteTermReply {
            term: request.new_term,
            leader: self.replica,
            durable_order: request.min_required_order,
        })
    }

    fn seal_segment(&self, _request: SealSegmentRequest) -> Result<SealSegmentReport> {
        Ok(SealSegmentReport::default())
    }

    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        Ok(CapacityAnalysisDto::default())
    }

    fn device_op(&self, _request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        Ok(DeviceOpOutcome {
            detail: "mock device op ok".into(),
            analysis: None,
            submitted: true,
        })
    }
}
