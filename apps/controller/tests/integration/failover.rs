use super::common::{build_single_node_cluster, free_port, group_id, replica_id, sample_heartbeat};
use contracts::{
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, DiskGcStats, ElasticMemoryStats, IoTelemetryCounters, NodeState,
        NodeStateRequest, OnlineGcReport, OnlineGcRequest, PromoteTermReply, PromoteTermRequest,
        SealSegmentReport, SealSegmentRequest, StepDownReply, StepDownRequest, StoreActivity,
    },
    controller::{
        AuditListRequest, DiscoverRequest, ForceRecoverRequest, JoinTokenSpec, PeerRole,
        WatchTopologyDeltaRequest, verify_audit_chain,
    },
    replication::{
        AuthorityTerm, ReconcileReport, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicationStatus,
    },
};
use gamja_controller::ControllerNode;
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use transport::{
    ControllerClient, MultiplexServices, ServerConfig,
    bootstrap::agents_to_endpoints_with_groups,
    control::{GroupPromotionResult, PromotionAuditRequest},
    pki::{JoinToken, unix_now_ms},
    start_multiplex_tls,
};

struct FailoverMockAgent {
    replica: ReplicaId,
    group: ReplicaGroupId,
    node_id: String,
    rpc_addr: Mutex<String>,
    role: Mutex<ReplicaRole>,
    node_state: Mutex<NodeState>,
    term: Mutex<AuthorityTerm>,
    last_order: Mutex<u64>,
    promote_requests: Mutex<Vec<PromoteTermRequest>>,
}

impl FailoverMockAgent {
    fn new(
        replica: ReplicaId,
        group: ReplicaGroupId,
        node_id: &str,
        role: ReplicaRole,
        term: u64,
        last_order: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            replica,
            group,
            node_id: node_id.to_owned(),
            rpc_addr: Mutex::new("127.0.0.1:7000".to_owned()),
            role: Mutex::new(role),
            node_state: Mutex::new(NodeState::Active),
            term: Mutex::new(AuthorityTerm(term)),
            last_order: Mutex::new(last_order),
            promote_requests: Mutex::new(Vec::new()),
        })
    }

    fn set_rpc_addr(&self, addr: SocketAddr) {
        *self.rpc_addr.lock().unwrap() = addr.to_string();
    }

    fn promote_requests(&self) -> Vec<PromoteTermRequest> {
        self.promote_requests.lock().unwrap().clone()
    }
}

impl AgentAdmin for FailoverMockAgent {
    fn status(&self) -> Result<AgentStatus> {
        let term = *self.term.lock().unwrap();
        let order = *self.last_order.lock().unwrap();
        let role = *self.role.lock().unwrap();
        let node_state = *self.node_state.lock().unwrap();
        Ok(AgentStatus {
            replica_id: self.replica,
            pool_id: self.replica.to_hex(),
            node_id: self.node_id.clone(),
            rack: "rack-a".to_owned(),
            node_state,
            role,
            group_id: Some(self.group),
            last_term: term,
            last_order: order,
            committed_order: order,
            applied_order: order,
            generation: 1,
            uptime_secs: 60,
            version: "0.1.0-test".to_owned(),
            disk: DiskGcStats::default(),
            memory: ElasticMemoryStats::default(),
            replication: None,
            activity: StoreActivity::default(),
            rpc_addr: self.rpc_addr.lock().unwrap().clone(),
            metrics_addr: None,
            in_flight_maintenance: Vec::new(),
        })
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
        Ok(OnlineGcReport::default())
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
        *self.role.lock().unwrap() = ReplicaRole::Follower;
        *self.node_state.lock().unwrap() = NodeState::Fenced;
        Ok(StepDownReply {
            fenced_term: request.expected_term,
            final_order: *self.last_order.lock().unwrap(),
        })
    }

    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        self.promote_requests.lock().unwrap().push(request.clone());
        *self.term.lock().unwrap() = request.new_term;
        *self.role.lock().unwrap() = ReplicaRole::Primary;
        *self.node_state.lock().unwrap() = NodeState::Active;
        let order = (*self.last_order.lock().unwrap()).max(request.min_required_order);
        *self.last_order.lock().unwrap() = order;
        Ok(PromoteTermReply {
            term: request.new_term,
            leader: self.replica,
            durable_order: order,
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
            detail: "ok".into(),
            analysis: None,
            submitted: true,
        })
    }
}

struct EnrolledMockAgent {
    mock: Arc<FailoverMockAgent>,
    server: Option<transport::ServerHandle>,
    ctrl: ControllerClient,
}

impl EnrolledMockAgent {
    fn heartbeat(&self) -> Result<()> {
        self.ctrl
            .heartbeat(&sample_heartbeat(self.mock.status()?))?;
        Ok(())
    }

    fn stop_server(&mut self) {
        if let Some(srv) = self.server.take() {
            let _ = srv.shutdown();
        }
    }
}

fn enroll_mock_agent(
    admin: &ControllerClient,
    seeds: &[String],
    mock: Arc<FailoverMockAgent>,
) -> Result<EnrolledMockAgent> {
    let issued = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some(mock.node_id.clone()),
        ttl_secs: 600,
        max_uses: 1,
    })?;
    let tok = JoinToken::parse(&issued.token)?;
    let (cert, kp) = ControllerClient::enroll_with_token(
        seeds,
        &tok,
        &mock.node_id,
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
    let server = start_multiplex_tls(
        ServerConfig::mtls(bind),
        MultiplexServices::default().with_agent_admin(mock.clone()),
        cert.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
        cert.ca_cert_pem.as_bytes(),
    )?;
    mock.set_rpc_addr(server.address());
    let ctrl = ControllerClient::connect_mtls(
        seeds.to_vec(),
        cert.ca_cert_pem.as_bytes(),
        cert.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )?;
    Ok(EnrolledMockAgent {
        mock,
        server: Some(server),
        ctrl,
    })
}

#[test]
fn failover_config_env_overrides_validate_cleanly() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, _) = build_single_node_cluster(dir.path(), "failover-env-cfg")?;
    let mut env = BTreeMap::new();
    env.insert("GAMJA_CTRL_FAILOVER_GRACE_MS".to_owned(), "1000".to_owned());
    env.insert("GAMJA_CTRL_FAILOVER_CHECK_MS".to_owned(), "250".to_owned());
    cfg.apply_env_with(|k| env.get(k).cloned())?;
    assert_eq!(cfg.failover_grace_ms, 1_000);
    assert_eq!(cfg.failover_check_interval_ms, 250);

    let mut bad_env = BTreeMap::new();
    bad_env.insert("GAMJA_CTRL_FAILOVER_GRACE_MS".to_owned(), "50".to_owned());
    assert!(matches!(
        cfg.apply_env_with(|k| bad_env.get(k).cloned()),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}

#[test]
fn controller_auto_failover_promotes_highest_log_survivor_and_updates_discovery() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "auto-failover-cluster")?;
    cfg.failover_grace_ms = 500;
    cfg.failover_check_interval_ms = 150;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;

    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    let grp = group_id(5);
    let mut a1 = enroll_mock_agent(
        &admin,
        &seeds,
        FailoverMockAgent::new(replica_id(10), grp, "agent-1", ReplicaRole::Primary, 1, 50),
    )?;
    let a2 = enroll_mock_agent(
        &admin,
        &seeds,
        FailoverMockAgent::new(replica_id(11), grp, "agent-2", ReplicaRole::Follower, 1, 42),
    )?;
    let a3 = enroll_mock_agent(
        &admin,
        &seeds,
        FailoverMockAgent::new(replica_id(12), grp, "agent-3", ReplicaRole::Follower, 1, 50),
    )?;
    a1.heartbeat()?;
    a2.heartbeat()?;
    a3.heartbeat()?;

    let initial = admin.cluster_snapshot()?;
    assert_eq!(initial.replica_groups.len(), 1);
    assert_eq!(initial.replica_groups[0].leader_replica, replica_id(10));
    assert_eq!(initial.replica_groups[0].term, AuthorityTerm(1));
    assert!(!initial.replica_groups[0].sub_quorum_fail_closed);

    // Kill Primary `agent-1`; keep Followers `agent-2` (order=42) & `agent-3` (order=50) alive.
    a1.stop_server();

    let deadline = Instant::now() + Duration::from_secs(6);
    let epoch_snap = loop {
        let _ = a2.heartbeat();
        let _ = a3.heartbeat();
        let snap = admin.cluster_snapshot()?;
        let a1_fenced = snap
            .agents
            .iter()
            .any(|a| a.replica_id == replica_id(10) && a.node_state == NodeState::Fenced);
        if a1_fenced && snap.replica_groups[0].term == AuthorityTerm(2) {
            break snap;
        }
        assert!(
            Instant::now() < deadline,
            "controller failed to commit 1-commit Epoch 1->2 failover; group={:?}",
            snap.replica_groups
        );
        thread::sleep(Duration::from_millis(100));
    };

    assert!(!epoch_snap.replica_groups[0].sub_quorum_fail_closed);
    // Surviving agents observe Epoch 2 via WatchTopologyDelta and self-promote highest-log survivor `agent-3`.
    let delta_reply = a3.ctrl.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: 0,
        wait_timeout_ms: 0,
        max_delta_entries: None,
    })?;
    assert_eq!(delta_reply.epoch, 2);

    let promote_reply = a3.mock.promote_term(PromoteTermRequest {
        group: grp,
        new_term: AuthorityTerm(2),
        min_required_order: 50,
        peers: Vec::new(),
        force_subquorum: false,
    })?;
    assert_eq!(promote_reply.leader, replica_id(12));

    let audit_reply = a3.ctrl.report_promotion_audit(&PromotionAuditRequest {
        epoch: delta_reply.epoch,
        reporter_node_id: "agent-3".into(),
        promotions: vec![GroupPromotionResult {
            group_id: grp,
            new_leader: replica_id(12),
            term: AuthorityTerm(2),
            durable_order: promote_reply.durable_order,
            surviving_members: vec![replica_id(11), replica_id(12)],
        }],
        reported_at_ms: unix_now_ms(),
    })?;
    assert_eq!(audit_reply.recorded_promotions, 1);

    let promoted_snap = admin.cluster_snapshot()?;
    assert_eq!(
        promoted_snap.replica_groups[0].leader_replica,
        replica_id(12)
    );
    assert_eq!(promoted_snap.replica_groups[0].term, AuthorityTerm(2));
    assert!(!promoted_snap.replica_groups[0].sub_quorum_fail_closed);
    assert!(promoted_snap.replica_groups[0].last_promotion_ms > 0);
    assert!(
        a2.mock.promote_requests().is_empty(),
        "lagging follower agent-2 must never be chosen over highest-log agent-3"
    );

    // Verify discovery immediately re-routes gateways to the new Primary `agent-3`.
    let disc = admin.discover(&DiscoverRequest::default())?;
    let eps = agents_to_endpoints_with_groups(&disc.agents, &disc.replica_groups);
    assert_eq!(eps[0].node_id, "agent-3");
    assert!(eps[0].is_primary);
    assert!(eps[0].ready);
    assert!(!eps.iter().any(|e| e.node_id == "agent-1" && e.is_primary));

    // Verify immutable BLAKE3 audit chain includes `cluster_epoch_advance` and `promotion_audit`.
    let audit = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 128,
    })?;
    verify_audit_chain(&audit.entries, Some([0; 32]))?;
    assert!(
        audit
            .entries
            .iter()
            .any(|e| e.action == "cluster_epoch_advance"),
        "missing cluster_epoch_advance audit entry: {:?}",
        audit.entries
    );
    assert!(
        audit.entries.iter().any(|e| e.action == "promotion_audit"),
        "missing promotion_audit audit entry: {:?}",
        audit.entries
    );

    drop(a2);
    drop(a3);
    node.shutdown()?;
    Ok(())
}

#[test]
fn controller_subquorum_fail_closed_blocks_promotion_and_force_recover_breaks_glass() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "subquorum-cluster")?;
    cfg.failover_grace_ms = 400;
    cfg.failover_check_interval_ms = 150;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;

    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    let grp = group_id(6);
    let mut a1 = enroll_mock_agent(
        &admin,
        &seeds,
        FailoverMockAgent::new(replica_id(20), grp, "agent-1", ReplicaRole::Primary, 1, 30),
    )?;
    let mut a2 = enroll_mock_agent(
        &admin,
        &seeds,
        FailoverMockAgent::new(replica_id(21), grp, "agent-2", ReplicaRole::Follower, 1, 30),
    )?;
    let a3 = enroll_mock_agent(
        &admin,
        &seeds,
        FailoverMockAgent::new(replica_id(22), grp, "agent-3", ReplicaRole::Follower, 1, 30),
    )?;
    a1.heartbeat()?;
    a2.heartbeat()?;
    a3.heartbeat()?;

    // Kill 2-of-3 replicas (`agent-1` Primary + `agent-2` Follower): ONLY `agent-3` survives!
    a1.stop_server();
    a2.stop_server();

    let deadline = Instant::now() + Duration::from_secs(6);
    let term_at_subquorum = loop {
        let _ = a3.heartbeat();
        let snap = admin.cluster_snapshot()?;
        if snap.replica_groups[0].sub_quorum_fail_closed {
            break snap.replica_groups[0].term;
        }
        assert!(
            Instant::now() < deadline,
            "controller did not mark sub_quorum_fail_closed; group={:?}",
            snap.replica_groups
        );
        thread::sleep(Duration::from_millis(100));
    };

    let audit_before_wait = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 128,
    })?;
    let epoch_advances_before_wait = audit_before_wait
        .entries
        .iter()
        .filter(|e| e.action == "cluster_epoch_advance")
        .count();
    assert!(
        epoch_advances_before_wait >= 1,
        "expected cluster_epoch_advance when sub-quorum failed closed: {:?}",
        audit_before_wait.entries
    );

    // Wait several more reconciler intervals to prove deduplicated epoch advance & ZERO auto-promotion.
    for _ in 0..4 {
        let _ = a3.heartbeat();
        thread::sleep(Duration::from_millis(150));
    }

    let snap = admin.cluster_snapshot()?;
    assert!(snap.replica_groups[0].sub_quorum_fail_closed);
    assert_eq!(snap.replica_groups[0].term, term_at_subquorum);
    assert_eq!(snap.replica_groups[0].leader_replica, replica_id(20));
    assert!(
        a3.mock.promote_requests().is_empty(),
        "sub-quorum survivor must NEVER be auto-promoted"
    );

    let disc = admin.discover(&DiscoverRequest::default())?;
    let eps = agents_to_endpoints_with_groups(&disc.agents, &disc.replica_groups);
    assert!(
        !eps.iter().any(|e| e.is_primary),
        "sub_quorum_fail_closed group must expose zero primary endpoints: {eps:?}"
    );

    let audit_before = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 128,
    })?;
    verify_audit_chain(&audit_before.entries, Some([0; 32]))?;
    let epoch_advance_count = audit_before
        .entries
        .iter()
        .filter(|e| e.action == "cluster_epoch_advance")
        .count();
    assert_eq!(
        epoch_advance_count, epoch_advances_before_wait,
        "cluster_epoch_advance must be deduplicated when sub-quorum fails closed"
    );

    // Manual break-glass MUST reject missing explicit confirmation.
    let unconfirmed = admin.force_recover(&ForceRecoverRequest {
        group_id: grp,
        target_replica: replica_id(22),
        confirm_subquorum_recovery: false,
        actor: "ops@gamja".into(),
        reason: "must fail".into(),
    });
    assert!(unconfirmed.is_err());

    // Manual break-glass WITH explicit confirmation succeeds and writes BLAKE3 audit record.
    let recovered = admin.force_recover(&ForceRecoverRequest {
        group_id: grp,
        target_replica: replica_id(22),
        confirm_subquorum_recovery: true,
        actor: "ops@gamja".into(),
        reason: "double-node outage break-glass".into(),
    })?;
    assert!(recovered.ok);
    assert_eq!(recovered.group.leader_replica, replica_id(22));
    assert!(recovered.group.term > term_at_subquorum);
    assert!(!recovered.group.sub_quorum_fail_closed);
    assert_eq!(recovered.group.members, vec![replica_id(22)]);

    let reqs = a3.mock.promote_requests();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].force_subquorum);
    assert!(reqs[0].peers.is_empty());

    let audit_after = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 128,
    })?;
    verify_audit_chain(&audit_after.entries, Some([0; 32]))?;
    assert!(audit_after.entries.iter().any(|e| {
        e.action == "force_recover_subquorum"
            && e.confirmation_digest.is_some()
            && e.detail.contains("double-node outage break-glass")
    }));

    drop(a3);
    node.shutdown()?;
    Ok(())
}
