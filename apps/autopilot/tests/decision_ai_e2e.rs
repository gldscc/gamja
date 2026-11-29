#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
use autopilot::{
    AutopilotConfig, ClusterBackend, LlmProvider, SecretString, Tier1Action, Tier2Action,
    Tier2ApprovalMode,
};
use bytes::Bytes;
use contracts::{
    agent::{
        AgentStatus, DiskGcStats, ElasticMemoryStats, MaintenanceKind, NodeState, StoreActivity,
    },
    controller::{
        AdminOpKind, AdminOpReply, AdminOpRequest, AgentRecord, AuditEntry, AuditListReply,
        AuditListRequest, ClusterSnapshot, DiscoverReply, EnrollReply, EnrollRequest, PeerRole,
        ReplicaGroupRecord, verify_audit_chain,
    },
    events::{CloudEvent, EventSeverity, OutboxEventRecord},
    ops::{DoctorCheckItem, DoctorCheckStatus, PreflightReport},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use gamja_autopilot::{AutopilotAppConfig, AutopilotControllerBackend, AutopilotNode};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::{Response, service::service_fn};
use hyper_util::rt::TokioIo;
use model::Result;
use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};
use transport::{
    ControllerClient, ControllerHttpRequest, ControllerHttpResponse, JoinToken, MultiplexServices,
    ServerConfig, ServerHandle,
    control::{RebalanceThrottleRecord, RuntimeLimitsReply, ScrubIopsLimitRecord},
    pki::{
        CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, unix_now_ms,
        unix_now_secs,
    },
    start_controller_tls,
};

async fn http_call(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> (u16, String) {
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let payload = body.map(|v| Bytes::from(v.to_string())).unwrap_or_default();
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string());
    if !payload.is_empty() {
        builder = builder.header("content-type", "application/json");
    }
    let req = builder.body(Full::new(payload)).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

#[derive(Clone, Debug)]
struct MockHttpResp {
    status: u16,
    body: String,
}

impl MockHttpResp {
    fn chat_json(content: serde_json::Value) -> Self {
        Self {
            status: 200,
            body: serde_json::json!({
                "id": "or-mock-1",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": content.to_string()
                    },
                    "finish_reason": "stop"
                }]
            })
            .to_string(),
        }
    }
}

async fn start_mock_openrouter(
    responses: Vec<MockHttpResp>,
) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let q = Arc::clone(&queue);
            let cap = Arc::clone(&captured_ref);
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let q = Arc::clone(&q);
                    let cap = Arc::clone(&cap);
                    async move {
                        let bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let raw = String::from_utf8_lossy(&bytes).to_string();
                        cap.lock().unwrap().push(raw);
                        let next = q.lock().unwrap().pop_front().unwrap_or_else(|| {
                            MockHttpResp::chat_json(serde_json::json!({
                                "decision": "escalate_to_human",
                                "confidence_pct": 50,
                                "reasoning": "default escalate",
                                "risk_checks": []
                            }))
                        });
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(next.status)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(next.body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    (format!("http://{addr}/v1"), captured, handle)
}

struct StatefulCtrl {
    ca_pem: String,
    agents: Mutex<Vec<AgentRecord>>,
    groups: Mutex<Vec<ReplicaGroupRecord>>,
    outbox: Mutex<Vec<OutboxEventRecord>>,
    admin_ops: Mutex<Vec<AdminOpRequest>>,
    audit: Mutex<Vec<AuditEntry>>,
    scrub_limits: Mutex<Vec<ScrubIopsLimitRecord>>,
    throttle_limits: Mutex<Vec<RebalanceThrottleRecord>>,
}

impl StatefulCtrl {
    fn append_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        confirmation_digest: Option<String>,
        outcome: &str,
        detail: &str,
    ) -> AuditEntry {
        let mut guard = self.audit.lock().unwrap();
        let seq = (guard.len() as u64) + 1;
        let prev_hash = guard.last().map_or([0u8; 32], |e| e.entry_hash);
        let mut entry = AuditEntry {
            seq,
            timestamp_ms: unix_now_ms(),
            actor: actor.to_owned(),
            actor_role: PeerRole::Console,
            action: action.to_owned(),
            target: target.to_owned(),
            confirmation_digest,
            outcome: outcome.to_owned(),
            detail: detail.to_owned(),
            prev_hash,
            entry_hash: [0u8; 32],
        };
        entry.entry_hash = entry.compute_hash();
        guard.push(entry.clone());
        entry
    }
}

fn rep(n: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaId(b)
}

fn grp(n: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaGroupId(b)
}

fn mk_agent(id_byte: u8, node_id: &str, rack: &str, role: ReplicaRole) -> AgentRecord {
    let rep_id = rep(id_byte);
    let gid = grp(9);
    let status = AgentStatus {
        replica_id: rep_id,
        pool_id: "pool-0".to_owned(),
        node_id: node_id.to_owned(),
        rack: rack.to_owned(),
        node_state: NodeState::Active,
        role,
        group_id: Some(gid),
        last_term: AuthorityTerm(2),
        last_order: 200,
        committed_order: 200,
        applied_order: 200,
        generation: 7,
        uptime_secs: 900,
        version: "0.1.0".to_owned(),
        disk: DiskGcStats {
            capacity_bytes: 1_000_000_000,
            committed_bytes: 400_000_000,
            ..Default::default()
        },
        memory: ElasticMemoryStats {
            budget_bytes: 512_000_000,
            used_bytes: 128_000_000,
            ..Default::default()
        },
        replication: None,
        activity: StoreActivity::default(),
        rpc_addr: format!("127.0.0.1:{}", 7100 + usize::from(id_byte)),
        metrics_addr: None,
        in_flight_maintenance: if node_id == "node-maint" {
            vec![MaintenanceKind::Scrub]
        } else {
            Vec::new()
        },
    };
    AgentRecord {
        replica_id: rep_id,
        pool_id: "pool-0".to_owned(),
        node_id: node_id.to_owned(),
        rack: rack.to_owned(),
        rpc_addr: status.rpc_addr.clone(),
        metrics_addr: None,
        role,
        node_state: NodeState::Active,
        last_heartbeat_ms: unix_now_ms(),
        last_status: Some(status),
        zone: Some("az-a".to_owned()),
        media_class: None,
        tier_role: None,
        labels: BTreeMap::new(),
        primary_affinity: None,
    }
}

fn start_stateful_controller() -> (
    String,
    String,
    ControllerClient,
    ServerHandle,
    Arc<StatefulCtrl>,
) {
    let now = unix_now_secs();
    let (_, ca) = CaAuthority::generate("decision-ai-test-cluster", now).unwrap();
    let kp_ctrl = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let ctrl_cert = ca
        .sign_leaf(&LeafCertSpec {
            serial: 2,
            role: PeerRole::Controller,
            node_id: "ctrl-1",
            dns_names: &["localhost".to_owned()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp_ctrl.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })
        .unwrap();

    let kp_admin = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let admin_cert = ca
        .sign_leaf(&LeafCertSpec {
            serial: 3,
            role: PeerRole::Console,
            node_id: "console-admin",
            dns_names: &["localhost".to_owned()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp_admin.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })
        .unwrap();

    let join_token = JoinToken {
        token_id: [0x33; 16],
        secret: [0x44; 16],
        ca_sha256_pin: ca.sha256_pin(),
    }
    .encode();

    let ca_arc = Arc::new(ca);
    let now_ms = unix_now_ms();
    let gid = grp(9);
    let st = Arc::new(StatefulCtrl {
        ca_pem: ca_arc.cert_pem().to_owned(),
        agents: Mutex::new(vec![
            mk_agent(2, "node-01", "rack-a", ReplicaRole::Primary),
            mk_agent(3, "node-02", "rack-a", ReplicaRole::Follower),
            mk_agent(4, "node-03", "rack-b", ReplicaRole::Follower),
        ]),
        groups: Mutex::new(vec![ReplicaGroupRecord {
            group_id: gid,
            leader_replica: rep(2),
            term: AuthorityTerm(2),
            members: vec![rep(2), rep(3), rep(4)],
            erasure: None,
            last_promotion_ms: 0,
            sub_quorum_fail_closed: false,
        }]),
        outbox: Mutex::new(vec![OutboxEventRecord {
            seq: 1,
            created_at_ms: now_ms,
            event: CloudEvent::new(
                "evt-ctrl-1",
                "gamja-controller/ctrl-1",
                "io.gamja.node.heartbeat",
                now_ms,
                gid.to_hex(),
                EventSeverity::Info,
                serde_json::json!({ "summary": "follower node-02 caught up at order 200" }),
            ),
        }]),
        admin_ops: Mutex::new(Vec::new()),
        audit: Mutex::new(Vec::new()),
        scrub_limits: Mutex::new(Vec::new()),
        throttle_limits: Mutex::new(Vec::new()),
    });

    let ca_h = Arc::clone(&ca_arc);
    let st_h = Arc::clone(&st);
    let handler: Arc<transport::ControllerHandler> = Arc::new(move |req: ControllerHttpRequest| {
        let ca = Arc::clone(&ca_h);
        let st = Arc::clone(&st_h);
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/enroll" => {
                    let parsed: EnrollRequest = serde_json::from_slice(&req.body).unwrap();
                    let now_s = unix_now_secs();
                    let leaf = ca
                        .sign_leaf(&LeafCertSpec {
                            serial: 10,
                            role: PeerRole::Console,
                            node_id: &parsed.node_id,
                            dns_names: &parsed.dns_names,
                            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                            pubkey_sec1: &parsed.pubkey_sec1,
                            ttl_secs: LEAF_CERT_TTL_SECS,
                            now_unix_secs: now_s,
                        })
                        .unwrap();
                    let reply = EnrollReply {
                        cluster_id: ca.cluster_id().to_owned(),
                        role: PeerRole::Console,
                        node_id: parsed.node_id,
                        serial: 10,
                        ca_cert_pem: st.ca_pem.clone(),
                        cert_pem: leaf.cert_pem,
                        issued_at_ms: now_s * 1_000,
                        expires_at_ms: (now_s + LEAF_CERT_TTL_SECS) * 1_000,
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                "/v1/ctrl/discover" => {
                    let reply = DiscoverReply {
                        revision: 5,
                        leader_id: rep(1),
                        leader_addr: "https://127.0.0.1:7443".to_owned(),
                        controller_seeds: Vec::new(),
                        agents: st.agents.lock().unwrap().clone(),
                        replica_groups: st.groups.lock().unwrap().clone(),
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                "/v1/ctrl/cluster/snapshot" => {
                    let audit_guard = st.audit.lock().unwrap();
                    let snap = ClusterSnapshot {
                        cluster_id: "prod-kr".to_owned(),
                        revision: 12,
                        term: AuthorityTerm(2),
                        committed_order: 200,
                        applied_order: 200,
                        leader_id: rep(1),
                        leader_addr: "https://127.0.0.1:7443".to_owned(),
                        quorum_size: 1,
                        controllers: Vec::new(),
                        agents: st.agents.lock().unwrap().clone(),
                        replica_groups: st.groups.lock().unwrap().clone(),
                        ca_sha256_pin: [0xaa; 32],
                        active_join_tokens: 1,
                        issued_certs_count: 3,
                        audit_head_seq: audit_guard.last().map_or(0, |e| e.seq),
                        audit_head_hash: audit_guard.last().map_or([0; 32], |e| e.entry_hash),
                        captured_at_ms: unix_now_ms(),
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&snap).unwrap())
                }
                "/v1/ctrl/events/outbox" => {
                    let req_json: serde_json::Value =
                        serde_json::from_slice(&req.body).unwrap_or_default();
                    let since_seq = req_json["since_seq"].as_u64().unwrap_or(0);
                    let limit = req_json["limit"].as_u64().unwrap_or(128) as usize;
                    let out: Vec<OutboxEventRecord> = st
                        .outbox
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|r| r.seq > since_seq)
                        .take(limit)
                        .cloned()
                        .collect();
                    ControllerHttpResponse::json(200, serde_json::to_vec(&out).unwrap())
                }
                "/v1/ctrl/ops/preflight" => {
                    let report = PreflightReport {
                        generated_at_ms: unix_now_ms(),
                        ready: true,
                        checks: vec![DoctorCheckItem {
                            id: "preflight.quorum".into(),
                            category: "consensus".into(),
                            status: DoctorCheckStatus::Pass,
                            summary: "controller quorum active=true".into(),
                            remediation: None,
                        }],
                        limits: None,
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&report).unwrap())
                }
                "/v1/ctrl/ops/runtime-limits" => {
                    let reply = RuntimeLimitsReply {
                        scrub_iops_limits: st.scrub_limits.lock().unwrap().clone(),
                        rebalance_throttles: st.throttle_limits.lock().unwrap().clone(),
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                "/v1/ctrl/audit" => {
                    let req: AuditListRequest =
                        serde_json::from_slice(&req.body).unwrap_or_default();
                    let all = st.audit.lock().unwrap();
                    let head_seq = all.last().map_or(0, |e| e.seq);
                    let head_hash = all.last().map_or([0; 32], |e| e.entry_hash);
                    let entries: Vec<AuditEntry> = all
                        .iter()
                        .filter(|e| e.seq > req.after_seq)
                        .take(req.limit)
                        .cloned()
                        .collect();
                    let has_more = entries.last().is_some_and(|last| last.seq < head_seq);
                    let reply = AuditListReply {
                        entries,
                        head_seq,
                        head_hash,
                        has_more,
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                "/v1/ctrl/admin/execute" => {
                    let req_op: AdminOpRequest = serde_json::from_slice(&req.body).unwrap();
                    if let Err(err) = req_op.validate() {
                        return ControllerHttpResponse::json(
                            400,
                            serde_json::json!({ "error": err.to_string() })
                                .to_string()
                                .into_bytes(),
                        );
                    }
                    st.admin_ops.lock().unwrap().push(req_op.clone());
                    let action = req_op.op.action_name().to_owned();
                    let target = req_op.op.target_label();
                    let detail = match &req_op.op {
                        AdminOpKind::AdjustScrubIops {
                            target_node_id,
                            iops_limit,
                        } => {
                            st.scrub_limits.lock().unwrap().push(ScrubIopsLimitRecord {
                                target_node_id: target_node_id.clone(),
                                iops_limit: *iops_limit,
                                updated_at_ms: unix_now_ms(),
                            });
                            format!("scrub iops limit set to {iops_limit}")
                        }
                        AdminOpKind::SetRebalanceThrottle { target, mbps } => {
                            st.throttle_limits
                                .lock()
                                .unwrap()
                                .push(RebalanceThrottleRecord {
                                    target: target.clone(),
                                    mbps: *mbps,
                                    updated_at_ms: unix_now_ms(),
                                });
                            format!("rebalance throttle set to {mbps} MB/s")
                        }
                        AdminOpKind::SetNodeState {
                            target_node_id,
                            request,
                        } => {
                            for a in st.agents.lock().unwrap().iter_mut() {
                                if a.node_id == *target_node_id {
                                    a.node_state = request.state;
                                }
                            }
                            format!("node state set to {}", request.state.as_str())
                        }
                        AdminOpKind::DrainRack { rack_id, reason } => {
                            let mut count = 0usize;
                            for a in st.agents.lock().unwrap().iter_mut() {
                                if a.rack == *rack_id {
                                    a.node_state = NodeState::Draining;
                                    count += 1;
                                }
                            }
                            if count == 0 {
                                return ControllerHttpResponse::json(
                                    404,
                                    br#"{"error":"rack has no agents"}"#.to_vec(),
                                );
                            }
                            format!("drained {count} node(s) in {rack_id}: {reason}")
                        }
                        AdminOpKind::PromoteTerm {
                            target_node_id,
                            request,
                        } => {
                            let target_rep = st
                                .agents
                                .lock()
                                .unwrap()
                                .iter()
                                .find(|a| a.node_id == *target_node_id)
                                .map(|a| a.replica_id)
                                .unwrap();
                            for g in st.groups.lock().unwrap().iter_mut() {
                                if g.group_id == request.group {
                                    g.leader_replica = target_rep;
                                    g.term = request.new_term;
                                    g.sub_quorum_fail_closed = false;
                                }
                            }
                            format!("promoted leader={target_node_id} term={}", request.new_term)
                        }
                        _ => "ok".to_owned(),
                    };
                    let entry = st.append_audit(
                        &req_op.actor,
                        &action,
                        &target,
                        Some(req_op.confirmation_digest),
                        "ok",
                        &detail,
                    );
                    let reply = AdminOpReply {
                        ok: true,
                        audit_seq: entry.seq,
                        audit_hash: entry.entry_hash,
                        outcome: "ok".to_owned(),
                        detail,
                        payload_json: None,
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                _ => ControllerHttpResponse::json(404, br#"{"error":"not found"}"#.to_vec()),
            }
        })
    });

    let cfg = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let services = MultiplexServices::default().with_controller_api(handler);
    let ctrl_chain_pem = format!("{}\n{}", ctrl_cert.cert_pem, ca_arc.cert_pem());
    let server = start_controller_tls(
        cfg,
        services,
        ctrl_chain_pem.as_bytes(),
        kp_ctrl.key_pem.as_bytes(),
        ca_arc.cert_pem().as_bytes(),
    )
    .unwrap();
    let origin = format!("https://{}", server.address());
    let admin_client = ControllerClient::connect_mtls(
        vec![origin.clone()],
        ca_arc.cert_pem().as_bytes(),
        admin_cert.cert_pem.as_bytes(),
        kp_admin.key_pem.as_bytes(),
    )
    .unwrap();
    (origin, join_token.to_string(), admin_client, server, st)
}

#[tokio::test]
async fn decision_ai_auto_approve_executes_real_controller_rpcs_and_seals_blake3_audit()
-> Result<()> {
    let approve_json = |reason: &str| {
        MockHttpResp::chat_json(serde_json::json!({
            "decision": "approve",
            "confidence_pct": 95,
            "reasoning": reason,
            "risk_checks": ["no_maintenance_conflict", "quorum_safe"]
        }))
    };
    let (or_url, captured, or_handle) = start_mock_openrouter(vec![
        approve_json("ForceFailover approved for healthy standby node-02"),
        approve_json("DrainRack approved for rack-a fault"),
        approve_json("DecommissionNode approved for degraded node-01"),
    ])
    .await;

    let (_origin, _tok, ctrl_client, ctrl_srv, ctrl_state) = start_stateful_controller();
    let cfg = AutopilotAppConfig {
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_addr: None,
        event_poll_interval_ms: 60_000,
        ai: AutopilotConfig {
            provider: LlmProvider::OpenRouter,
            api_key: Some(SecretString::new("sk-or-v1-test-secret-001")),
            base_url: or_url,
            ..AutopilotConfig::default()
        },
        ..AutopilotAppConfig::default()
    };
    let node = AutopilotNode::start_with_controller(cfg, Some(ctrl_client.clone())).await?;
    let api_addr = node.http_addr();

    // Default mode must be AutoApprove.
    let (st_code, st_body) = http_call(api_addr, Method::GET, "/v1/autopilot/status", None).await;
    assert_eq!(st_code, 200);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["tier2_approval_mode"], "auto_approve");
    assert_eq!(st_json["circuit_breaker"]["limit"], 12);

    // 1A: ForceFailover with real ReplicaGroupId & scrubbed secret injection.
    let gid_hex = grp(9).to_hex();
    let (ff_code, ff_body) = http_call(
        api_addr,
        Method::POST,
        "/v1/autopilot/decide",
        Some(serde_json::json!({
            "subject": gid_hex,
            "kind": "io.gamja.quorum.degraded",
            "severity": "critical",
            "summary": "sub-quorum group Authorization: Bearer super-secret-wire-token",
            "details": {
                "sub_quorum_groups": 1,
                "group_id": grp(9).to_hex(),
                "target_replica_id": "node-02",
                "api_key": "sk-or-v1-leaked-in-details"
            }
        })),
    )
    .await;
    assert_eq!(ff_code, 200);
    let ff_json: serde_json::Value = serde_json::from_str(&ff_body).unwrap();
    assert_eq!(ff_json["tier2_approval_mode"], "auto_approve");
    assert_eq!(ff_json["circuit_breaker"]["count"], 1);
    assert_eq!(ff_json["prescription"]["status"], "approved");
    assert!(ff_json["prescription"]["dossier"]["evidence_hash"].is_string());
    assert_eq!(
        ff_json["prescription"]["dossier"]["cluster_summary"]["cluster_id"],
        "prod-kr"
    );
    assert!(
        !ff_json["prescription"]["dossier"]["recent_events"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(ff_json["prescription"]["ai_review"]["decision"], "approve");
    assert_eq!(
        ff_json["blocked_cards"][0]["decided_by"],
        "decision-ai:openrouter:anthropic/claude-sonnet-4"
    );

    // Zero secrets leaked to OpenRouter wire!
    let wire_reqs = captured.lock().unwrap().clone();
    assert_eq!(wire_reqs.len(), 1);
    assert!(!wire_reqs[0].contains("super-secret-wire-token"));
    assert!(!wire_reqs[0].contains("sk-or-v1-leaked-in-details"));

    // 1B: DrainRack via POST /v1/autopilot/decide
    let (dr_code, dr_body) = http_call(
        api_addr,
        Method::POST,
        "/v1/autopilot/decide",
        Some(serde_json::json!({
            "subject": "rack-a",
            "kind": "io.gamja.rack.power_fault",
            "severity": "critical",
            "summary": "rack-a PDU fault"
        })),
    )
    .await;
    assert_eq!(dr_code, 200);
    let dr_json: serde_json::Value = serde_json::from_str(&dr_body).unwrap();
    assert_eq!(dr_json["prescription"]["status"], "approved");
    assert_eq!(dr_json["circuit_breaker"]["count"], 2);

    // 1C: DecommissionNode via POST /v1/autopilot/tickets
    let (dec_code, dec_body) = http_call(
        api_addr,
        Method::POST,
        "/v1/autopilot/tickets",
        Some(serde_json::json!({
            "subject": "node-03",
            "event_type": "io.gamja.node_degraded",
            "severity": "critical",
            "summary": "node-03 degraded"
        })),
    )
    .await;
    assert_eq!(dec_code, 200);
    let dec_json: serde_json::Value = serde_json::from_str(&dec_body).unwrap();
    assert_eq!(dec_json["tier2_approval_mode"], "auto_approve");
    assert_eq!(dec_json["circuit_breaker"]["count"], 3);
    assert_eq!(
        dec_json["outcome"]["Completed"]["prescription"]["status"],
        "approved"
    );
    assert!(dec_json["outcome"]["Completed"]["blocked_cards"][0]["dossier"].is_object());
    assert!(dec_json["outcome"]["Completed"]["blocked_cards"][0]["ai_review"].is_object());

    // Verify Controller executed PromoteTerm(force_subquorum=true), DrainRack, SetNodeState(Draining).
    let ops = ctrl_state.admin_ops.lock().unwrap().clone();
    assert_eq!(ops.len(), 3);
    assert!(matches!(
        &ops[0].op,
        AdminOpKind::PromoteTerm { target_node_id, request }
        if target_node_id == "node-02" && request.force_subquorum
    ));
    assert!(matches!(
        &ops[1].op,
        AdminOpKind::DrainRack { rack_id, .. } if rack_id == "rack-a"
    ));
    assert!(matches!(
        &ops[2].op,
        AdminOpKind::SetNodeState { target_node_id, request }
        if target_node_id == "node-03" && request.state == NodeState::Draining
    ));
    for op in &ops {
        assert_eq!(op.actor, "decision-ai:openrouter:anthropic/claude-sonnet-4");
    }

    // Controller audit chain is valid and sealed with decision-ai:openrouter:<model>.
    let audit_reply = ctrl_client
        .list_audit(&AuditListRequest {
            after_seq: 0,
            limit: 64,
        })
        .unwrap();
    verify_audit_chain(&audit_reply.entries, Some([0; 32])).unwrap();
    assert_eq!(audit_reply.entries.len(), 3);
    assert!(
        audit_reply
            .entries
            .iter()
            .all(|e| e.actor == "decision-ai:openrouter:anthropic/claude-sonnet-4")
    );

    // Autopilot status audit chain also valid and preserves cards + prescriptions with dossier & ai_review.
    let (_, final_st_body) = http_call(api_addr, Method::GET, "/v1/autopilot/status", None).await;
    let final_st: serde_json::Value = serde_json::from_str(&final_st_body).unwrap();
    assert_eq!(final_st["chain_valid"], true);
    assert_eq!(final_st["cards"].as_array().unwrap().len(), 3);
    assert!(final_st["cards"][0]["dossier"].is_object());
    assert!(final_st["cards"][0]["ai_review"].is_object());
    assert!(final_st["prescriptions"][0]["dossier"].is_object());
    assert!(final_st["prescriptions"][0]["ai_review"].is_object());
    assert!(
        final_st["audit_entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |e| e["actor"] == "decision-ai:openrouter:anthropic/claude-sonnet-4"
                    && e["status"] == "auto_approved_by_decision_ai"
            )
    );

    or_handle.abort();
    node.shutdown().await?;
    ctrl_srv.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn airgapped_low_confidence_escalate_and_mode_switch_fall_back_safely() -> Result<()> {
    let (_origin, _tok, ctrl_client, ctrl_srv, ctrl_state) = start_stateful_controller();

    // 1. Air-gapped (no API key) -> safe fallback to PendingApproval.
    let airgap_cfg = AutopilotAppConfig {
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_addr: None,
        event_poll_interval_ms: 60_000,
        ..AutopilotAppConfig::default()
    };
    let airgap_node =
        AutopilotNode::start_with_controller(airgap_cfg, Some(ctrl_client.clone())).await?;
    let (_, ag_body) = http_call(
        airgap_node.http_addr(),
        Method::POST,
        "/v1/autopilot/decide",
        Some(serde_json::json!({
            "subject": "node-01",
            "kind": "io.gamja.node_degraded",
            "severity": "critical",
            "summary": "node-01 degraded"
        })),
    )
    .await;
    let ag_json: serde_json::Value = serde_json::from_str(&ag_body).unwrap();
    assert_eq!(ag_json["prescription"]["status"], "pending_approval");
    assert_eq!(
        ag_json["blocked_cards"][0]["ai_review"]["fallback_reason"],
        "llm_unconfigured"
    );
    assert!(ctrl_state.admin_ops.lock().unwrap().is_empty());
    airgap_node.shutdown().await?;

    // 2. Low confidence + escalate_to_human + POST /v1/autopilot/mode switching.
    let (or_url, _cap, or_handle) = start_mock_openrouter(vec![
        MockHttpResp::chat_json(serde_json::json!({
            "decision": "approve",
            "confidence_pct": 62,
            "reasoning": "Confidence below 85 threshold",
            "risk_checks": ["low_sample"]
        })),
        MockHttpResp::chat_json(serde_json::json!({
            "decision": "escalate_to_human",
            "confidence_pct": 92,
            "reasoning": "Requires human operator signoff",
            "risk_checks": ["multi_rack_impact"]
        })),
        MockHttpResp::chat_json(serde_json::json!({
            "decision": "approve",
            "confidence_pct": 99,
            "reasoning": "Advisory verdict attached only",
            "risk_checks": ["quorum_ok"]
        })),
    ])
    .await;

    let cfg = AutopilotAppConfig {
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_addr: None,
        event_poll_interval_ms: 60_000,
        ai: AutopilotConfig {
            provider: LlmProvider::OpenRouter,
            api_key: Some(SecretString::new("sk-or-v1-test-secret-002")),
            base_url: or_url,
            ..AutopilotConfig::default()
        },
        ..AutopilotAppConfig::default()
    };
    let node = AutopilotNode::start_with_controller(cfg, Some(ctrl_client)).await?;
    let addr = node.http_addr();

    let (_, low_body) = http_call(
        addr,
        Method::POST,
        "/v1/autopilot/decide",
        Some(serde_json::json!({
            "subject": "node-01",
            "kind": "io.gamja.node_degraded",
            "severity": "critical",
            "summary": "low confidence test"
        })),
    )
    .await;
    let low_json: serde_json::Value = serde_json::from_str(&low_body).unwrap();
    assert_eq!(low_json["prescription"]["status"], "pending_approval");
    assert_eq!(
        low_json["blocked_cards"][0]["ai_review"]["fallback_reason"],
        "low_confidence:62<85"
    );

    let (_, esc_body) = http_call(
        addr,
        Method::POST,
        "/v1/autopilot/decide",
        Some(serde_json::json!({
            "subject": "node-02",
            "kind": "io.gamja.node_degraded",
            "severity": "critical",
            "summary": "escalate test"
        })),
    )
    .await;
    let esc_json: serde_json::Value = serde_json::from_str(&esc_body).unwrap();
    assert_eq!(esc_json["prescription"]["status"], "pending_approval");
    assert_eq!(
        esc_json["blocked_cards"][0]["ai_review"]["fallback_reason"],
        "escalate_to_human"
    );

    // Switch mode via POST /v1/autopilot/mode -> advisory
    let (m_code, m_body) = http_call(
        addr,
        Method::POST,
        "/v1/autopilot/mode",
        Some(serde_json::json!({ "mode": "advisory" })),
    )
    .await;
    assert_eq!(m_code, 200);
    let m_json: serde_json::Value = serde_json::from_str(&m_body).unwrap();
    assert_eq!(m_json["tier2_approval_mode"], "advisory");

    let (_, adv_body) = http_call(
        addr,
        Method::POST,
        "/v1/autopilot/decide",
        Some(serde_json::json!({
            "subject": "node-03",
            "kind": "io.gamja.node_degraded",
            "severity": "critical",
            "summary": "advisory test"
        })),
    )
    .await;
    let adv_json: serde_json::Value = serde_json::from_str(&adv_body).unwrap();
    assert_eq!(adv_json["tier2_approval_mode"], "advisory");
    assert_eq!(adv_json["prescription"]["status"], "pending_approval");
    assert_eq!(
        adv_json["blocked_cards"][0]["ai_review"]["decision"],
        "approve"
    );

    // Switch mode via POST /v1/autopilot/mode -> manual_only (invalid mode rejected 400).
    let (bad_code, _) = http_call(
        addr,
        Method::POST,
        "/v1/autopilot/mode",
        Some(serde_json::json!({ "mode": "bogus" })),
    )
    .await;
    assert_eq!(bad_code, 400);

    let (man_code, _) = http_call(
        addr,
        Method::POST,
        "/v1/autopilot/mode",
        Some(serde_json::json!({ "mode": "manual_only" })),
    )
    .await;
    assert_eq!(man_code, 200);

    let (_, st_body) = http_call(addr, Method::GET, "/v1/autopilot/status", None).await;
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["tier2_approval_mode"], "manual_only");
    assert!(ctrl_state.admin_ops.lock().unwrap().is_empty());

    or_handle.abort();
    node.shutdown().await?;
    ctrl_srv.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn circuit_breaker_blocks_excess_auto_approvals_over_http_api() -> Result<()> {
    let ok_resp = || {
        MockHttpResp::chat_json(serde_json::json!({
            "decision": "approve",
            "confidence_pct": 97,
            "reasoning": "Safe node drain",
            "risk_checks": ["quorum_ok"]
        }))
    };
    let (or_url, _cap, or_handle) =
        start_mock_openrouter(vec![ok_resp(), ok_resp(), ok_resp()]).await;
    let (_origin, _tok, ctrl_client, ctrl_srv, ctrl_state) = start_stateful_controller();

    let cfg = AutopilotAppConfig {
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_addr: None,
        event_poll_interval_ms: 60_000,
        ai: AutopilotConfig {
            provider: LlmProvider::OpenRouter,
            api_key: Some(SecretString::new("sk-or-v1-test-secret-003")),
            base_url: or_url,
            tier2_approval_mode: Tier2ApprovalMode::AutoApprove,
            tier2_max_auto_approvals_per_hour: 2,
            ..AutopilotConfig::default()
        },
        ..AutopilotAppConfig::default()
    };
    let node = AutopilotNode::start_with_controller(cfg, Some(ctrl_client)).await?;
    let addr = node.http_addr();

    for idx in 1..=2 {
        let (_, body) = http_call(
            addr,
            Method::POST,
            "/v1/autopilot/decide",
            Some(serde_json::json!({
                "subject": format!("node-0{idx}"),
                "kind": "io.gamja.node_degraded",
                "severity": "critical",
                "summary": "node degraded"
            })),
        )
        .await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["prescription"]["status"], "approved");
        assert_eq!(v["circuit_breaker"]["count"], idx);
    }

    let (_, blocked_body) = http_call(
        addr,
        Method::POST,
        "/v1/autopilot/decide",
        Some(serde_json::json!({
            "subject": "node-03",
            "kind": "io.gamja.node_degraded",
            "severity": "critical",
            "summary": "node degraded"
        })),
    )
    .await;
    let blocked: serde_json::Value = serde_json::from_str(&blocked_body).unwrap();
    assert_eq!(blocked["prescription"]["status"], "pending_approval");
    assert_eq!(blocked["circuit_breaker"]["tripped"], true);
    assert_eq!(
        blocked["blocked_cards"][0]["ai_review"]["fallback_reason"],
        "circuit_breaker_tripped:2/2"
    );
    assert_eq!(ctrl_state.admin_ops.lock().unwrap().len(), 2);

    or_handle.abort();
    node.shutdown().await?;
    ctrl_srv.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn all_tier1_and_tier2_controller_rpcs_execute_and_standalone_stays_safe() -> Result<()> {
    let (_origin, _tok, ctrl_client, ctrl_srv, ctrl_state) = start_stateful_controller();
    let backend = AutopilotControllerBackend::new(Some(ctrl_client));
    backend.set_active_actor("decision-ai:openrouter:anthropic/claude-sonnet-4");

    // Tier-1: AdjustScrubIops, SetRebalanceThrottle, PromoteHealthyStandby
    let scrub_res = backend
        .execute_tier1(&Tier1Action::AdjustScrubIops {
            node_id: "node-01".into(),
            iops_limit: 3_000,
        })
        .await
        .unwrap();
    assert_eq!(scrub_res["applied"], true);

    let rebal_res = backend
        .execute_tier1(&Tier1Action::SetRebalanceThrottle {
            target: "rack-a".into(),
            mbps: 300,
        })
        .await
        .unwrap();
    assert_eq!(rebal_res["applied"], true);

    let promo_res = backend
        .execute_tier1(&Tier1Action::PromoteHealthyStandby {
            group_id: grp(9).to_hex(),
            standby_replica_id: "node-02".into(),
        })
        .await
        .unwrap();
    assert_eq!(promo_res["applied"], true);
    assert_eq!(promo_res["target_node_id"], "node-02");

    // Tier-2: ForceFailover, DrainRack
    let ff_res = backend
        .execute_tier2_approved(&Tier2Action::ForceFailover {
            group_id: grp(9).to_hex(),
            target_replica_id: "node-03".into(),
            reason: "sub-quorum failover".into(),
        })
        .await
        .unwrap();
    assert_eq!(ff_res["executed"], true);

    let drain_res = backend
        .execute_tier2_approved(&Tier2Action::DrainRack {
            rack_id: "rack-a".into(),
            reason: "rack maintenance".into(),
        })
        .await
        .unwrap();
    assert_eq!(drain_res["executed"], true);

    assert_eq!(ctrl_state.scrub_limits.lock().unwrap().len(), 1);
    assert_eq!(ctrl_state.throttle_limits.lock().unwrap().len(), 1);
    assert_eq!(ctrl_state.admin_ops.lock().unwrap().len(), 5);
    assert_eq!(ctrl_state.groups.lock().unwrap()[0].leader_replica, rep(4));
    assert_eq!(
        ctrl_state
            .agents
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.rack == "rack-a" && a.node_state == NodeState::Draining)
            .count(),
        2
    );

    // Standalone headless (controller == None) fallback remains safe for all 5 actions.
    let standalone = AutopilotControllerBackend::new(None);
    assert_eq!(
        standalone
            .execute_tier1(&Tier1Action::AdjustScrubIops {
                node_id: "node-01".into(),
                iops_limit: 500,
            })
            .await
            .unwrap()["recorded_standalone"],
        true
    );
    assert_eq!(
        standalone
            .execute_tier1(&Tier1Action::SetRebalanceThrottle {
                target: "rack-a".into(),
                mbps: 100,
            })
            .await
            .unwrap()["recorded_standalone"],
        true
    );
    assert_eq!(
        standalone
            .execute_tier1(&Tier1Action::PromoteHealthyStandby {
                group_id: "rg-1".into(),
                standby_replica_id: "node-02".into(),
            })
            .await
            .unwrap()["recorded_standalone"],
        true
    );
    assert_eq!(
        standalone
            .execute_tier2_approved(&Tier2Action::ForceFailover {
                group_id: "rg-1".into(),
                target_replica_id: "node-02".into(),
                reason: "test".into(),
            })
            .await
            .unwrap()["recorded_approval"],
        true
    );
    assert_eq!(
        standalone
            .execute_tier2_approved(&Tier2Action::DrainRack {
                rack_id: "rack-a".into(),
                reason: "test".into(),
            })
            .await
            .unwrap()["recorded_approval"],
        true
    );

    ctrl_srv.shutdown()?;
    Ok(())
}
