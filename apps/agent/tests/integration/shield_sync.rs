//! End-to-end tests for Controller → Agent Ransomware Shield quarantine & policy sync:
//! - `AgentShieldRuntime::apply_status_reply` updates quarantine set & detector policy atomically
//!   and preserves last-known-good state on invalid snapshots.
//! - Live mTLS `gamja-controller` heartbeat loop syncs initial shield status, propagates updates
//!   to `__gamja_shield/quarantine_list` and `ShieldDetector`, survives transient 503 outages
//!   without clearing quarantine records, and applies unquarantine cleanly.

use super::{base_cfg, sign_leaf};
use contracts::{
    StateStore,
    controller::{ControlDomainRevisions, DiscoverReply, HeartbeatReply},
    replication::ReplicaId,
    security_shield::{
        QuarantineTarget, QuarantinedPrincipal, SHIELD_STATE_NS, ShieldPolicy, ShieldStatusReply,
    },
};
use gamja_agent::AgentNode;
use model::Result;
use parking_lot::Mutex;
use pki::{CaAuthority, PeerRole, now_secs};
use pool::Pool;
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{
    ClientConfig, ControllerHttpRequest, ControllerHttpResponse, MultiplexServices, ServerConfig,
    StateClient, bootstrap::write_pki_files_atomic, start_controller_tls,
};
use volume::Limits;

const TOK: &str = "gamja-agent-shield-sync-tok-32bytes";

fn quarantined(principal_id: &str, incident_id: &str) -> QuarantinedPrincipal {
    QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id: principal_id.into(),
            reason: "ransomware burst".into(),
            worm_lock_id: Some("worm-1".into()),
        },
        incident_id: incident_id.into(),
        quarantined_at_ms: 1_700_000_000_000,
        quarantined_by: "controller-shield".into(),
    }
}

fn wait_until(timeout_secs: u64, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    pred()
}

#[test]
fn agent_shield_apply_status_reply_updates_and_preserves_last_known_on_invalid_input() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("shield-apply.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);

    let cfg = base_cfg(&img, TOK, false);
    let node = AgentNode::start(cfg)?;

    let policy = ShieldPolicy {
        min_burst_ops: 7,
        exempt_principals: vec!["svc:backup".into()],
        ..ShieldPolicy::default()
    };

    node.shield_runtime()
        .apply_status_reply(ShieldStatusReply {
            policy: policy.clone(),
            active_worm_locks: vec![],
            quarantined_principals: vec![quarantined("user:mallory", "inc-1")],
            suspected_alerts_total: 1,
        })?;

    assert!(node.is_quarantined("user:mallory"));
    assert_eq!(node.shield_detector().policy().min_burst_ops, 7);
    assert_eq!(
        node.shield_detector().policy().exempt_principals,
        vec!["svc:backup"]
    );

    // Invalid policy must fail closed without clearing quarantine or mutating policy.
    let bad_policy = ShieldPolicy {
        compression_ratio_floor: 0.0,
        ..ShieldPolicy::default()
    };
    assert!(
        node.shield_runtime()
            .apply_status_reply(ShieldStatusReply {
                policy: bad_policy,
                active_worm_locks: vec![],
                quarantined_principals: vec![],
                suspected_alerts_total: 0,
            })
            .is_err()
    );
    assert!(node.is_quarantined("user:mallory"));
    assert_eq!(node.shield_detector().policy().min_burst_ops, 7);

    // Invalid quarantine entry must fail closed without clearing quarantine or mutating policy.
    let mut bad_rec = quarantined("user:bad", "inc-bad");
    bad_rec.target.principal_id.clear();
    let other_policy = ShieldPolicy {
        min_burst_ops: 99,
        ..ShieldPolicy::default()
    };
    assert!(
        node.shield_runtime()
            .apply_status_reply(ShieldStatusReply {
                policy: other_policy,
                active_worm_locks: vec![],
                quarantined_principals: vec![bad_rec],
                suspected_alerts_total: 0,
            })
            .is_err()
    );
    assert!(node.is_quarantined("user:mallory"));
    assert_eq!(node.shield_detector().policy().min_burst_ops, 7);

    node.shutdown()
}

#[test]
fn agent_controller_shield_sync_propagates_quarantine_policy_and_survives_outage() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("shield-ctrl-sync.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);

    let now = now_secs();
    let (_, ca) = CaAuthority::generate("shield-sync-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (ctrl_cert, ctrl_key) = sign_leaf(&ca, now, 2, PeerRole::Controller, "ctrl-1")?;
    let (agent_cert, agent_key) = sign_leaf(&ca, now, 3, PeerRole::Agent, "agent-shield-1")?;
    let (gw_cert, gw_key) = sign_leaf(&ca, now, 4, PeerRole::GatewayS3, "gw-1")?;

    let pki_dir = dir.path().join("pki");
    write_pki_files_atomic(&pki_dir, &ca_pem, &agent_cert, &agent_key)?;

    let initial_policy = ShieldPolicy {
        min_burst_ops: 9,
        window_secs: 30,
        ..ShieldPolicy::default()
    };

    let revision = Arc::new(AtomicU64::new(1));
    let outage = Arc::new(AtomicBool::new(false));
    let shield_state = Arc::new(Mutex::new(ShieldStatusReply {
        policy: initial_policy,
        active_worm_locks: vec![],
        quarantined_principals: vec![quarantined("user:mallory", "inc-1")],
        suspected_alerts_total: 2,
    }));

    let rev_h = revision.clone();
    let out_h = outage.clone();
    let shield_h = shield_state.clone();
    let ctrl_handler = Arc::new(move |req: ControllerHttpRequest| {
        let rev_h = rev_h.clone();
        let out_h = out_h.clone();
        let shield_h = shield_h.clone();
        Box::pin(async move {
            let rev = rev_h.load(Ordering::Acquire);
            match req.path.as_str() {
                "/v1/ctrl/discover" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&DiscoverReply {
                        revision: rev,
                        leader_id: ReplicaId([1u8; 16]),
                        leader_addr: "https://127.0.0.1:7443".into(),
                        controller_seeds: vec![],
                        agents: vec![],
                        replica_groups: vec![],
                    })
                    .unwrap(),
                ),
                "/v1/ctrl/heartbeat" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&HeartbeatReply {
                        revision: rev,
                        server_time_ms: 1_700_000_000_000,
                        desired_state: None,
                        domain_revisions: ControlDomainRevisions {
                            shield: rev,
                            ..Default::default()
                        },
                    })
                    .unwrap(),
                ),
                "/v1/ctrl/ops/runtime-limits" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&json!({ "scrub_iops_limits": [] })).unwrap(),
                ),
                "/v1/ctrl/ops/quotas/list" => ControllerHttpResponse::json(200, b"[]".to_vec()),
                "/v1/ctrl/ops/shield/status" => {
                    if out_h.load(Ordering::Acquire) {
                        return ControllerHttpResponse::json(
                            503,
                            br#"{"error":"transient controller outage"}"#.to_vec(),
                        );
                    }
                    let snap = shield_h.lock().clone();
                    ControllerHttpResponse::json(200, serde_json::to_vec(&snap).unwrap())
                }
                _ => ControllerHttpResponse::json(404, br#"{"error":"not found"}"#.to_vec()),
            }
        })
            as std::pin::Pin<Box<dyn std::future::Future<Output = ControllerHttpResponse> + Send>>
    });

    let ctrl_srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_controller_api(ctrl_handler),
        &ctrl_cert,
        &ctrl_key,
        &ca_pem,
    )?;

    let mut cfg: gamja_agent::AgentConfig = toml::from_str(&format!(
        "node_id=\"agent-shield-1\"\nrack=\"rack-a\"\ndevices=[{:?}]\nrpc_bind=\"127.0.0.1:0\"\nheartbeat_interval_ms=100\nmax_blocking_workers=2\ndrain_timeout_seconds=10\nbuckets_enabled=false\nshares_enabled=false\n[cluster]\ncontroller_seeds=[\"https://{}\"]\npki_dir={:?}\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n",
        img.to_str().unwrap(),
        ctrl_srv.address(),
        pki_dir.to_str().unwrap(),
    ))
    .unwrap();
    cfg.network.metrics_bind = None;
    let node = AgentNode::start(cfg)?;

    // 1. Initial sync on startup applies both quarantine list and detector policy.
    assert!(
        wait_until(5, || {
            node.is_quarantined("user:mallory")
                && node.shield_detector().policy().min_burst_ops == 9
        }),
        "initial shield quarantine and policy must sync from controller on startup"
    );

    // Also verify remote gateways reading `__gamja_shield/quarantine_list` see the synced principal.
    let state_client = StateClient::with_tls(
        ClientConfig::mtls(node.rpc_addr()),
        SHIELD_STATE_NS,
        &ca_pem,
        &gw_cert,
        &gw_key,
    )?;
    let raw = state_client
        .load("quarantine_list")?
        .expect("quarantine_list key");
    let published: Vec<QuarantinedPrincipal> = serde_json::from_slice(&raw).unwrap();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].target.principal_id, "user:mallory");

    // 2. Transient controller outage + revision bump must preserve last-known-good quarantine & policy.
    outage.store(true, Ordering::Release);
    revision.fetch_add(1, Ordering::AcqRel);
    thread::sleep(Duration::from_millis(250));
    assert!(node.is_quarantined("user:mallory"));
    assert_eq!(node.shield_detector().policy().min_burst_ops, 9);

    // 3. Controller recovers with a second quarantined principal and updated policy -> auto-retries.
    {
        let mut s = shield_state.lock();
        s.policy.min_burst_ops = 14;
        s.quarantined_principals
            .push(quarantined("user:eve", "inc-2"));
    }
    outage.store(false, Ordering::Release);
    assert!(
        wait_until(5, || {
            node.is_quarantined("user:mallory")
                && node.is_quarantined("user:eve")
                && node.shield_detector().policy().min_burst_ops == 14
        }),
        "updated shield quarantine and policy must sync after transient outage clears"
    );

    // 4. Clearing quarantine on controller + revision bump propagates cleanly to agent.
    shield_state.lock().quarantined_principals.clear();
    revision.fetch_add(1, Ordering::AcqRel);
    assert!(
        wait_until(5, || {
            !node.is_quarantined("user:mallory") && !node.is_quarantined("user:eve")
        }),
        "unquarantine must propagate from controller to agent"
    );

    node.shutdown()?;
    ctrl_srv.shutdown()
}
