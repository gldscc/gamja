use super::common::{
    MockAgentAdmin, build_single_node_cluster, free_port, replica_id, sample_agent_status,
};
use contracts::{
    agent::{AgentAdmin, NodeState},
    controller::{HeartbeatRequest, JoinTokenSpec, PeerRole},
    replication::ReplicaRole,
};
use gamja_controller::ControllerNode;
use model::Result;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{
    ActiveBootstrapMode, BootstrapConfig, BootstrapMode, ControllerClient, MultiplexServices,
    ServerConfig, bootstrap, pki::JoinToken, start_multiplex,
};
use zeroize::Zeroizing;

#[test]
fn cluster_bootstrap_auto_enroll_discovery_hot_updates_agent_pool_and_direct_bypass() -> Result<()>
{
    let dir = tempfile::tempdir()?;

    // 1. Dual-env fail closed: setting BOTH GAMJA_CONTROLLER and GAMJA_AGENT must fail!
    assert!(
        BootstrapConfig::from_env_with(|k| match k {
            "GAMJA_CONTROLLER" => Some("https://127.0.0.1:7443".into()),
            "GAMJA_AGENT" => Some("127.0.0.1:7000".into()),
            _ => None,
        })
        .is_err()
    );
    // Neither set must also fail closed.
    assert!(BootstrapConfig::from_env_with(|_| None).is_err());

    // 2. Mode A (Cluster): auto-enroll via GAMJA_JOIN_TOKEN -> atomic 0600 PKI -> live discovery
    //    watcher hot-updating AgentPool + live renewal callback!
    let (ctrl_cfg, init) = build_single_node_cluster(dir.path(), "bootstrap-cluster")?;
    let seeds = vec![ctrl_cfg.advertise_addr.clone()];
    let ctrl_node = ControllerNode::start(ctrl_cfg)?;

    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;
    let gw_tok = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Console,
        node_hint: Some("console-boot-1".into()),
        ttl_secs: 3600,
        max_uses: 1,
    })?;

    let pki_dir = dir.path().join("console-pki");
    let reload_count = Arc::new(AtomicUsize::new(0));
    let reload_cb_count = reload_count.clone();
    let handle = bootstrap(
        BootstrapConfig {
            mode: BootstrapMode::Cluster {
                controller_seeds: seeds.clone(),
                join_token: Some(Zeroizing::new(gw_tok.token.clone())),
                pki_dir: pki_dir.clone(),
                node_id: "console-boot-1".into(),
                dns_names: vec!["localhost".into()],
                ip_addrs: vec!["127.0.0.1".into()],
                renew_before_secs: 60,
                discover_wait_ms: 400,
                background_poll_interval: Duration::from_millis(200),
            },
        },
        Some(Arc::new(move |_cert, _key, _ca| {
            reload_cb_count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })),
    )?;
    assert_eq!(handle.mode(), ActiveBootstrapMode::Cluster);
    assert!(pki_dir.join("ca.crt").is_file());
    assert!(pki_dir.join("tls.crt").is_file());
    assert!(pki_dir.join("tls.key").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(pki_dir.join("tls.key"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "tls.key must be written atomically with 0600");
    }
    assert!(handle.agent_pool().endpoints().is_empty());

    // Now enroll and heartbeat a live agent -> background discovery must hot-update AgentPool!
    let agent_tok = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some("agent-disc-1".into()),
        ttl_secs: 3600,
        max_uses: 1,
    })?;
    let parsed_agent_tok = JoinToken::parse(&agent_tok.token)?;
    let (agent_cert, agent_kp) = ControllerClient::enroll_with_token(
        &seeds,
        &parsed_agent_tok,
        "agent-disc-1",
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    let agent_ctrl = ControllerClient::connect_mtls(
        seeds.clone(),
        agent_cert.ca_cert_pem.as_bytes(),
        agent_cert.cert_pem.as_bytes(),
        agent_kp.key_pem.as_bytes(),
    )?;
    let discovered_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 17055));
    agent_ctrl.heartbeat(&HeartbeatRequest {
        status: sample_agent_status(
            replica_id(31),
            "agent-disc-1",
            discovered_addr,
            ReplicaRole::Primary,
            NodeState::Active,
        ),
    })?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let eps = handle.agent_pool().endpoints();
        if eps.len() == 1 && eps[0].node_id == "agent-disc-1" && eps[0].address == discovered_addr {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let eps = handle.agent_pool().endpoints();
    assert_eq!(eps.len(), 1, "discovery watcher must hot-update AgentPool");
    assert_eq!(eps[0].node_id, "agent-disc-1");
    assert_eq!(eps[0].address, discovered_addr);
    assert!(eps[0].is_primary && eps[0].ready);

    // Live renewal updates disk + invokes reload callback + keeps mTLS client functional!
    let before_cert = handle.pki().unwrap().cert_pem;
    let renewed = handle.renew_now()?;
    assert_ne!(renewed.cert_pem, before_cert);
    assert_eq!(reload_count.load(Ordering::Relaxed), 1);
    let snap = handle.controller().unwrap().cluster_snapshot()?;
    assert_eq!(snap.agents.len(), 1);
    handle.shutdown();

    // Restart bootstrap with SAME GAMJA_PKI_DIR and join_token=None -> reuses persisted certs!
    let restarted = bootstrap(
        BootstrapConfig {
            mode: BootstrapMode::Cluster {
                controller_seeds: seeds,
                join_token: None,
                pki_dir,
                node_id: "console-boot-1".into(),
                dns_names: vec!["localhost".into()],
                ip_addrs: vec!["127.0.0.1".into()],
                renew_before_secs: 60,
                discover_wait_ms: 400,
                background_poll_interval: Duration::from_millis(200),
            },
        },
        None,
    )?;
    assert_eq!(restarted.agent_pool().endpoints().len(), 1);
    restarted.shutdown();
    ctrl_node.shutdown()?;

    // 3. Mode B (Direct Single-Node Bypass): GAMJA_AGENT with ZERO controller running!
    let direct_port = free_port();
    let direct_token = "direct-single-node-bearer-token-32b";
    let mock_direct = MockAgentAdmin::new(
        replica_id(44),
        "direct-agent-1",
        &format!("127.0.0.1:{direct_port}"),
    );
    let direct_server = start_multiplex(
        ServerConfig::loopback(direct_port, direct_token),
        MultiplexServices::default().with_agent_admin(mock_direct.clone()),
    )?;
    mock_direct.set_rpc_addr(direct_server.address());

    let direct_cfg = BootstrapConfig::from_env_with(|k| match k {
        "GAMJA_AGENT" => Some(direct_server.address().to_string()),
        "GAMJA_AGENT_TOKEN" => Some(direct_token.to_owned()),
        _ => None,
    })?;
    let direct_handle = bootstrap(direct_cfg, None)?;
    assert_eq!(direct_handle.mode(), ActiveBootstrapMode::DirectAgent);
    assert!(direct_handle.controller().is_none());
    let status = direct_handle.agent_pool().agent_client()?.status()?;
    assert_eq!(status.node_id, "direct-agent-1");
    direct_handle.shutdown();
    direct_server.shutdown()?;
    Ok(())
}
