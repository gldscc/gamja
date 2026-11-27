use super::*;
use crate::pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop,
    unix_now_secs,
};
use rustls::{
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn bootstrap_config_enforces_mutual_exclusivity_and_bounds() -> Result<()> {
    // Neither set -> fail closed.
    assert!(BootstrapConfig::from_env_with(|_| None).is_err());

    // Both set -> fail closed!
    assert!(
        BootstrapConfig::from_env_with(|k| match k {
            "GAMJA_CONTROLLER" => Some("https://127.0.0.1:7443".into()),
            "GAMJA_AGENT" => Some("127.0.0.1:7000".into()),
            _ => None,
        })
        .is_err()
    );

    // Non-loopback GAMJA_AGENT without TLS -> fail closed!
    assert!(
        BootstrapConfig::from_env_with(|k| match k {
            "GAMJA_AGENT" => Some("10.0.0.5:7000".into()),
            _ => None,
        })
        .is_err()
    );

    // Plain http:// GAMJA_CONTROLLER -> fail closed!
    assert!(
        BootstrapConfig::from_env_with(|k| match k {
            "GAMJA_CONTROLLER" => Some("http://127.0.0.1:7443".into()),
            _ => None,
        })
        .is_err()
    );

    // Valid Mode A (Cluster).
    let cluster = BootstrapConfig::from_env_with(|k| match k {
        "GAMJA_CONTROLLER" => Some("https://127.0.0.1:7443,https://127.0.0.1:7444".into()),
        "GAMJA_PKI_DIR" => Some("/tmp/gamja-test-pki".into()),
        "GAMJA_NODE_ID" => Some("gw-s3-1".into()),
        _ => None,
    })?;
    assert!(matches!(cluster.mode, BootstrapMode::Cluster { .. }));

    // Valid Mode B (Direct Loopback Agent).
    let direct = BootstrapConfig::from_env_with(|k| match k {
        "GAMJA_AGENT" => Some("127.0.0.1:7000".into()),
        "GAMJA_AGENT_TOKEN" => Some("direct-loopback-bearer-token-32bytes".into()),
        _ => None,
    })?;
    assert!(matches!(direct.mode, BootstrapMode::DirectAgent { .. }));

    // Valid Mode B (Direct DNS Agent with mTLS — validates offline without live DNS).
    let direct_dns = BootstrapConfig::from_env_with(|k| match k {
        "GAMJA_AGENT" => Some("gamja-agent:7000".into()),
        "GAMJA_TLS_DIR" => Some("/etc/gamja/tls".into()),
        _ => None,
    })?;
    assert!(matches!(direct_dns.mode, BootstrapMode::DirectAgent { .. }));

    // Direct DNS Agent without GAMJA_TLS_DIR -> fail closed!
    assert!(
        BootstrapConfig::from_env_with(|k| match k {
            "GAMJA_AGENT" => Some("gamja-agent:7000".into()),
            _ => None,
        })
        .is_err()
    );
    Ok(())
}

#[test]
fn pinned_ca_verifier_accepts_pinned_chain_and_rejects_wrong_pin_and_role() -> Result<()> {
    let now = unix_now_secs();
    let (_, real_ca) = CaAuthority::generate("prod-cluster", now)?;
    let (_, rogue_ca) = CaAuthority::generate("rogue-cluster", now)?;

    let kp_ctrl = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let ctrl_leaf = real_ca.sign_leaf(&LeafCertSpec {
        serial: 2,
        role: PeerRole::Controller,
        node_id: "ctrl-1",
        dns_names: &["ctrl-1.local".into()],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &kp_ctrl.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;

    let kp_agent = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let agent_leaf = real_ca.sign_leaf(&LeafCertSpec {
        serial: 3,
        role: PeerRole::Agent,
        node_id: "agent-1",
        dns_names: &[],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &kp_agent.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;

    let verifier = PinnedCaVerifier::new(real_ca.sha256_pin());
    let check_time = UnixTime::since_unix_epoch(Duration::from_secs(now));
    let server_name = ServerName::try_from("127.0.0.1").unwrap();
    let ca_der = CertificateDer::from(real_ca.cert_der().to_vec());
    let ctrl_der = CertificateDer::from(ctrl_leaf.cert_der.clone());
    let agent_der = CertificateDer::from(agent_leaf.cert_der.clone());

    // Valid controller cert + pinned CA -> accepted.
    verifier
        .verify_server_cert(
            &ctrl_der,
            std::slice::from_ref(&ca_der),
            &server_name,
            &[],
            check_time,
        )
        .map_err(|e| Error::Corruption(format!("expected valid pin verify: {e}")))?;

    // Wrong pin -> rejected (prevents TOFU MITM).
    let wrong_pin_verifier = PinnedCaVerifier::new(rogue_ca.sha256_pin());
    assert!(
        wrong_pin_verifier
            .verify_server_cert(
                &ctrl_der,
                std::slice::from_ref(&ca_der),
                &server_name,
                &[],
                check_time
            )
            .is_err()
    );

    // Valid CA pin but non-Controller role (Agent impersonating Controller) -> rejected.
    assert!(
        verifier
            .verify_server_cert(&agent_der, &[ca_der], &server_name, &[], check_time)
            .is_err()
    );
    Ok(())
}

#[test]
fn agents_to_endpoints_with_groups_prioritizes_group_leader_and_handles_subquorum() {
    use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
    let r1 = ReplicaId([1; 16]);
    let r2 = ReplicaId([2; 16]);
    let r3 = ReplicaId([3; 16]);
    let mk_agent = |replica_id, node_id: &str, port: u16, role, node_state| AgentRecord {
        replica_id,
        pool_id: "01".repeat(16),
        node_id: node_id.to_owned(),
        rack: "rack-1".to_owned(),
        rpc_addr: format!("127.0.0.1:{port}"),
        metrics_addr: None,
        role,
        node_state,
        last_heartbeat_ms: 1000,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    };
    let agents = vec![
        mk_agent(r1, "agent-1", 7001, ReplicaRole::Primary, NodeState::Active),
        mk_agent(
            r2,
            "agent-2",
            7002,
            ReplicaRole::Follower,
            NodeState::Active,
        ),
        mk_agent(
            r3,
            "agent-3",
            7003,
            ReplicaRole::Follower,
            NodeState::Active,
        ),
    ];
    // Controller promoted r2 at term 2 -> r2 must sort first even before r1's AgentRecord role flips.
    let promoted_group = ReplicaGroupRecord {
        group_id: ReplicaGroupId([9; 16]),
        leader_replica: r2,
        term: AuthorityTerm(2),
        members: vec![r1, r2, r3],
        erasure: None,
        last_promotion_ms: 2000,
        sub_quorum_fail_closed: false,
    };
    let eps = agents_to_endpoints_with_groups(&agents, std::slice::from_ref(&promoted_group));
    assert_eq!(eps[0].node_id, "agent-2");
    assert!(eps[0].is_primary && eps[0].ready);
    assert!(!eps[1].is_primary);
    assert!(!eps[2].is_primary);

    // Under sub_quorum_fail_closed, no endpoint is advertised as Primary.
    let mut subq = promoted_group;
    subq.sub_quorum_fail_closed = true;
    let eps_subq = agents_to_endpoints_with_groups(&agents, &[subq]);
    assert!(eps_subq.iter().all(|ep| !ep.is_primary));
}
