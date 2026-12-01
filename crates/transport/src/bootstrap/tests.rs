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

fn env_from(pairs: &[(&str, &str)]) -> Result<BootstrapConfig> {
    BootstrapConfig::from_env_with(|k| {
        pairs
            .iter()
            .find(|(ek, _)| *ek == k)
            .map(|(_, v)| (*v).to_owned())
    })
}

#[test]
fn bootstrap_config_pinned_verifier_and_group_endpoints() -> Result<()> {
    for bad in [
        &[][..],
        &[
            ("GAMJA_CONTROLLER", "https://127.0.0.1:7443"),
            ("GAMJA_AGENT", "127.0.0.1:7000"),
        ],
        &[("GAMJA_AGENT", "10.0.0.5:7000")],
        &[("GAMJA_CONTROLLER", "http://127.0.0.1:7443")],
        &[("GAMJA_AGENT", "gamja-agent:7000")],
    ] {
        assert!(env_from(bad).is_err());
    }
    assert!(matches!(
        env_from(&[
            (
                "GAMJA_CONTROLLER",
                "https://127.0.0.1:7443,https://127.0.0.1:7444"
            ),
            ("GAMJA_PKI_DIR", "/tmp/gamja-test-pki"),
            ("GAMJA_NODE_ID", "gw-s3-1")
        ])?
        .mode,
        BootstrapMode::Cluster { .. }
    ));
    assert!(matches!(
        env_from(&[
            ("GAMJA_AGENT", "127.0.0.1:7000"),
            ("GAMJA_AGENT_TOKEN", "direct-loopback-bearer-token-32bytes")
        ])?
        .mode,
        BootstrapMode::DirectAgent { .. }
    ));
    assert!(matches!(
        env_from(&[
            ("GAMJA_AGENT", "gamja-agent:7000"),
            ("GAMJA_TLS_DIR", "/etc/gamja/tls")
        ])?
        .mode,
        BootstrapMode::DirectAgent { .. }
    ));

    let now = unix_now_secs();
    let ((_, real_ca), (_, rogue_ca)) = (
        CaAuthority::generate("prod-cluster", now)?,
        CaAuthority::generate("rogue-cluster", now)?,
    );
    let sign = |serial, role, id| -> Result<CertificateDer<'static>> {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        Ok(CertificateDer::from(
            real_ca
                .sign_leaf(&LeafCertSpec {
                    serial,
                    role,
                    node_id: id,
                    dns_names: &[],
                    ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                    pubkey_sec1: &kp.pubkey_sec1,
                    ttl_secs: LEAF_CERT_TTL_SECS,
                    now_unix_secs: now,
                })?
                .cert_der,
        ))
    };
    let (ctrl, agent, ca_der) = (
        sign(2, PeerRole::Controller, "ctrl-1")?,
        sign(3, PeerRole::Agent, "agent-1")?,
        CertificateDer::from(real_ca.cert_der().to_vec()),
    );
    let (ver, bad_ver) = (
        PinnedCaVerifier::new(real_ca.sha256_pin()),
        PinnedCaVerifier::new(rogue_ca.sha256_pin()),
    );
    let (t, sn) = (
        UnixTime::since_unix_epoch(Duration::from_secs(now)),
        ServerName::try_from("127.0.0.1").unwrap(),
    );
    ver.verify_server_cert(&ctrl, std::slice::from_ref(&ca_der), &sn, &[], t)
        .map_err(|e| Error::Corruption(e.to_string()))?;
    assert!(
        bad_ver
            .verify_server_cert(&ctrl, std::slice::from_ref(&ca_der), &sn, &[], t)
            .is_err()
    );
    assert!(
        ver.verify_server_cert(&agent, &[ca_der], &sn, &[], t)
            .is_err()
    );

    use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
    let (r1, r2, r3) = (ReplicaId([1; 16]), ReplicaId([2; 16]), ReplicaId([3; 16]));
    let mk = |replica_id, node_id: &str, port: u16, role| AgentRecord {
        replica_id,
        pool_id: "01".repeat(16),
        node_id: node_id.into(),
        rack: "rack-1".into(),
        rpc_addr: format!("127.0.0.1:{port}"),
        metrics_addr: None,
        role,
        node_state: NodeState::Active,
        last_heartbeat_ms: 1000,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    };
    let agents = vec![
        mk(r1, "agent-1", 7001, ReplicaRole::Primary),
        mk(r2, "agent-2", 7002, ReplicaRole::Follower),
        mk(r3, "agent-3", 7003, ReplicaRole::Follower),
    ];
    let mut grp = ReplicaGroupRecord {
        group_id: ReplicaGroupId([9; 16]),
        leader_replica: r2,
        term: AuthorityTerm(2),
        members: vec![r1, r2, r3],
        erasure: None,
        last_promotion_ms: 2000,
        sub_quorum_fail_closed: false,
    };
    let eps = agents_to_endpoints_with_groups(&agents, std::slice::from_ref(&grp));
    assert_eq!(eps[0].node_id, "agent-2");
    assert!(eps[0].is_primary && eps[0].ready && !eps[1].is_primary && !eps[2].is_primary);
    grp.sub_quorum_fail_closed = true;
    assert!(
        agents_to_endpoints_with_groups(&agents, &[grp])
            .iter()
            .all(|ep| !ep.is_primary)
    );
    Ok(())
}
