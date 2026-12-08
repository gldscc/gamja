use super::*;
use model::env;
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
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
            (env::CONTROLLER, "https://127.0.0.1:7443"),
            (env::AGENT, "127.0.0.1:7000"),
        ],
        &[(env::AGENT, "10.0.0.5:7000")],
        &[(env::AGENT, "127.0.0.1:7000")],
        &[(env::CONTROLLER, "http://127.0.0.1:7443")],
        &[(env::AGENT, "gamja-agent:7000")],
    ] {
        assert!(env_from(bad).is_err());
    }
    assert!(matches!(
        env_from(&[
            (
                env::CONTROLLER,
                "https://127.0.0.1:7443,https://127.0.0.1:7444"
            ),
            (env::PKI_DIR, "/tmp/gamja-test-pki"),
            (env::NODE_ID, "gw-s3-1")
        ])?
        .mode,
        BootstrapMode::Cluster { .. }
    ));
    assert!(matches!(
        env_from(&[
            (env::AGENT, "127.0.0.1:7000"),
            (env::TLS_DIR, "/etc/gamja/tls")
        ])?
        .mode,
        BootstrapMode::DirectAgent { .. }
    ));
    assert!(matches!(
        env_from(&[
            (env::AGENT, "gamja-agent:7000"),
            (env::TLS_DIR, "/etc/gamja/tls")
        ])?
        .mode,
        BootstrapMode::DirectAgent { .. }
    ));

    let now = now_secs();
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
        .map_err(|e| Error::Corruption(e.to_string().into()))?;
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

#[test]
fn k8s_sa_enroll_env_parsing_and_live_controller_tls_e2e() -> Result<()> {
    use crate::{
        ControllerHttpRequest, ControllerHttpResponse, MultiplexServices, ServerConfig,
        start_controller_tls,
    };
    use contracts::controller::{DiscoverReply, DiscoverRequest, EnrollK8sRequest, EnrollReply};
    use pki::{enroll_k8s_pop_message, peer_principal, verify_pop};
    use std::{net::SocketAddr, path::PathBuf};

    let pin_hex = "ab".repeat(32);
    // Reject relative K8s token path, bad pin hex, zero pin, and mutually exclusive join token.
    for bad in [
        &[
            (env::CONTROLLER, "https://127.0.0.1:7443"),
            (ENV_K8S_SA_TOKEN_FILE, "relative/token"),
            (ENV_CA_SHA256_PIN, &pin_hex),
        ][..],
        &[
            (env::CONTROLLER, "https://127.0.0.1:7443"),
            (ENV_K8S_SA_TOKEN_FILE, "/var/run/secrets/token"),
            (ENV_CA_SHA256_PIN, "not-hex"),
        ],
        &[
            (env::CONTROLLER, "https://127.0.0.1:7443"),
            (ENV_K8S_SA_TOKEN_FILE, "/var/run/secrets/token"),
            (ENV_CA_SHA256_PIN, &"00".repeat(32)),
        ],
        &[
            (env::CONTROLLER, "https://127.0.0.1:7443"),
            (env::JOIN_TOKEN, "gjt1.tok"),
            (ENV_K8S_SA_TOKEN_FILE, "/var/run/secrets/token"),
            (ENV_CA_SHA256_PIN, &pin_hex),
        ],
    ] {
        assert!(env_from(bad).is_err(), "expected error for {bad:?}");
    }

    let parsed_k8s = env_from(&[
        (env::CONTROLLER, "https://127.0.0.1:7443"),
        (ENV_K8S_SA_TOKEN_FILE, DEFAULT_K8S_SA_TOKEN_FILE),
        (ENV_CA_SHA256_PIN, &pin_hex),
        (env::PKI_DIR, "/tmp/gamja-k8s-pki"),
        (env::NODE_ID, "gw-s3-0"),
    ])?;
    assert!(matches!(
        parsed_k8s.mode,
        BootstrapMode::ClusterK8s {
            ref k8s_sa_token_file,
            ca_sha256_pin,
            ..
        } if k8s_sa_token_file == &PathBuf::from(DEFAULT_K8S_SA_TOKEN_FILE)
            && ca_sha256_pin == [0xab; 32]
    ));

    // Spin up a real `start_controller_tls` listener with full SPIFFE mTLS RBAC enabled.
    let now = now_secs();
    let (ca_mat, ca) = CaAuthority::generate("k8s-transport-e2e", now)?;
    let ca_pin = ca.sha256_pin();
    let srv_kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let srv_leaf = ca.sign_leaf(&LeafCertSpec {
        serial: 1,
        role: PeerRole::Controller,
        node_id: "ctrl-1",
        dns_names: &["localhost".into()],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &srv_kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;
    let srv_chain = format!("{}{}", srv_leaf.cert_pem, ca_mat.cert_pem);
    let ca_arc = Arc::new(ca);
    let ca_pem_arc = Arc::new(ca_mat.cert_pem.clone());
    let expected_jwt = "eyJhbGciOiJFUzI1NiJ9.k8s-sa-test-payload.sig";

    let handler: Arc<crate::ControllerHandler> = Arc::new(move |req: ControllerHttpRequest| {
        let ca = Arc::clone(&ca_arc);
        let ca_pem = Arc::clone(&ca_pem_arc);
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/enroll-k8s" => {
                    assert!(
                        req.peer.is_none(),
                        "first-boot K8s enrollment must arrive without client cert"
                    );
                    let body: EnrollK8sRequest = serde_json::from_slice(&req.body).unwrap();
                    if body.jwt != expected_jwt {
                        return ControllerHttpResponse::json(
                            401,
                            crate::http_json::encode_status_error_body(401, "bad jwt"),
                        );
                    }
                    let pop_msg = enroll_k8s_pop_message(&body.jwt, &body.pubkey_sec1);
                    if verify_pop(&body.pubkey_sec1, &pop_msg, &body.pop_signature).is_err() {
                        return ControllerHttpResponse::json(
                            401,
                            crate::http_json::encode_status_error_body(401, "bad pop"),
                        );
                    }
                    let ips = LeafCertSpec::parse_ip_sans(&body.ip_addrs).unwrap();
                    let signed = ca
                        .sign_leaf(&LeafCertSpec {
                            serial: 10,
                            role: PeerRole::GatewayS3,
                            node_id: &body.node_id,
                            dns_names: &body.dns_names,
                            ip_addrs: &ips,
                            pubkey_sec1: &body.pubkey_sec1,
                            ttl_secs: LEAF_CERT_TTL_SECS,
                            now_unix_secs: now_secs(),
                        })
                        .unwrap();
                    let reply = EnrollReply {
                        cluster_id: "k8s-transport-e2e".into(),
                        role: PeerRole::GatewayS3,
                        node_id: body.node_id,
                        serial: signed.serial,
                        ca_cert_pem: (*ca_pem).clone(),
                        cert_pem: signed.cert_pem,
                        issued_at_ms: signed.issued_at_ms,
                        expires_at_ms: signed.expires_at_ms,
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                "/v1/ctrl/discover" => {
                    let Some(peer) = req.peer else {
                        return ControllerHttpResponse::json(
                            401,
                            crate::http_json::encode_status_error_body(401, "no peer"),
                        );
                    };
                    assert_eq!(peer.role, PeerRole::GatewayS3);
                    assert_eq!(peer.node_id, "gw-s3-pod-0");
                    let reply = DiscoverReply {
                        revision: 7,
                        leader_id: contracts::replication::ReplicaId([1; 16]),
                        leader_addr: "https://127.0.0.1:7443".into(),
                        controller_seeds: vec![],
                        agents: vec![],
                        replica_groups: vec![],
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                _ => ControllerHttpResponse::json(
                    404,
                    crate::http_json::encode_status_error_body(404, "not found"),
                ),
            }
        })
    });

    let srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_controller_api(handler),
        srv_chain.as_bytes(),
        srv_kp.key_pem.as_bytes(),
        ca_mat.cert_pem.as_bytes(),
    )?;
    let origin = format!("https://{}", srv.address());

    // 1. Non-enrollment route MUST still be rejected with 401 when no client cert is presented.
    let unauth_discover = pinned_https_post_json(
        &origin,
        "/v1/ctrl/discover",
        ca_pin,
        br#"{"since_revision":0,"wait_timeout_ms":0}"#,
        Duration::from_secs(5),
    )
    .expect("TLS handshake succeeds on controller listener");
    assert_eq!(unauth_discover.status, 401);

    // 2. Wrong CA pin fails closed with Unauthorized before sending the JWT.
    let mut wrong_pin = ca_pin;
    wrong_pin[0] ^= 0x5a;
    assert!(matches!(
        ControllerClient::enroll_with_k8s_sa(
            std::slice::from_ref(&origin),
            wrong_pin,
            expected_jwt,
            "gw-s3-pod-0",
            vec!["localhost".into()],
            vec!["127.0.0.1".into()],
        ),
        Err(Error::Unauthorized)
    ));

    // 3. Valid K8s SA JWT completes POST /v1/ctrl/enroll-k8s over pinned-CA TLS.
    let (enrolled, kp) = ControllerClient::enroll_with_k8s_sa(
        std::slice::from_ref(&origin),
        ca_pin,
        expected_jwt,
        "gw-s3-pod-0",
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    let principal = peer_principal(enrolled.cert_pem.as_bytes())?;
    assert_eq!(principal.role, PeerRole::GatewayS3);
    assert_eq!(principal.node_id, "gw-s3-pod-0");

    // 4. Subsequent mTLS call using the issued SPIFFE cert authenticates cleanly.
    let mtls = ControllerClient::connect_mtls(
        vec![origin],
        enrolled.ca_cert_pem.as_bytes(),
        enrolled.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )?;
    let disc = mtls.discover(&DiscoverRequest {
        since_revision: 0,
        wait_timeout_ms: 0,
    })?;
    assert_eq!(disc.revision, 7);

    srv.shutdown()
}
