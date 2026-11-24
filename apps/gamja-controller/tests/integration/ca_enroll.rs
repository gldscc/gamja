use super::common::{MockAgentAdmin, build_single_node_cluster, free_port, replica_id};
use contracts::{
    agent::AgentAdmin,
    controller::{JoinTokenSpec, PeerRole},
};
use gamja_controller::ControllerNode;
use model::{Error, Result};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    process::Command,
};
use transport::{
    AgentClient, ClientConfig, ControllerClient, MultiplexServices, ServerConfig,
    pki::{JoinToken, cert_pem_sha256_pin, extract_peer_principal_from_pem},
    start_multiplex_tls,
};

#[test]
fn join_token_enroll_pin_mitm_replay_renewal_and_openssl_verification() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "ca-enroll-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;

    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    // 1. Issue one-time Agent join token pinned to node_hint="agent-pki-1".
    let issued = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some("agent-pki-1".into()),
        ttl_secs: 3600,
        max_uses: 1,
    })?;
    let token = JoinToken::parse(&issued.token)?;
    assert_eq!(token.ca_sha256_pin, init.ca_sha256_pin);

    // 2. Wrong CA SHA-256 pin (MITM simulation) MUST be rejected by PinnedCaVerifier at TLS handshake!
    let mut bad_pin_token = token.clone();
    bad_pin_token.ca_sha256_pin[0] ^= 0x01;
    let mitm_err = ControllerClient::enroll_with_token(
        &seeds,
        &bad_pin_token,
        "agent-pki-1",
        vec!["agent-pki-1.gamja.local".into()],
        vec!["127.0.0.1".into()],
    )
    .expect_err("wrong CA pin must fail closed at TLS verification");
    assert!(
        matches!(mitm_err, Error::Unauthorized),
        "expected Unauthorized on wrong pin, got {mitm_err:?}"
    );
    // Token must still be unconsumed after TLS-level rejection.
    let tokens_after_mitm = admin.list_join_tokens()?;
    assert_eq!(tokens_after_mitm[0].used_count, 0);

    // 3. Wrong node_hint MUST be rejected with Unauthorized.
    let hint_err = ControllerClient::enroll_with_token(
        &seeds,
        &token,
        "agent-impostor",
        vec![],
        vec!["127.0.0.1".into()],
    )
    .expect_err("mismatched node_hint must be rejected");
    assert!(matches!(hint_err, Error::Unauthorized));

    // 4. Valid first-boot enrollment with DNS + IPv4 + IPv6 + SPIFFE URI SANs.
    let dns_sans = vec!["agent-pki-1.gamja.local".into(), "localhost".into()];
    let ip_sans = vec!["127.0.0.1".into(), "::1".into()];
    let (enrolled, agent_kp) = ControllerClient::enroll_with_token(
        &seeds,
        &token,
        "agent-pki-1",
        dns_sans.clone(),
        ip_sans.clone(),
    )?;
    assert_eq!(enrolled.role, PeerRole::Agent);
    assert_eq!(enrolled.node_id, "agent-pki-1");
    assert_eq!(
        cert_pem_sha256_pin(enrolled.ca_cert_pem.as_bytes())?,
        init.ca_sha256_pin
    );
    let agent_principal = extract_peer_principal_from_pem(enrolled.cert_pem.as_bytes())?;
    assert_eq!(agent_principal.role, PeerRole::Agent);
    assert_eq!(agent_principal.node_id, "agent-pki-1");

    // 5. One-time token replay MUST fail closed with Conflict!
    let replay_err = ControllerClient::enroll_with_token(
        &seeds,
        &token,
        "agent-pki-1",
        dns_sans.clone(),
        ip_sans.clone(),
    )
    .expect_err("one-time join token replay must be rejected");
    assert!(matches!(replay_err, Error::Conflict(_)));

    // 6. Revoked join token MUST fail closed with Unauthorized!
    let revocable = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::GatewayS3,
        node_hint: Some("gw-revoked".into()),
        ttl_secs: 3600,
        max_uses: 1,
    })?;
    let rev_tok = JoinToken::parse(&revocable.token)?;
    admin.revoke_join_token(rev_tok.token_id)?;
    let revoked_err = ControllerClient::enroll_with_token(
        &seeds,
        &rev_tok,
        "gw-revoked",
        vec![],
        vec!["127.0.0.1".into()],
    )
    .expect_err("revoked token must be rejected");
    assert!(matches!(revoked_err, Error::Unauthorized));

    // 7. Real rustls mTLS handshake on `:7000` using the enrolled ECDSA P-256 leaf certs!
    let agent_port = free_port();
    let agent_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, agent_port));
    let mock_agent = MockAgentAdmin::new(replica_id(9), "agent-pki-1", &agent_bind.to_string());
    let agent_server = start_multiplex_tls(
        ServerConfig::mtls(agent_bind),
        MultiplexServices::default().with_agent_admin(mock_agent.clone()),
        enrolled.cert_pem.as_bytes(),
        agent_kp.key_pem.as_bytes(),
        enrolled.ca_cert_pem.as_bytes(),
    )?;
    mock_agent.set_rpc_addr(agent_server.address());

    // Enroll a Console client and call AgentAdmin::status over real mTLS!
    let console_tok_issued = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Console,
        node_hint: Some("console-pki-1".into()),
        ttl_secs: 3600,
        max_uses: 1,
    })?;
    let console_tok = JoinToken::parse(&console_tok_issued.token)?;
    let (console_cert, console_kp) = ControllerClient::enroll_with_token(
        &seeds,
        &console_tok,
        "console-pki-1",
        vec!["console-pki-1.gamja.local".into()],
        vec!["127.0.0.1".into()],
    )?;
    let agent_rpc = AgentClient::with_tls(
        ClientConfig::mtls(agent_server.address()),
        console_cert.ca_cert_pem.as_bytes(),
        console_cert.cert_pem.as_bytes(),
        console_kp.key_pem.as_bytes(),
    )?;
    let status = agent_rpc.status()?;
    assert_eq!(status.node_id, "agent-pki-1");

    // 8. Live mTLS cert renewal + zero-restart `ServerHandle::reload_tls`!
    let agent_ctrl_client = ControllerClient::connect_mtls(
        seeds.clone(),
        enrolled.ca_cert_pem.as_bytes(),
        enrolled.cert_pem.as_bytes(),
        agent_kp.key_pem.as_bytes(),
    )?;
    let (renewed, renewed_kp) = agent_ctrl_client.renew(dns_sans, ip_sans)?;
    assert!(renewed.serial > enrolled.serial);
    assert_eq!(renewed.role, PeerRole::Agent);
    assert_eq!(renewed.node_id, "agent-pki-1");
    agent_server.reload_tls(
        renewed.cert_pem.as_bytes(),
        renewed_kp.key_pem.as_bytes(),
        renewed.ca_cert_pem.as_bytes(),
    )?;
    // Verify subsequent mTLS RPC succeeds after hot TLS cert rotation!
    let post_rotate_status = agent_rpc.status()?;
    assert_eq!(post_rotate_status.node_id, "agent-pki-1");

    // 9. Validate generated Root CA, enrolled cert, renewed cert & private key with OpenSSL CLI!
    if Command::new("openssl").arg("version").output().is_ok() {
        let pki_tmp = dir.path().join("openssl-check");
        fs::create_dir_all(&pki_tmp)?;
        let ca_path = pki_tmp.join("ca.crt");
        let leaf1_path = pki_tmp.join("leaf1.crt");
        let leaf2_path = pki_tmp.join("leaf2.crt");
        let key2_path = pki_tmp.join("leaf2.key");
        fs::write(&ca_path, &enrolled.ca_cert_pem)?;
        fs::write(&leaf1_path, &enrolled.cert_pem)?;
        fs::write(&leaf2_path, &renewed.cert_pem)?;
        fs::write(&key2_path, renewed_kp.key_pem.as_str())?;

        for cert_path in [&leaf1_path, &leaf2_path] {
            let verify = Command::new("openssl")
                .args(["verify", "-CAfile"])
                .arg(&ca_path)
                .arg(cert_path)
                .output()?;
            assert!(
                verify.status.success(),
                "openssl verify failed: {}",
                String::from_utf8_lossy(&verify.stderr)
            );
            let text_out = Command::new("openssl")
                .args(["x509", "-in"])
                .arg(cert_path)
                .args(["-noout", "-text"])
                .output()?;
            assert!(text_out.status.success());
            let text = String::from_utf8_lossy(&text_out.stdout);
            assert!(text.contains("CA:FALSE"), "{text}");
            assert!(text.contains("DNS:agent-pki-1.gamja.local"), "{text}");
            assert!(text.contains("IP Address:127.0.0.1"), "{text}");
            assert!(
                text.contains("URI:spiffe://gamja.local/role/agent/id/agent-pki-1"),
                "{text}"
            );
            assert!(text.contains("TLS Web Server Authentication"), "{text}");
            assert!(text.contains("TLS Web Client Authentication"), "{text}");
        }
        let pkey = Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&key2_path)
            .args(["-noout", "-check"])
            .output()?;
        assert!(
            pkey.status.success(),
            "openssl pkey check failed: {}",
            String::from_utf8_lossy(&pkey.stderr)
        );
    }

    agent_server.shutdown()?;
    node.shutdown()?;
    Ok(())
}
