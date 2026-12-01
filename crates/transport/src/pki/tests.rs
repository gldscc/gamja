use super::*;
use rustls::pki_types::{ServerName, UnixTime};
use std::{
    net::{IpAddr, Ipv4Addr},
    process::Command,
};

#[test]
fn spiffe_uri_parser_accepts_all_roles_and_rejects_malformed() -> Result<()> {
    for role in [
        PeerRole::Agent,
        PeerRole::Controller,
        PeerRole::Console,
        PeerRole::GatewayS3,
        PeerRole::GatewayNfs,
        PeerRole::GatewayRegistry,
        PeerRole::GatewayWebdav,
        PeerRole::CsiNode,
        PeerRole::CsiController,
        PeerRole::CliAdmin,
    ] {
        let uri = role.spiffe_uri("node-01.zone_a")?;
        let (parsed_role, parsed_id) = parse_spiffe_uri(&uri)?;
        assert_eq!(parsed_role, role);
        assert_eq!(parsed_id, "node-01.zone_a");
    }

    for bad in [
        "spiffe://other.local/role/agent/id/n1",
        "spiffe://gamja.local/role/unknown/id/n1",
        "spiffe://gamja.local/role/agent/id/",
        "spiffe://gamja.local/role/agent/id/a/b",
        "spiffe://gamja.local/role/agent/id/n1?x=1",
        "spiffe://gamja.local/role/agent/id/bad id",
        "https://gamja.local/role/agent/id/n1",
    ] {
        assert!(
            parse_spiffe_uri(bad).is_err(),
            "expected rejection for {bad}"
        );
    }
    Ok(())
}

#[test]
fn embedded_p256_ca_signs_valid_x509v3_certs_for_webpki_rustls_and_openssl() -> Result<()> {
    let now = unix_now_secs();
    let (ca_mat, ca) = CaAuthority::generate("cluster-test-01", now)?;
    assert_eq!(
        cert_pem_sha256_pin(ca_mat.cert_pem.as_bytes())?,
        ca.sha256_pin()
    );

    // Generate keypair + PoP locally (key never leaves node).
    let token = JoinToken::generate(ca.sha256_pin())?;
    let token_str = token.encode();
    let parsed = JoinToken::parse(&token_str)?;
    assert_eq!(parsed.token_id, token.token_id);
    assert_eq!(parsed.ca_sha256_pin, ca.sha256_pin());
    assert!(verify_join_secret(&token.secret_hash(), &parsed.secret));
    assert!(!verify_join_secret(&token.secret_hash(), &[0xff; 16]));

    let secret_hash = token.secret_hash();
    let kp = generate_keypair_and_pop(|pk| enroll_pop_message(&token.token_id, &secret_hash, pk))?;
    let pop_msg = enroll_pop_message(&token.token_id, &secret_hash, &kp.pubkey_sec1);
    verify_pop(&kp.pubkey_sec1, &pop_msg, &kp.pop_signature)?;
    // Wrong PoP message fails closed.
    let mut bad_msg = pop_msg.clone();
    bad_msg[0] ^= 0xff;
    assert!(matches!(
        verify_pop(&kp.pubkey_sec1, &bad_msg, &kp.pop_signature),
        Err(Error::Unauthorized)
    ));

    let dns = vec!["gamja-agent-1.local".to_owned(), "localhost".to_owned()];
    let ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial: 2,
        role: PeerRole::Agent,
        node_id: "agent-01",
        dns_names: &dns,
        ip_addrs: &ips,
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;

    // Extract SPIFFE principal and expiry.
    let principal = extract_peer_principal(&leaf.cert_der)?;
    assert_eq!(principal.role, PeerRole::Agent);
    assert_eq!(principal.node_id, "agent-01");
    assert_eq!(principal.fingerprint, leaf.fingerprint);
    assert_eq!(
        cert_not_after_unix_secs(&leaf.cert_der)?,
        now + LEAF_CERT_TTL_SECS
    );

    // Verify with rustls-webpki (serverAuth + clientAuth + DNS + IP SAN).
    let ca_der = CertificateDer::from(ca.cert_der().to_vec());
    let anchor = webpki::anchor_from_trusted_cert(&ca_der)
        .map_err(|_| Error::Corruption("webpki failed to parse Root CA anchor".into()))?;
    let leaf_der = CertificateDer::from(leaf.cert_der.clone());
    let ee = webpki::EndEntityCert::try_from(&leaf_der)
        .map_err(|_| Error::Corruption("webpki failed to parse leaf cert".into()))?;
    let check_time = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now));
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        std::slice::from_ref(&anchor),
        &[],
        check_time,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| Error::Corruption(format!("webpki serverAuth failed: {e:?}")))?;
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &[anchor],
        &[],
        check_time,
        webpki::KeyUsage::client_auth(),
        None,
        None,
    )
    .map_err(|e| Error::Corruption(format!("webpki clientAuth failed: {e:?}")))?;

    let dns_name = ServerName::try_from("gamja-agent-1.local").unwrap();
    ee.verify_is_valid_for_subject_name(&dns_name)
        .map_err(|e| Error::Corruption(format!("DNS SAN failed: {e:?}")))?;
    let ip_name = ServerName::try_from("127.0.0.1").unwrap();
    ee.verify_is_valid_for_subject_name(&ip_name)
        .map_err(|e| Error::Corruption(format!("IP SAN failed: {e:?}")))?;

    // Verify rustls server & client TLS configs accept our generated PEMs cleanly.
    let _server_tls = crate::tls::server(
        leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
        ca.cert_pem().as_bytes(),
    )?;
    let _client_tls = crate::tls::client(
        ca.cert_pem().as_bytes(),
        leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )?;

    // Verify with OpenSSL CLI if installed (both macOS & Ubuntu Linux CI runners have openssl).
    if Command::new("openssl").arg("version").output().is_ok() {
        let dir = tempfile::tempdir()?;
        let ca_path = dir.path().join("ca.crt");
        let leaf_path = dir.path().join("leaf.crt");
        let key_path = dir.path().join("leaf.key");
        std::fs::write(&ca_path, ca.cert_pem())?;
        std::fs::write(&leaf_path, &leaf.cert_pem)?;
        std::fs::write(&key_path, kp.key_pem.as_str())?;

        let verify = Command::new("openssl")
            .args(["verify", "-CAfile"])
            .arg(&ca_path)
            .arg(&leaf_path)
            .output()?;
        assert!(
            verify.status.success(),
            "openssl verify failed: {}",
            String::from_utf8_lossy(&verify.stderr)
        );
        let x509 = Command::new("openssl")
            .args(["x509", "-in"])
            .arg(&leaf_path)
            .args(["-noout", "-text"])
            .output()?;
        assert!(x509.status.success());
        let text = String::from_utf8_lossy(&x509.stdout);
        assert!(text.contains("DNS:gamja-agent-1.local"), "{text}");
        assert!(text.contains("IP Address:127.0.0.1"), "{text}");
        assert!(
            text.contains("URI:spiffe://gamja.local/role/agent/id/agent-01"),
            "{text}"
        );
        let pkey = Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&key_path)
            .args(["-noout", "-check"])
            .output()?;
        assert!(
            pkey.status.success(),
            "openssl pkey check failed: {}",
            String::from_utf8_lossy(&pkey.stderr)
        );
    }
    Ok(())
}

#[test]
fn join_token_parser_rejects_malformed_inputs() {
    for bad in [
        "",
        "gjt2.11111111111111111111111111111111.22222222222222222222222222222222.3333333333333333333333333333333333333333333333333333333333333333",
        "gjt1.00000000000000000000000000000000.22222222222222222222222222222222.3333333333333333333333333333333333333333333333333333333333333333",
        "gjt1.abcd.2222.3333",
        "gjt1.11111111111111111111111111111111.22222222222222222222222222222222.3333333333333333333333333333333333333333333333333333333333333333.extra",
    ] {
        assert!(JoinToken::parse(bad).is_err(), "expected failure for {bad}");
    }
}
