#![allow(clippy::disallowed_methods)]
use super::*;
use rustls::pki_types::{ServerName, UnixTime};
use std::{
    net::{IpAddr, Ipv4Addr},
    process::Command,
};

#[test]
fn spiffe_uri_and_join_token_validation() -> Result<()> {
    for role in [
        PeerRole::Agent,
        PeerRole::Controller,
        PeerRole::Console,
        PeerRole::GatewayS3,
        PeerRole::GatewayNfs,
        PeerRole::GatewayTable,
        PeerRole::GatewayRegistry,
        PeerRole::GatewayWebdav,
        PeerRole::GatewaySqs,
        PeerRole::GatewayRdb,
        PeerRole::GatewayFunction,
        PeerRole::IdVault,
        PeerRole::Autopilot,
        PeerRole::CsiNode,
        PeerRole::CsiController,
        PeerRole::CliAdmin,
    ] {
        let uri = role.spiffe_uri("node-01.zone_a")?;
        assert_eq!(parse_spiffe_uri(&uri)?, (role, "node-01.zone_a".to_owned()));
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
        assert!(parse_spiffe_uri(bad).is_err());
    }
    let hex32 = "11".repeat(16);
    let hex64 = "33".repeat(32);
    for bad in [
        String::new(),
        format!("gjt2.{hex32}.{}.{hex64}", "22".repeat(16)),
        format!("gjt1.{}.{}.{hex64}", "00".repeat(16), "22".repeat(16)),
        "gjt1.abcd.2222.3333".into(),
        format!("gjt1.{hex32}.{}.{hex64}.extra", "22".repeat(16)),
    ] {
        assert!(JoinToken::parse(&bad).is_err());
    }
    Ok(())
}

#[test]
fn embedded_p256_ca_signs_valid_x509v3_certs_for_webpki_rustls_and_openssl() -> Result<()> {
    let now = now_secs();
    let (ca_mat, ca) = CaAuthority::generate("cluster-test-01", now)?;
    assert_eq!(
        cert_pem_sha256_pin(ca_mat.cert_pem.as_bytes())?,
        ca.sha256_pin()
    );

    let tok = JoinToken::generate(ca.sha256_pin())?;
    let parsed = JoinToken::parse(&tok.encode())?;
    assert_eq!(
        (parsed.token_id, parsed.ca_sha256_pin),
        (tok.token_id, ca.sha256_pin())
    );
    assert!(
        verify_join_secret(&tok.secret_hash(), &parsed.secret)
            && !verify_join_secret(&tok.secret_hash(), &[0xff; 16])
    );

    let sh = tok.secret_hash();
    let kp = generate_keypair_and_pop(|pk| enroll_pop_message(&tok.token_id, &sh, pk))?;
    let pop = enroll_pop_message(&tok.token_id, &sh, &kp.pubkey_sec1);
    verify_pop(&kp.pubkey_sec1, &pop, &kp.pop_signature)?;
    let mut bad = pop;
    bad[0] ^= 0xff;
    assert!(matches!(
        verify_pop(&kp.pubkey_sec1, &bad, &kp.pop_signature),
        Err(Error::Unauthorized)
    ));

    let dns = ["gamja-agent-1.local".to_owned(), "localhost".to_owned()];
    let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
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
    let p = extract_peer_principal(&leaf.cert_der)?;
    assert_eq!(
        (p.role, p.node_id.as_str(), p.fingerprint),
        (PeerRole::Agent, "agent-01", leaf.fingerprint)
    );
    assert_eq!(
        cert_not_after_unix_secs(&leaf.cert_der)?,
        now + LEAF_CERT_TTL_SECS
    );

    let ca_der = CertificateDer::from(ca.cert_der().to_vec());
    let anchor = webpki::anchor_from_trusted_cert(&ca_der).unwrap();
    let leaf_der = CertificateDer::from(leaf.cert_der.clone());
    let ee = webpki::EndEntityCert::try_from(&leaf_der).unwrap();
    let t = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now));
    for ku in [
        webpki::KeyUsage::server_auth(),
        webpki::KeyUsage::client_auth(),
    ] {
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            std::slice::from_ref(&anchor),
            &[],
            t,
            ku,
            None,
            None,
        )
        .unwrap();
    }
    for name in ["gamja-agent-1.local", "127.0.0.1"] {
        ee.verify_is_valid_for_subject_name(&ServerName::try_from(name).unwrap())
            .unwrap();
    }
    let _ = crate::tls::server(
        leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
        ca.cert_pem().as_bytes(),
    )?;
    let _ = crate::tls::client(
        ca.cert_pem().as_bytes(),
        leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )?;

    if Command::new("openssl").arg("version").output().is_ok() {
        let d = tempfile::tempdir()?;
        let (cap, lp, kp_p) = (
            d.path().join("ca.crt"),
            d.path().join("leaf.crt"),
            d.path().join("leaf.key"),
        );
        std::fs::write(&cap, ca.cert_pem())?;
        std::fs::write(&lp, &leaf.cert_pem)?;
        std::fs::write(&kp_p, kp.key_pem.as_str())?;
        assert!(
            Command::new("openssl")
                .args(["verify", "-CAfile"])
                .arg(&cap)
                .arg(&lp)
                .output()?
                .status
                .success()
        );
        let x509 = Command::new("openssl")
            .args(["x509", "-in"])
            .arg(&lp)
            .args(["-noout", "-text"])
            .output()?;
        let text = String::from_utf8_lossy(&x509.stdout);
        assert!(
            x509.status.success()
                && text.contains("DNS:gamja-agent-1.local")
                && text.contains("IP Address:127.0.0.1")
                && text.contains("URI:spiffe://gamja.local/role/agent/id/agent-01")
        );
        assert!(
            Command::new("openssl")
                .args(["pkey", "-in"])
                .arg(&kp_p)
                .args(["-noout", "-check"])
                .output()?
                .status
                .success()
        );
    }
    Ok(())
}
