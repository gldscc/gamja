use super::*;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use pki::generate_keypair_and_pop;

fn b64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

fn sign_k8s_jwt(
    kid: &str,
    enc: &EncodingKey,
    iss: &str,
    sub: &str,
    aud: &str,
    pod_name: Option<&str>,
) -> String {
    let mut hdr = Header::new(Algorithm::ES256);
    hdr.kid = Some(kid.to_owned());
    let exp = now_secs() + 600;
    let claims = serde_json::json!({
        "iss": iss,
        "sub": sub,
        "aud": [aud],
        "exp": exp,
        "kubernetes.io": {
            "namespace": "gamja",
            "pod": pod_name.map(|n| serde_json::json!({ "name": n }))
        }
    });
    encode(&hdr, &claims, enc).expect("sign test jwt")
}

fn test_issuer() -> (K8sEnrollConfig, EncodingKey) {
    let issuer_kp = generate_keypair_and_pop(|pk| pk.to_vec()).expect("issuer keygen");
    let x = b64url(&issuer_kp.pubkey_sec1[1..33]);
    let y = b64url(&issuer_kp.pubkey_sec1[33..65]);
    let jwks = serde_json::json!({
        "keys": [{ "kty": "EC", "crv": "P-256", "kid": "k8s-sa-1", "x": x, "y": y }]
    })
    .to_string();
    let cfg = K8sEnrollConfig {
        enabled: true,
        namespace: "gamja".into(),
        fullname_prefix: "release".into(),
        audience: DEFAULT_K8S_ENROLL_AUDIENCE.into(),
        issuers: vec!["https://kubernetes.default.svc.cluster.local".into()],
        jwks_json: Some(jwks),
        jwks_file: None,
        jwks_url: None,
        allow_loopback_jwks: false,
    };
    let enc = EncodingKey::from_ec_der(&issuer_kp.key_pkcs8_der);
    (cfg, enc)
}

fn build_enroll_req(
    enc: &EncodingKey,
    sa_component: &str,
    pod_name: Option<&str>,
    node_id: &str,
    dns_names: Vec<&str>,
    ip_addrs: Vec<&str>,
) -> EnrollK8sRequest {
    let sa = format!("system:serviceaccount:gamja:release-{sa_component}");
    let jwt = sign_k8s_jwt(
        "k8s-sa-1",
        enc,
        "https://kubernetes.default.svc.cluster.local",
        &sa,
        DEFAULT_K8S_ENROLL_AUDIENCE,
        pod_name,
    );
    let kp = generate_keypair_and_pop(|pk| enroll_k8s_pop_message(&jwt, pk)).expect("node keygen");
    EnrollK8sRequest {
        jwt,
        node_id: node_id.to_owned(),
        dns_names: dns_names.into_iter().map(str::to_owned).collect(),
        ip_addrs: ip_addrs.into_iter().map(str::to_owned).collect(),
        pubkey_sec1: kp.pubkey_sec1,
        pop_signature: kp.pop_signature,
    }
}

#[test]
fn k8s_sa_jwt_and_pop_verifies_spiffe_role_and_rejects_bad_claims() {
    let (cfg, enc) = test_issuer();
    let req = build_enroll_req(
        &enc,
        "id-vault",
        Some("release-id-vault-0"),
        "fallback-node",
        vec!["release-id-vault"],
        vec![],
    );
    let verified = verify_k8s_jwt_and_pop(&cfg, &req, None).expect("valid enrollment");
    assert_eq!(verified.role, PeerRole::IdVault);
    assert_eq!(verified.node_id, "release-id-vault-0");
    assert_eq!(verified.dns_names, vec!["release-id-vault"]);
    assert!(verified.ip_addrs.is_empty());

    let mut bad_pop = req.clone();
    bad_pop.pop_signature[0] ^= 0xff;
    assert!(verify_k8s_jwt_and_pop(&cfg, &bad_pop, None).is_err());

    let wrong_aud = sign_k8s_jwt(
        "k8s-sa-1",
        &enc,
        "https://kubernetes.default.svc.cluster.local",
        "system:serviceaccount:gamja:release-id-vault",
        "other-aud",
        Some("release-id-vault-0"),
    );
    let wrong_aud_kp = generate_keypair_and_pop(|pk| enroll_k8s_pop_message(&wrong_aud, pk))
        .expect("wrong aud keygen");
    assert!(
        verify_k8s_jwt_and_pop(
            &cfg,
            &EnrollK8sRequest {
                jwt: wrong_aud,
                node_id: "n".into(),
                dns_names: vec![],
                ip_addrs: vec![],
                pubkey_sec1: wrong_aud_kp.pubkey_sec1,
                pop_signature: wrong_aud_kp.pop_signature,
            },
            None,
        )
        .is_err()
    );

    let wrong_sa = sign_k8s_jwt(
        "k8s-sa-1",
        &enc,
        "https://kubernetes.default.svc.cluster.local",
        "system:serviceaccount:gamja:evil-id-vault",
        DEFAULT_K8S_ENROLL_AUDIENCE,
        Some("evil-0"),
    );
    let wrong_sa_kp = generate_keypair_and_pop(|pk| enroll_k8s_pop_message(&wrong_sa, pk))
        .expect("wrong sa keygen");
    assert!(
        verify_k8s_jwt_and_pop(
            &cfg,
            &EnrollK8sRequest {
                jwt: wrong_sa,
                node_id: "n".into(),
                dns_names: vec![],
                ip_addrs: vec![],
                pubkey_sec1: wrong_sa_kp.pubkey_sec1,
                pop_signature: wrong_sa_kp.pop_signature,
            },
            None,
        )
        .is_err()
    );
}

#[test]
fn k8s_enrollment_maps_edge_and_signs_gateway_server_auth_certs_with_sans() {
    let (cfg, enc) = test_issuer();
    let now = now_secs();
    let (ca_mat, _) = pki::CaAuthority::generate("cluster-k8s-test", now).expect("ca");
    let ca_root = crate::ca::CaRootRecord {
        cluster_id: "cluster-k8s-test".into(),
        root_cert_pem: ca_mat.cert_pem,
        root_key_pkcs8_der: ca_mat.key_pkcs8_der.to_vec(),
        ski: ca_mat.ski,
        ca_sha256_pin: ca_mat.sha256_pin,
        next_serial: 2,
    };

    // 1. Edge pod enrolls with PeerRole::Edge (clientAuth-only, no DNS/IP SANs).
    let edge_req = build_enroll_req(
        &enc,
        "edge",
        Some("release-edge-0"),
        "fallback",
        vec![],
        vec![],
    );
    let edge_verified = verify_k8s_jwt_and_pop(&cfg, &edge_req, None).expect("edge enrollment");
    assert_eq!(edge_verified.role, PeerRole::Edge);
    assert_eq!(edge_verified.node_id, "release-edge-0");
    assert!(!edge_verified.role.needs_server_auth());
    assert!(edge_verified.dns_names.is_empty());
    assert!(edge_verified.ip_addrs.is_empty());
    let (edge_signed, edge_rec) = ca::sign_workload_leaf(
        &ca_root,
        &LeafCertSpec {
            serial: 2,
            role: edge_verified.role,
            node_id: &edge_verified.node_id,
            dns_names: &edge_verified.dns_names,
            ip_addrs: &edge_verified.ip_addrs,
            pubkey_sec1: &edge_req.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        },
    )
    .expect("sign edge leaf");
    let edge_principal = pki::extract_peer_principal(&edge_signed.cert_der).expect("principal");
    assert_eq!(edge_principal.role, PeerRole::Edge);
    assert_eq!(edge_principal.node_id, "release-edge-0");
    assert_eq!(edge_rec.role, PeerRole::Edge);

    // 2. All 9 HTTP gateway/service roles enroll with authorized service DNS + loopback IP SANs.
    let gateway_cases = [
        ("console", PeerRole::Console),
        ("gw-s3", PeerRole::GatewayS3),
        ("gw-table", PeerRole::GatewayTable),
        ("gw-registry", PeerRole::GatewayRegistry),
        ("gw-webdav", PeerRole::GatewayWebdav),
        ("gw-sqs", PeerRole::GatewaySqs),
        ("gw-rdb", PeerRole::GatewayRdb),
        ("gw-function", PeerRole::GatewayFunction),
        ("id-vault", PeerRole::IdVault),
    ];
    for (idx, (component, expected_role)) in gateway_cases.into_iter().enumerate() {
        let sa = format!("system:serviceaccount:gamja:release-{component}");
        let pod = format!("release-{component}-0");
        let jwt = sign_k8s_jwt(
            "k8s-sa-1",
            &enc,
            "https://kubernetes.default.svc.cluster.local",
            &sa,
            DEFAULT_K8S_ENROLL_AUDIENCE,
            Some(&pod),
        );
        let kp =
            generate_keypair_and_pop(|pk| enroll_k8s_pop_message(&jwt, pk)).expect("gw keygen");
        let dns_names = vec![
            format!("release-{component}"),
            format!("release-{component}.gamja.svc.cluster.local"),
        ];
        let ip_addrs = vec!["127.0.0.1".to_owned()];
        let req = EnrollK8sRequest {
            jwt,
            node_id: "fallback".into(),
            dns_names: dns_names.clone(),
            ip_addrs: ip_addrs.clone(),
            pubkey_sec1: kp.pubkey_sec1.clone(),
            pop_signature: kp.pop_signature.clone(),
        };
        let verified = verify_k8s_jwt_and_pop(&cfg, &req, None).expect("gw enrollment");
        assert_eq!(verified.role, expected_role);
        assert_eq!(verified.node_id, pod);
        assert!(verified.role.needs_server_auth());

        let (signed, rec) = ca::sign_workload_leaf(
            &ca_root,
            &LeafCertSpec {
                serial: 10 + idx as u64,
                role: verified.role,
                node_id: &verified.node_id,
                dns_names: &verified.dns_names,
                ip_addrs: &verified.ip_addrs,
                pubkey_sec1: &req.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now,
            },
        )
        .expect("sign gw leaf");
        assert_eq!(rec.dns_names, dns_names);
        assert_eq!(rec.ip_addrs, ip_addrs);
        assert!(
            pki::tls::server_http_mtls(
                signed.cert_pem.as_bytes(),
                kp.key_pem.as_bytes(),
                ca_root.root_cert_pem.as_bytes(),
            )
            .is_ok()
        );
    }
}

#[test]
fn k8s_enrollment_allows_verified_agent_and_autopilot_workload_sans() {
    let (cfg, enc) = test_issuer();

    let agent_req = build_enroll_req(
        &enc,
        "agent",
        Some("release-agent-0"),
        "fallback",
        vec![
            "release-agent",
            "release-agent-headless",
            "release-agent-0.release-agent-headless.gamja.svc.cluster.local",
        ],
        vec!["127.0.0.1", "::1"],
    );
    let agent = verify_k8s_jwt_and_pop(&cfg, &agent_req, None).expect("agent sans authorized");
    assert_eq!(agent.role, PeerRole::Agent);
    assert_eq!(agent.dns_names.len(), 3);
    assert_eq!(agent.ip_addrs.len(), 2);

    let autopilot_req = build_enroll_req(
        &enc,
        "autopilot",
        Some("release-autopilot-0"),
        "fallback",
        vec![
            "release-autopilot",
            "release-autopilot.gamja.svc",
            "release-autopilot.gamja.svc.cluster.local",
            "release-autopilot-0",
        ],
        vec!["127.0.0.1"],
    );
    let autopilot =
        verify_k8s_jwt_and_pop(&cfg, &autopilot_req, None).expect("autopilot sans authorized");
    assert_eq!(autopilot.role, PeerRole::Autopilot);
    assert_eq!(autopilot.dns_names.len(), 4);
}

#[test]
fn k8s_enrollment_allows_helm_agent_pod_ip_bound_to_peer_addr_and_rejects_spoofed_ips() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    let (cfg, enc) = test_issuer();
    let now = now_secs();
    let (ca_mat, _) = pki::CaAuthority::generate("cluster-helm-agent-test", now).expect("ca");
    let ca_root = crate::ca::CaRootRecord {
        cluster_id: "cluster-helm-agent-test".into(),
        root_cert_pem: ca_mat.cert_pem,
        root_key_pkcs8_der: ca_mat.key_pkcs8_der.to_vec(),
        ski: ca_mat.ski,
        ca_sha256_pin: ca_mat.sha256_pin,
        next_serial: 2,
    };

    // Exact effective inputs from deploy/helm/templates/agent-statefulset.yaml:74 + configmap.yaml:45:
    // GAMJA_NODE_ID=metadata.name, GAMJA_CERT_IPS=status.podIP, dns_names=[<fullname>-agent, <fullname>-agent-headless].
    let pod_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 1, 17));
    let helm_agent_req = build_enroll_req(
        &enc,
        "agent",
        Some("release-agent-0"),
        "release-agent-0",
        vec!["release-agent", "release-agent-headless"],
        vec!["10.244.1.17"],
    );

    // 1. Fresh Agent enrollment succeeds when the authenticated TCP peer IP matches status.podIP.
    let verified =
        verify_k8s_jwt_and_pop(&cfg, &helm_agent_req, Some(pod_ip)).expect("helm agent enroll");
    assert_eq!(verified.role, PeerRole::Agent);
    assert_eq!(verified.node_id, "release-agent-0");
    assert_eq!(
        verified.dns_names,
        vec!["release-agent", "release-agent-headless"]
    );
    assert_eq!(verified.ip_addrs, vec![pod_ip]);
    let (_, rec) = ca::sign_workload_leaf(
        &ca_root,
        &LeafCertSpec {
            serial: 2,
            role: verified.role,
            node_id: &verified.node_id,
            dns_names: &verified.dns_names,
            ip_addrs: &verified.ip_addrs,
            pubkey_sec1: &helm_agent_req.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        },
    )
    .expect("sign helm agent leaf");
    assert_eq!(rec.ip_addrs, vec!["10.244.1.17"]);

    // 2. Dual-stack IPv4-mapped IPv6 peer socket (::ffff:10.244.1.17) also binds cleanly.
    let mapped_peer = IpAddr::V6(Ipv4Addr::new(10, 244, 1, 17).to_ipv6_mapped());
    verify_k8s_jwt_and_pop(&cfg, &helm_agent_req, Some(mapped_peer))
        .expect("ipv4-mapped peer matches");

    // 3. IPv6 pod IP binds when matching the observed IPv6 peer IP.
    let pod_v6 = IpAddr::V6("fd00::17".parse::<Ipv6Addr>().unwrap());
    let helm_agent_v6_req = build_enroll_req(
        &enc,
        "agent",
        Some("release-agent-1"),
        "release-agent-1",
        vec!["release-agent", "release-agent-headless"],
        vec!["fd00::17"],
    );
    let verified_v6 = verify_k8s_jwt_and_pop(&cfg, &helm_agent_v6_req, Some(pod_v6))
        .expect("ipv6 pod ip matches");
    assert_eq!(verified_v6.ip_addrs, vec![pod_v6]);

    // 4. Fail-closed: missing peer IP, mismatched peer IP, or loopback peer IP rejects non-loopback pod IP.
    let other_pod_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 1, 18));
    let loopback_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for peer in [None, Some(other_pod_ip), Some(loopback_ip)] {
        assert!(
            matches!(
                verify_k8s_jwt_and_pop(&cfg, &helm_agent_req, peer),
                Err(Error::Unauthorized)
            ),
            "expected agent pod IP 10.244.1.17 to be rejected for peer {peer:?}"
        );
    }

    // 5. Fail-closed: spoofed non-peer IPs, unspecified/multicast IPs, and unrelated service DNS names
    //    are rejected even when the peer IP is observed.
    for spoofed_ip in ["10.96.0.1", "10.244.1.18", "0.0.0.0", "224.0.0.1"] {
        let req = build_enroll_req(
            &enc,
            "agent",
            Some("release-agent-0"),
            "release-agent-0",
            vec!["release-agent"],
            vec![spoofed_ip],
        );
        let peer_for_case = if spoofed_ip == "0.0.0.0" {
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        } else {
            Some(pod_ip)
        };
        assert!(
            matches!(
                verify_k8s_jwt_and_pop(&cfg, &req, peer_for_case),
                Err(Error::Unauthorized)
            ),
            "expected spoofed IP `{spoofed_ip}` to be rejected"
        );
    }

    let bad_dns_req = build_enroll_req(
        &enc,
        "agent",
        Some("release-agent-0"),
        "release-agent-0",
        vec!["release-controller"],
        vec!["10.244.1.17"],
    );
    assert!(matches!(
        verify_k8s_jwt_and_pop(&cfg, &bad_dns_req, Some(pod_ip)),
        Err(Error::Unauthorized)
    ));

    // 6. Fail-closed: clientAuth-only roles still reject their own peer IP.
    let edge_ip_req = build_enroll_req(
        &enc,
        "edge",
        Some("release-edge-0"),
        "release-edge-0",
        vec![],
        vec!["10.244.1.17"],
    );
    assert!(matches!(
        verify_k8s_jwt_and_pop(&cfg, &edge_ip_req, Some(pod_ip)),
        Err(Error::Unauthorized)
    ));
}

#[test]
fn k8s_enrollment_rejects_unauthorized_dns_and_ip_sans_fail_closed() {
    let (cfg, enc) = test_issuer();

    // Unrelated service names, wrong namespace, localhost, external domain, wildcard.
    let bad_dns_cases = [
        "release-controller",
        "release-controller.gamja.svc.cluster.local",
        "release-gw-table",
        "release-gw-table.gamja.svc.cluster.local",
        "release-agent-headless",
        "release-gw-s3.other-ns.svc.cluster.local",
        "localhost",
        "evil.example.com",
        "*.gamja.svc.cluster.local",
    ];
    for bad_dns in bad_dns_cases {
        let req = build_enroll_req(
            &enc,
            "gw-s3",
            Some("release-gw-s3-0"),
            "fallback",
            vec![bad_dns],
            vec![],
        );
        assert!(
            matches!(
                verify_k8s_jwt_and_pop(&cfg, &req, None),
                Err(Error::Unauthorized)
            ),
            "expected gw-s3 enrollment to reject unauthorized DNS SAN `{bad_dns}`"
        );
    }

    // Caller-supplied node_id must NOT be accepted as a DNS SAN when JWT omits pod.name.
    let spoofed_node_req = build_enroll_req(
        &enc,
        "gw-s3",
        None,
        "release-controller",
        vec!["release-controller"],
        vec![],
    );
    assert!(matches!(
        verify_k8s_jwt_and_pop(&cfg, &spoofed_node_req, None),
        Err(Error::Unauthorized)
    ));

    // Non-loopback IP SANs without a matching observed peer IP are rejected fail-closed.
    for bad_ip in ["10.96.0.1", "192.168.1.5", "0.0.0.0", "fe80::1"] {
        let req = build_enroll_req(
            &enc,
            "gw-s3",
            Some("release-gw-s3-0"),
            "fallback",
            vec!["release-gw-s3"],
            vec![bad_ip],
        );
        assert!(
            matches!(
                verify_k8s_jwt_and_pop(&cfg, &req, None),
                Err(Error::Unauthorized)
            ),
            "expected gw-s3 enrollment to reject non-loopback IP SAN `{bad_ip}`"
        );
    }

    // ClientAuth-only roles reject any DNS or IP SAN (even own service name or loopback).
    for client_only in ["edge", "gw-nfs", "csi-node", "csi-controller"] {
        let dns_req = build_enroll_req(
            &enc,
            client_only,
            Some(&format!("release-{client_only}-0")),
            "fallback",
            vec![&format!("release-{client_only}")],
            vec![],
        );
        assert!(
            matches!(
                verify_k8s_jwt_and_pop(&cfg, &dns_req, None),
                Err(Error::Unauthorized)
            ),
            "expected clientAuth-only role `{client_only}` to reject DNS SAN"
        );

        let ip_req = build_enroll_req(
            &enc,
            client_only,
            Some(&format!("release-{client_only}-0")),
            "fallback",
            vec![],
            vec!["127.0.0.1"],
        );
        assert!(
            matches!(
                verify_k8s_jwt_and_pop(&cfg, &ip_req, None),
                Err(Error::Unauthorized)
            ),
            "expected clientAuth-only role `{client_only}` to reject IP SAN"
        );
    }
}
