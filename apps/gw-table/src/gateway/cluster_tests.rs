//! gw-table over cluster HTTP/2 mTLS: the shared listener contract (SigV4 `:authority` without
//! `Host`, `Host`/`:authority` mismatch `400`, unauthorized `PeerRole` `403`) and edge-only
//! forwarded-header trust.

use super::router::{GatewayApp, GatewayLimits, serve_http_with_drain_timeout};
use crate::{
    admission::TableAdmissionController,
    auth_sigv4::{SigV4Request, SigV4Verifier, TableAuthContext},
    test_support::{MapCluster, StubPort},
};
use gateway_kit::http::test_support::{
    ClusterTestPki, SignedCall, assert_cluster_api_contract, signed_h2_request,
    static_key_authority,
};
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig};
use http::{Method, StatusCode};
use pki::PeerRole;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

#[tokio::test]
async fn cluster_h2_listener_contract() {
    let (authority, ak, sk) = static_key_authority(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"},{"Effect":"Deny","Action":"dynamodb:DeleteTable","Resource":"*"}]}"#,
    )
    .await;
    let backend = MapCluster::<StubPort>::empty();
    let adm = Arc::new(TableAdmissionController::new(4 * 1024 * 1024, 0, 0, 5).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(16),
    )
    .unwrap();
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let app = GatewayApp::new(
        backend.clone(),
        backend.clone(),
        backend,
        adm,
        plane,
        verifier,
        GatewayLimits::new(4096, Duration::from_secs(30)),
    );
    let pki = ClusterTestPki::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(serve_http_with_drain_timeout(
        listener,
        Some(pki.slot(PeerRole::GatewayTable, "gw-table-0")),
        app,
        8,
        Duration::from_secs(5),
        Duration::from_millis(200),
        stop_rx,
    ));
    let call = SignedCall {
        method: Method::POST,
        path: "/",
        service: "dynamodb",
        region: "us-east-1",
        headers: &[
            ("x-amz-target", "DynamoDB_20120810.ListTables"),
            ("content-type", "application/x-amz-json-1.0"),
        ],
        body: b"{}",
    };
    assert_cluster_api_contract(
        &pki,
        addr,
        PeerRole::Edge,
        PeerRole::GatewayS3,
        || signed_h2_request(addr.port(), &ak, &sk, &call),
        |resp| resp.status() == StatusCode::OK,
    )
    .await;

    // gw-function -> gw-table: the `ClusterHttpClient` gw-function dials with, as
    // `PeerRole::GatewayFunction`, against the real gw-table listener and allowlist.
    let function = ClusterHttpClient::new(
        Some(pki.slot(PeerRole::GatewayFunction, "gw-function-0")),
        ClusterHttpClientConfig::default(),
    );
    let mut req = signed_h2_request(addr.port(), &ak, &sk, &call);
    *req.version_mut() = http::Version::HTTP_11;
    let resp = function.send(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // A real signed denial on the Edge-only trusted correlation path.
    use gateway_kit::http::test_support::{
        assert_authorizer_request_id, attach_edge_request_id, h2_send,
    };
    let edge = pki.slot(PeerRole::Edge, "request-id-edge");
    let denied_call = SignedCall {
        method: Method::POST,
        path: "/",
        service: "dynamodb",
        region: "us-east-1",
        headers: &[
            ("x-amz-target", "DynamoDB_20120810.DeleteTable"),
            ("content-type", "application/x-amz-json-1.0"),
        ],
        body: br#"{"TableName":"protected"}"#,
    };
    let mut denied = signed_h2_request(addr.port(), &ak, &sk, &denied_call);
    let id = attach_edge_request_id(&mut denied);
    let capture = model::log::LogCapture::new(model::log::LogLevel::Debug);
    let denied = h2_send(&edge, addr, denied).await;
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST, "{denied:?}");
    assert_eq!(denied.headers()["x-amzn-requestid"], id.as_str());
    let body: serde_json::Value = serde_json::from_slice(denied.body()).unwrap();
    assert_eq!(body["RequestId"], id);
    assert!(
        body["__type"]
            .as_str()
            .unwrap()
            .ends_with("AccessDeniedException")
    );
    assert_authorizer_request_id(&capture, &id, "dynamodb:DeleteTable", None);

    let _ = stop_tx.send(true);
    let _ = server.await;
}

#[tokio::test]
async fn edge_principal_forwarded_headers_populate_aws_secure_transport_and_source_ip() {
    use crate::auth_sigv4::{SigV4Credentials, sign_v4};
    use contracts::{table::PlatformTableClient, test_support::MemTable};
    use std::net::{IpAddr, Ipv4Addr};

    let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    let mut auth_cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("GwTable-Proxy-Test-1234!".into()));
    let authority = auth::Authority::new(tables, auth_cfg).await.unwrap();
    let sess = authority
        .local_login(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "admin",
            zeroize::Zeroizing::new("GwTable-Proxy-Test-1234!".into()),
        )
        .await
        .unwrap();
    let created = authority
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "https-ip-key".into(),
                description: "requires SecureTransport + SourceIp".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:ListTables","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"},"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}]}"#
                        .into(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();

    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let principal = |role| pki::PeerPrincipal {
        fingerprint: [7; 16],
        role,
        node_id: "peer-0".into(),
    };
    let edge = principal(pki::PeerRole::Edge);
    let function = principal(pki::PeerRole::GatewayFunction);
    let body = b"{}";
    let amz_date = "20260410T120000Z";
    let now_secs = auth::sigv4::parse_amz_date(amz_date, &amz_date[..8]).unwrap();
    let authz_hdr = sign_v4(
        SigV4Credentials {
            access_key: &created.access_key,
            secret_key: created.secret_access_key.expose_secret(),
            region: "us-east-1",
            service: "dynamodb",
        },
        "POST",
        "/",
        "localhost",
        amz_date,
        Some("DynamoDB_20120810.ListTables"),
        body,
    );
    let payload_hash = crate::auth_sigv4::sha256_hex(body);
    let mut headers = http::HeaderMap::new();
    headers.insert("host", "localhost".parse().unwrap());
    headers.insert(
        contracts::headers::amz::CONTENT_SHA256,
        payload_hash.parse().unwrap(),
    );
    headers.insert(contracts::headers::amz::DATE, amz_date.parse().unwrap());
    headers.insert(
        contracts::headers::amz::TARGET,
        "DynamoDB_20120810.ListTables".parse().unwrap(),
    );
    headers.insert(http::header::AUTHORIZATION, authz_hdr.parse().unwrap());
    headers.insert("x-forwarded-proto", "https".parse().unwrap());
    headers.insert("x-forwarded-for", "203.0.113.44".parse().unwrap());

    let sig_req = SigV4Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &headers,
        body,
    };

    // 1. Edge-forwarded client IP is honored: aws:SecureTransport=true, SourceIp=203.0.113.44.
    let ok_transport = verifier.resolve_edge_transport(
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
        Some(&edge),
        &headers,
    );
    assert_eq!(ok_transport.secure_transport, Some(true));
    assert_eq!(
        ok_transport.source_ip,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44)))
    );
    verifier
        .verify_and_authorize_ctx_at(
            sig_req,
            "dynamodb:ListTables",
            None,
            false,
            &TableAuthContext {
                source_ip: ok_transport.source_ip,
                secure_transport: ok_transport.secure_transport,
                ..Default::default()
            },
            now_secs,
        )
        .await
        .expect("edge-forwarded HTTPS + matching source IP must allow");

    // 2. A non-edge mTLS peer spoofing X-Forwarded-For/-Proto is ignored -> DENY on SourceIp.
    let untrusted = verifier.resolve_edge_transport(
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
        Some(&function),
        &headers,
    );
    assert_eq!(untrusted.secure_transport, Some(true));
    assert_eq!(
        untrusted.source_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))
    );
    assert!(
        verifier
            .verify_and_authorize_ctx_at(
                sig_req,
                "dynamodb:ListTables",
                None,
                false,
                &TableAuthContext {
                    source_ip: untrusted.source_ip,
                    secure_transport: untrusted.secure_transport,
                    ..Default::default()
                },
                now_secs,
            )
            .await
            .is_err()
    );
}
