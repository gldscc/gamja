use super::front_door::FrontDoorTransport;
use crate::{Authority, Config};
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn dav_dispatch_and_deadline_match_the_mount_segment() {
    for (path, is_dav, seconds) in [
        ("/", false, 10),
        ("/dav", true, 600),
        ("/dav/", true, 600),
        ("/dav/file", true, 600),
        ("/dav-other", false, 10),
        ("/dav2", false, 10),
    ] {
        assert_eq!(super::is_dav_path(path), is_dav, "{path}");
        assert_eq!(
            Authority::request_timeout(path),
            std::time::Duration::from_secs(seconds),
            "{path}"
        );
    }
}

const LOOPBACK: FrontDoorTransport =
    FrontDoorTransport::direct_plaintext(IpAddr::V4(Ipv4Addr::LOCALHOST));

#[tokio::test]
async fn in_process_buffered_http_request_preserves_transport_origin_and_status() {
    let mut cfg = Config::new("http://127.0.0.1:8080").unwrap();
    cfg.network.allow_insecure_loopback = true;
    let authority = Authority::new(crate::test_support::mem_tables(), cfg)
        .await
        .unwrap();

    // A plaintext non-loopback peer is rejected with 403; so is an unresolved transport.
    let untrusted = Request::builder()
        .method(Method::GET)
        .uri("/auth/status")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = authority
        .handle_buffered_http_request(
            untrusted,
            FrontDoorTransport::direct_plaintext(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let unresolved = Request::builder()
        .method(Method::GET)
        .uri("/auth/status")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = authority
        .handle_buffered_http_request(unresolved, FrontDoorTransport::default())
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // A resolved policy context alone cannot admit a local plaintext fixture.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/status")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = authority
        .handle_buffered_http_request(
            req,
            FrontDoorTransport::resolved(LOOPBACK.source_ip, Some(false)),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // A resolved HTTPS transport (verified Edge `X-Forwarded-Proto: https`) is admitted.
    let https = Request::builder()
        .method(Method::GET)
        .uri("/auth/status")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = authority
        .handle_buffered_http_request(
            https,
            FrontDoorTransport::resolved(
                Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))),
                Some(true),
            ),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Loopback GET /auth/status succeeds in-process with security headers intact.
    let ok_req = Request::builder()
        .method(Method::GET)
        .uri("/auth/status")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = authority
        .handle_buffered_http_request(ok_req, LOOPBACK)
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(http::header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["rbac_configured"], serde_json::json!(false));

    // POST to /auth/logout without matching Origin header is rejected with 401.
    let bad_origin = Request::builder()
        .method(Method::POST)
        .uri("/auth/logout")
        .header("origin", "http://evil.example")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = authority
        .handle_buffered_http_request(bad_origin, LOOPBACK)
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn scim_v2_dispatch_is_gated_behind_scim_admin_feature() {
    let mut cfg = Config::new("http://127.0.0.1:8080").unwrap();
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.scim.enabled = true;
    cfg.providers.scim.static_bearer_token = Some(zeroize::Zeroizing::new(
        "scim-test-bearer-token-123456".into(),
    ));
    let authority = Authority::new(crate::test_support::mem_tables(), cfg)
        .await
        .unwrap();

    for path in ["/scim/v2/Users", "/scim/v2/Groups"] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header("authorization", "Bearer scim-test-bearer-token-123456")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = authority.handle_buffered_http_request(req, LOOPBACK).await;
        #[cfg(feature = "scim-admin")]
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "{path} must serve with scim-admin"
        );
        #[cfg(not(feature = "scim-admin"))]
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "{path} must fail closed with 404 without scim-admin"
        );
    }
}
