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

#[test]
fn proxy_networks_are_explicit_and_still_require_forwarded_https() {
    let mut config = Config::new("https://storage.example.com").unwrap();
    let ingress = "10.244.4.19".parse().unwrap();
    assert!(!config.accepts_transport(ingress, Some("https")));
    config.network.trusted_proxy_cidrs = vec![
        "10.244.4.0/24".parse().unwrap(),
        "fd00:42::/64".parse().unwrap(),
    ];
    config.validate().unwrap();
    assert!(config.accepts_transport(ingress, Some("https")));
    assert!(!config.accepts_transport(ingress, None));
    assert!(!config.accepts_transport(ingress, Some("http")));
    assert!(!config.accepts_transport("10.244.5.19".parse().unwrap(), Some("https")));
    assert!(config.accepts_transport("fd00:42::3".parse().unwrap(), Some("https")));
    assert!(!config.accepts_transport("fd00:43::3".parse().unwrap(), Some("https")));
    let local = "127.0.0.1".parse().unwrap();
    assert!(config.accepts_transport(local, None));
    config.network.trusted_proxy_ips.push(local);
    assert!(!config.accepts_transport(local, None));
    assert!(config.accepts_transport(local, Some("https")));
    config.network.trusted_proxy_cidrs = vec!["10.244.4.0/24".parse().unwrap(); 17];
    assert!(config.validate().is_err());
}

#[tokio::test]
async fn in_process_buffered_http_request_preserves_transport_origin_and_status() {
    let mut cfg = Config::new("http://127.0.0.1:8080").unwrap();
    cfg.network.allow_insecure_loopback = true;
    let authority = Authority::new(crate::test_support::mem_tables(), cfg)
        .await
        .unwrap();

    // Untrusted non-loopback peer is rejected with 403.
    let untrusted = Request::builder()
        .method(Method::GET)
        .uri("/auth/status")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = authority
        .handle_buffered_http_request(untrusted, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Loopback GET /auth/status succeeds in-process with security headers intact.
    let ok_req = Request::builder()
        .method(Method::GET)
        .uri("/auth/status")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = authority
        .handle_buffered_http_request(ok_req, IpAddr::V4(Ipv4Addr::LOCALHOST))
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
        .handle_buffered_http_request(bad_origin, IpAddr::V4(Ipv4Addr::LOCALHOST))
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
        let resp = authority
            .handle_buffered_http_request(req, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await;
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
