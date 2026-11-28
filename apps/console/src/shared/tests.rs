use super::{
    auth_gate::{
        check_owner_or_admin, ct_eq, eval_effective_rules, glob_match, request_cookie,
        rules_can_attempt, verify_mutation_csrf, verify_mutation_origin,
    },
    error_mapper::{ConsoleErrorMapper, UserApiError},
    proxy_transport::ProxyTransport,
    response_helpers::{
        parse_bounded_limit, parse_optional_json, parse_query, parse_seq_limit_query, query_param,
    },
    validate_segment_id,
};
use auth::rbac::range::EffectiveRule;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use model::Error;
use serde::Deserialize;
use std::time::Duration;
use tokio::net::TcpListener;

#[test]
fn console_error_mapper_maps_core_and_user_errors_consistently() {
    assert_eq!(
        ConsoleErrorMapper::status_code(&Error::Unauthorized),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ConsoleErrorMapper::status_code(&Error::NotFound),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        ConsoleErrorMapper::status_code(&Error::InvalidArgument("bad")),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ConsoleErrorMapper::status_code(&Error::Conflict("dup".into())),
        StatusCode::CONFLICT
    );
    assert_eq!(
        ConsoleErrorMapper::status_code(&Error::ResourceExhausted("busy".into())),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        ConsoleErrorMapper::status_code(&Error::Io(std::io::Error::other("io"))),
        StatusCode::SERVICE_UNAVAILABLE
    );

    let forbidden = ConsoleErrorMapper::user_to_response(&UserApiError::Forbidden("nope"));
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        forbidden.headers().get("x-frame-options").unwrap(),
        &HeaderValue::from_static("DENY")
    );

    let core_err = ConsoleErrorMapper::user_to_response(&UserApiError::Core(Error::NotFound));
    assert_eq!(core_err.status(), StatusCode::NOT_FOUND);

    assert!(ConsoleErrorMapper::map_authority_status(StatusCode::OK).is_ok());
    assert!(matches!(
        ConsoleErrorMapper::map_authority_status(StatusCode::FORBIDDEN),
        Err(UserApiError::Forbidden(_))
    ));
    assert!(matches!(
        ConsoleErrorMapper::map_authority_status(StatusCode::NOT_FOUND),
        Err(UserApiError::Core(Error::NotFound))
    ));
    assert!(matches!(
        ConsoleErrorMapper::map_authority_status(StatusCode::TOO_MANY_REQUESTS),
        Err(UserApiError::Core(Error::ResourceExhausted(_)))
    ));
}

#[test]
fn query_pagination_and_segment_helpers_enforce_bounds() {
    let params = parse_query("since_seq=42&limit=25&bucket=logs&empty=");
    assert_eq!(parse_seq_limit_query(&params, 50), (42, 25));
    assert_eq!(query_param(&params, "bucket"), Some("logs"));
    assert_eq!(query_param(&params, "empty"), None);
    assert_eq!(query_param(&params, "missing"), None);

    let fallback_params = parse_query("since_seq=bad&limit=nope");
    assert_eq!(parse_seq_limit_query(&fallback_params, 50), (0, 50));

    assert_eq!(
        parse_bounded_limit(None, 100, 1024, "limit must be within 1..=1024").unwrap(),
        100
    );
    assert!(parse_bounded_limit(Some(0), 100, 1024, "limit must be within 1..=1024").is_err());
    assert!(parse_bounded_limit(Some(1025), 100, 1024, "limit must be within 1..=1024").is_err());

    assert!(validate_segment_id("valid-id_1.0").is_ok());
    assert!(validate_segment_id("").is_err());
    assert!(validate_segment_id("bad/id").is_err());

    #[derive(Default, Deserialize, PartialEq, Debug)]
    struct Opt {
        flag: bool,
    }
    assert_eq!(
        parse_optional_json::<Opt>(b"   \n").unwrap(),
        Opt { flag: false }
    );
    assert_eq!(
        parse_optional_json::<Opt>(br#"{"flag":true}"#).unwrap(),
        Opt { flag: true }
    );
}

#[test]
fn auth_gate_and_rbac_helpers_enforce_boundaries() {
    let mut headers = HeaderMap::new();
    headers.insert("origin", HeaderValue::from_static("https://console.local"));
    headers.insert(
        "cookie",
        HeaderValue::from_static("other=1; gamja_session=tok123"),
    );
    headers.insert("x-csrf-token", HeaderValue::from_static("csrf-abc"));

    assert_eq!(
        request_cookie(&headers, "gamja_session").as_deref(),
        Some("tok123")
    );
    assert!(verify_mutation_origin(&Method::POST, &headers, "https://console.local").is_ok());
    assert!(verify_mutation_origin(&Method::POST, &headers, "https://evil.local").is_err());
    assert!(verify_mutation_origin(&Method::GET, &headers, "https://evil.local").is_ok());
    assert!(verify_mutation_csrf(&Method::POST, &headers, "csrf-abc").is_ok());
    assert!(verify_mutation_csrf(&Method::POST, &headers, "csrf-wrong").is_err());
    assert!(ct_eq(b"secret", b"secret"));
    assert!(!ct_eq(b"secret", b"secrex"));

    assert!(check_owner_or_admin(false, "alice", "alice", "denied").is_ok());
    assert!(check_owner_or_admin(true, "bob", "alice", "denied").is_ok());
    assert!(matches!(
        check_owner_or_admin(false, "bob", "alice", "denied"),
        Err(UserApiError::Forbidden("denied"))
    ));

    let rules = vec![
        EffectiveRule {
            effect: "allow".into(),
            resource: "tables".into(),
            action: "*".into(),
            object: "app-*".into(),
            source: "role:dev".into(),
        },
        EffectiveRule {
            effect: "deny".into(),
            resource: "tables".into(),
            action: "delete".into(),
            object: "app-prod".into(),
            source: "role:dev".into(),
        },
    ];
    assert!(glob_match("app-*", "app-dev"));
    assert!(eval_effective_rules(&rules, "tables", "query", "app-prod"));
    assert!(!eval_effective_rules(
        &rules, "tables", "delete", "app-prod"
    ));
    assert!(rules_can_attempt(&rules, "tables", "create"));
}

#[tokio::test]
async fn proxy_transport_forwards_buffered_http1_requests() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let svc = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let mut resp = Response::new(Full::new(body));
            resp.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            Ok::<_, std::convert::Infallible>(resp)
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
            .await;
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri("/ping")
        .header(http::header::HOST, "127.0.0.1")
        .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
        .unwrap();
    let (status, ct, body) = ProxyTransport::send_buffered_tcp(
        addr,
        Some(Duration::from_secs(2)),
        Duration::from_secs(2),
        req,
        1024,
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct, HeaderValue::from_static("application/json"));
    assert_eq!(body.as_ref(), br#"{"ok":true}"#);

    let _ = server.await;
}
