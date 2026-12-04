use super::{execution::method_is_idempotent, *};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, service::service_fn};
use hyper_util::rt::TokioIo;
use model::Error;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::net::TcpListener;

#[test]
fn http_client_errors_map_to_model_kinds_and_keep_messages() {
    use model::ErrorKind;
    let cases = [
        (
            HttpClientError::InvalidRequest("invalid header name".into()),
            ErrorKind::InvalidArgument,
            Some("invalid HTTP request: invalid header name"),
        ),
        (
            HttpClientError::InvalidUrl("HTTP URL missing host"),
            ErrorKind::InvalidArgument,
            Some("invalid HTTP URL: HTTP URL missing host"),
        ),
        (
            HttpClientError::BodyTooLarge(1024),
            ErrorKind::ResourceExhausted,
            Some("HTTP response exceeds 1024 byte limit"),
        ),
        (
            HttpClientError::Timeout,
            ErrorKind::OutcomeUnknown,
            Some("HTTP request timed out"),
        ),
    ];
    for (src, kind, msg) in cases {
        let err = Error::from(src);
        assert_eq!(err.kind(), kind);
        assert_eq!(err.message(), msg);
    }
    for src in [
        HttpClientError::Tls("handshake".into()),
        HttpClientError::Connect("handshake".into()),
    ] {
        let err = Error::from(src);
        assert_eq!(err.kind(), ErrorKind::Backend);
        assert!(err.to_string().contains("handshake"));
    }
    // A transport failure after the request was written may have been applied.
    let err = Error::from(HttpClientError::Transport("reset after write".into()));
    assert_eq!(err.kind(), ErrorKind::OutcomeUnknown);
    assert!(err.to_string().contains("reset after write"));
    assert!(matches!(
        Error::from(HttpClientError::Untrusted("unknown CA".into())),
        Error::Unauthorized
    ));
}

#[test]
fn delivery_semantics_are_explicit_per_variant() {
    for definite in [
        HttpClientError::InvalidRequest("x".into()),
        HttpClientError::InvalidUrl("x"),
        HttpClientError::Tls("x".into()),
        HttpClientError::Untrusted("x".into()),
        HttpClientError::Connect("x".into()),
    ] {
        assert!(!definite.maybe_delivered(), "{definite:?}");
    }
    for ambiguous in [
        HttpClientError::Timeout,
        HttpClientError::BodyTooLarge(1),
        HttpClientError::Transport("x".into()),
    ] {
        assert!(ambiguous.maybe_delivered(), "{ambiguous:?}");
        assert!(
            !matches!(Error::from(ambiguous.clone()), Error::Backend(_)),
            "{ambiguous:?} must not look like a definite server fault"
        );
    }
}

#[test]
fn reused_connection_resend_policy_follows_rfc_9110_idempotency() {
    for method in [
        Method::GET,
        Method::HEAD,
        Method::OPTIONS,
        Method::TRACE,
        Method::PUT,
        Method::DELETE,
    ] {
        assert!(method_is_idempotent(&method), "{method}");
    }
    for method in [Method::POST, Method::PATCH, Method::CONNECT] {
        assert!(!method_is_idempotent(&method), "{method}");
    }
}

#[test]
fn parse_http_url_handles_ipv4_ipv6_ports_and_rejects_invalid() {
    let p1 = parse_http_url("http://127.0.0.1:8080/v1/ask?q=1").unwrap();
    assert!(!p1.is_https);
    assert_eq!(p1.host, "127.0.0.1");
    assert_eq!(p1.port, 8080);
    assert_eq!(p1.authority, "127.0.0.1:8080");
    assert_eq!(p1.origin, "http://127.0.0.1:8080");
    assert_eq!(p1.path_and_query, "/v1/ask?q=1");

    let p2 = parse_http_url("https://[::1]:7443/api").unwrap();
    assert!(p2.is_https);
    assert_eq!(p2.host, "::1");
    assert_eq!(p2.port, 7443);
    assert_eq!(p2.authority, "[::1]:7443");

    let p3 = parse_http_url("https://openrouter.ai/api/v1/chat/completions").unwrap();
    assert!(p3.is_https);
    assert_eq!(p3.host, "openrouter.ai");
    assert_eq!(p3.port, 443);
    assert_eq!(p3.authority, "openrouter.ai");

    assert!(parse_http_url("ftp://example.com").is_err());
    assert!(parse_http_url("http://user:pass@example.com/").is_err());
    assert!(parse_http_url("http://example.com/#frag").is_err());
}

#[tokio::test]
async fn client_pools_reuses_and_enforces_body_bounds() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let acc_s = Arc::clone(&accepts);
    let srv = tokio::spawn(async move {
        loop {
            let (stream, _) = streaming::net::accept_resilient(&listener).await;
            acc_s.fetch_add(1, Ordering::SeqCst);
            let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                let close = req.uri().path() == "/close";
                let big = req.uri().path() == "/big";
                let body = if big {
                    Bytes::from(vec![b'x'; 2048])
                } else {
                    req.into_body().collect().await.unwrap().to_bytes()
                };
                let mut resp = Response::new(Full::new(body));
                if close {
                    resp.headers_mut()
                        .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                }
                Ok::<_, std::convert::Infallible>(resp)
            });
            tokio::spawn(async move {
                let _ = crate::http_server::hardened_http1_builder()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let client = HttpClient::new(HttpClientConfig {
        tls: TlsMode::PlaintextOnly,
        max_response_bytes: 1024,
        ..HttpClientConfig::default()
    })
    .unwrap();
    let base = format!("http://{addr}");

    let r1 = client
        .send(HttpRequest::post(format!("{base}/echo")).body(Bytes::from_static(b"one")))
        .await
        .unwrap();
    let r2 = client
        .send(HttpRequest::post(format!("{base}/echo")).body(Bytes::from_static(b"two")))
        .await
        .unwrap();
    assert_eq!(r1.body.as_ref(), b"one");
    assert_eq!(r2.body.as_ref(), b"two");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    let r3 = client
        .send(HttpRequest::post(format!("{base}/close")).body(Bytes::from_static(b"three")))
        .await
        .unwrap();
    assert_eq!(r3.body.as_ref(), b"three");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    let r4 = client
        .send(HttpRequest::post(format!("{base}/echo")).body(Bytes::from_static(b"four")))
        .await
        .unwrap();
    assert_eq!(r4.body.as_ref(), b"four");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);

    let err = client
        .send(HttpRequest::get(format!("{base}/big")))
        .await
        .unwrap_err();
    assert!(matches!(err, HttpClientError::BodyTooLarge(1024)));

    srv.abort();
}
