#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::{
    auth_gate::{
        check_owner_or_admin, ct_eq, eval_effective_rules, glob_match, request_cookie,
        rules_can_attempt, verify_mutation_csrf, verify_mutation_origin,
    },
    error_mapper::{ConsoleErrorMapper as M, UserApiError},
    http::{
        parse_bounded_limit, parse_optional_json, parse_query, parse_seq_limit_query, query_param,
    },
    validate_segment_id,
};
use auth::rbac::range::EffectiveRule;
use bytes::Bytes;
use contracts::{StateCondition, StateMutation, StatePage, StateStore, StateValue};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode as S};
use http_body_util::{BodyExt, Full};
use model::{ChunkId, Error, Result};
use parking_lot::Mutex;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

pub(crate) struct TestStateStore {
    allow_saves: Option<usize>,
    saves: AtomicUsize,
    fail_removes: bool,
    data: Mutex<BTreeMap<String, Vec<u8>>>,
}
impl TestStateStore {
    pub(crate) fn mem() -> Self {
        Self {
            allow_saves: None,
            saves: 0.into(),
            fail_removes: false,
            data: Default::default(),
        }
    }
    pub(crate) fn failing() -> Self {
        Self::fail_after_saves(0)
    }
    pub(crate) fn fail_after_saves(n: usize) -> Self {
        Self {
            allow_saves: Some(n),
            saves: 0.into(),
            fail_removes: true,
            data: Default::default(),
        }
    }
}
impl StateStore for TestStateStore {
    fn load(&self, k: &str) -> Result<Option<StateValue>> {
        Ok(self.data.lock().get(k).cloned().map(Bytes::from))
    }
    fn save(&self, k: &str, b: &[u8]) -> Result<()> {
        if self
            .allow_saves
            .is_some_and(|l| self.saves.fetch_add(1, Ordering::SeqCst) >= l)
        {
            return Err(Error::Io(std::io::Error::other("injected save failure")));
        }
        self.data.lock().insert(k.into(), b.to_vec());
        Ok(())
    }
    fn remove(&self, k: &str) -> Result<()> {
        if self.fail_removes {
            return Err(Error::Io(std::io::Error::other("injected remove failure")));
        }
        self.data.lock().remove(k);
        Ok(())
    }
    fn list(&self, pfx: &str, after: Option<&str>, lim: usize) -> Result<StatePage> {
        let g = self.data.lock();
        let mut keys: Vec<_> = g
            .keys()
            .filter(|k| k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a))
            .take(lim.saturating_add(1))
            .cloned()
            .collect();
        let next_cursor = (keys.len() > lim)
            .then(|| {
                keys.pop();
                keys.last().cloned()
            })
            .flatten();
        Ok(StatePage { keys, next_cursor })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        if self.allow_saves.is_some() {
            return Err(Error::Io(std::io::Error::other("injected apply failure")));
        }
        let mut g = self.data.lock();
        for c in changes {
            let cur = g.get(&c.key);
            let ok = match c.condition {
                StateCondition::Any => true,
                StateCondition::Missing => cur.is_none(),
                StateCondition::Revision(r) => cur.is_some_and(|v| ChunkId::from_bytes(v) == r),
            };
            if !ok {
                return Err(Error::Conflict("CAS".into()));
            }
        }
        for c in changes {
            if let Some(v) = &c.value {
                g.insert(c.key.clone(), v.clone());
            } else {
                g.remove(&c.key);
            }
        }
        Ok(())
    }
}

async fn send_buf(
    client: &transport::http_client::HttpClient,
    addr: SocketAddr,
    m: Method,
    uri: &str,
    body: &'static [u8],
) -> (S, HeaderValue, Bytes) {
    let req = transport::http_client::HttpRequest::new(m, format!("http://{addr}{uri}"))
        .body(Bytes::from_static(body));
    let resp = client.send(req).await.unwrap();
    let ct = resp
        .headers
        .get(http::header::CONTENT_TYPE)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("application/json; charset=utf-8"));
    (resp.status, ct, resp.body)
}

#[test]
fn error_mapper_query_and_auth_gate_helpers_enforce_boundaries() {
    for (err, code) in [
        (Error::Unauthorized, S::UNAUTHORIZED),
        (Error::NotFound, S::NOT_FOUND),
        (Error::InvalidArgument("bad".into()), S::BAD_REQUEST),
        (Error::Conflict("dup".into()), S::CONFLICT),
        (
            Error::ResourceExhausted("busy".into()),
            S::TOO_MANY_REQUESTS,
        ),
        (
            Error::Io(std::io::Error::other("io")),
            S::SERVICE_UNAVAILABLE,
        ),
    ] {
        assert_eq!(M::to_response(&err).status(), code);
    }
    let quarantined =
        M::user_to_response(&UserApiError::Core(contracts::QuarantineSet::denied_error()));
    assert_eq!(quarantined.status(), S::FORBIDDEN);
    assert!(
        quarantined
            .headers()
            .get("content-security-policy")
            .is_some()
            && quarantined.headers().get("x-frame-options")
                == Some(&HeaderValue::from_static("DENY"))
    );
    let forb = M::user_to_response(&UserApiError::Forbidden("nope"));
    assert!(
        forb.status() == S::FORBIDDEN
            && forb.headers().get("x-frame-options") == Some(&HeaderValue::from_static("DENY"))
            && M::user_to_response(&UserApiError::Core(Error::NotFound)).status() == S::NOT_FOUND
            && M::map_authority_status(S::OK).is_ok()
            && matches!(
                M::map_authority_status(S::FORBIDDEN),
                Err(UserApiError::Forbidden(_))
            )
            && matches!(
                M::map_authority_status(S::NOT_FOUND),
                Err(UserApiError::Core(Error::NotFound))
            )
            && matches!(
                M::map_authority_status(S::TOO_MANY_REQUESTS),
                Err(UserApiError::Core(Error::ResourceExhausted(_)))
            )
    );

    let p = parse_query("since_seq=42&limit=25&bucket=logs&empty=");
    #[derive(Default, Deserialize, PartialEq, Debug)]
    struct Opt {
        flag: bool,
    }
    assert!(
        parse_seq_limit_query(&p, 50) == (42, 25)
            && query_param(&p, "bucket") == Some("logs")
            && query_param(&p, "empty").is_none()
            && query_param(&p, "missing").is_none()
            && parse_seq_limit_query(&parse_query("since_seq=bad&limit=nope"), 50) == (0, 50)
            && parse_bounded_limit(None, 100, 1024, "b").unwrap() == 100
            && parse_bounded_limit(Some(0), 100, 1024, "b").is_err()
            && parse_bounded_limit(Some(1025), 100, 1024, "b").is_err()
            && validate_segment_id("valid-id_1.0").is_ok()
            && validate_segment_id("").is_err()
            && validate_segment_id("bad/id").is_err()
            && parse_optional_json::<Opt>(b" \n").unwrap() == Opt { flag: false }
            && parse_optional_json::<Opt>(br#"{"flag":true}"#).unwrap() == Opt { flag: true }
    );

    let mut hdr = HeaderMap::new();
    for (k, v) in [
        ("origin", "https://console.local"),
        ("cookie", "other=1; gamja_session=tok123"),
        ("x-csrf-token", "csrf-abc"),
    ] {
        hdr.insert(k, HeaderValue::from_static(v));
    }
    let r = |e: &str, a: &str, o: &str| EffectiveRule {
        effect: e.into(),
        resource: "tables".into(),
        action: a.into(),
        object: o.into(),
        source: "role:dev".into(),
    };
    let rules = vec![r("allow", "*", "app-*"), r("deny", "delete", "app-prod")];
    assert!(
        request_cookie(&hdr, "gamja_session").as_deref() == Some("tok123")
            && verify_mutation_origin(&Method::POST, &hdr, "https://console.local").is_ok()
            && verify_mutation_origin(&Method::POST, &hdr, "https://evil.local").is_err()
            && verify_mutation_origin(&Method::GET, &hdr, "https://evil.local").is_ok()
            && verify_mutation_csrf(&Method::POST, &hdr, "csrf-abc").is_ok()
            && verify_mutation_csrf(&Method::POST, &hdr, "bad").is_err()
            && ct_eq(b"secret", b"secret")
            && !ct_eq(b"secret", b"secrex")
            && check_owner_or_admin(false, "a", "a", "d").is_ok()
            && check_owner_or_admin(true, "b", "a", "d").is_ok()
            && matches!(
                check_owner_or_admin(false, "b", "a", "d"),
                Err(UserApiError::Forbidden("d"))
            )
            && glob_match("app-*", "app-dev")
            && eval_effective_rules(&rules, "tables", "query", "app-prod")
            && !eval_effective_rules(&rules, "tables", "delete", "app-prod")
            && rules_can_attempt(&rules, "tables", "create")
    );
}

#[tokio::test]
async fn proxy_transport_pools_reuses_and_retries_stale_connections() {
    let client =
        transport::http_client::HttpClient::new(transport::http_client::HttpClientConfig {
            tls: transport::http_client::TlsMode::PlaintextOnly,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(2),
            max_response_bytes: 1024,
            ..transport::http_client::HttpClientConfig::default()
        })
        .unwrap();
    let (l, acc) = (
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        Arc::new(AtomicUsize::new(0)),
    );
    let (addr, acc_s) = (l.local_addr().unwrap(), Arc::clone(&acc));
    let srv = tokio::spawn(async move {
        while let Ok((stream, _)) = l.accept().await {
            acc_s.fetch_add(1, Ordering::SeqCst);
            let svc =
                hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| async move {
                    let close = req.uri().path() == "/close";
                    let mut resp = Response::new(Full::new(
                        req.into_body().collect().await.unwrap().to_bytes(),
                    ));
                    resp.headers_mut().insert(
                        http::header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    if close {
                        resp.headers_mut()
                            .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                    }
                    Ok::<_, std::convert::Infallible>(resp)
                });
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    for p in [br#"{"seq":1}"#.as_slice(), br#"{"seq":2}"#.as_slice()] {
        let (st, ct, body) = send_buf(&client, addr, Method::POST, "/echo", p).await;
        assert!(st == S::OK && ct == "application/json" && body.as_ref() == p);
    }
    assert!(
        acc.load(Ordering::SeqCst) == 1
            && send_buf(&client, addr, Method::POST, "/close", b"3")
                .await
                .2
                .as_ref()
                == b"3"
            && acc.load(Ordering::SeqCst) == 1
            && send_buf(&client, addr, Method::POST, "/echo", b"4")
                .await
                .2
                .as_ref()
                == b"4"
            && acc.load(Ordering::SeqCst) == 2
    );
    srv.abort();

    // Retry once on a stale pooled connection. The server reads the request
    // before closing, so only an idempotent method may be replayed
    // (RFC 9110 section 9.2.2); PUT exercises the replay path.
    let (l2, ac2) = (
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        Arc::new(AtomicUsize::new(0)),
    );
    let (a2, ac2_s) = (l2.local_addr().unwrap(), Arc::clone(&ac2));
    let s2 = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        for (i, rep) in [
            (
                0,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nfirst",
            ),
            (
                1,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nretry",
            ),
        ] {
            let (mut st, _) = l2.accept().await.unwrap();
            ac2_s.fetch_add(1, Ordering::SeqCst);
            let _ = st.read(&mut buf).await.unwrap();
            st.write_all(rep).await.unwrap();
            if i == 0 {
                let _ = st.read(&mut buf).await;
            }
        }
    });
    assert!(
        send_buf(&client, a2, Method::POST, "/one", b"p1")
            .await
            .2
            .as_ref()
            == b"first"
            && send_buf(&client, a2, Method::PUT, "/two", b"p2")
                .await
                .2
                .as_ref()
                == b"retry"
            && ac2.load(Ordering::SeqCst) == 2
    );
    let _ = s2.await;
}
