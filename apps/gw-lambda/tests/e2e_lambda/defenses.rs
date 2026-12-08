use super::{
    CREATED, OK, SIMPLE, X_AMZ_FUNCTION_ERROR, X_AMZN_ERROR_TYPE,
    support::{FUNCTIONS, Fixture, PassRole, ROLE, assert_status, json_body, zip},
};
use function::aws::wire::X_AMZN_REQUEST_ID;
use http::{Method, header::AUTHORIZATION};
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::{sleep, timeout},
};
use transport::http_client::HttpRequest;

#[tokio::test]
async fn memory_failures_leave_http_gateway_ready_for_healthy_invocations() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    for (name, source) in [
        (
            "heap",
            "exports.handler = () => { const a = new Array(1e7).fill(1.5); globalThis.b = a.concat(a,a,a,a,a,a,a,a,a,a,a); const k = []; for (;;) k.push({}); };",
        ),
        (
            "typed-array",
            "exports.handler = () => new Uint8Array(512 * 1024 * 1024).length;",
        ),
        (
            "wasm",
            "exports.handler = () => new WebAssembly.Memory({initial: 8192});",
        ),
        ("healthy", SIMPLE),
    ] {
        let created = fixture
            .request(
                Method::POST,
                FUNCTIONS,
                Some(json!({
                    "FunctionName": name, "Runtime": "nodejs22.x", "Handler": "index.handler",
                    "Role": ROLE, "MemorySize": 128, "Timeout": 10,
                    "Code": {"ZipFile": zip(&[("index.js", source)])},
                })),
                &[],
            )
            .await;
        assert_status(&created, CREATED);
        let outcome = fixture
            .request(
                Method::POST,
                &format!("{FUNCTIONS}/{name}/invocations"),
                Some(json!({})),
                &[],
            )
            .await;
        assert_status(&outcome, OK);
        if name == "healthy" {
            assert!(!outcome.headers.contains_key(X_AMZ_FUNCTION_ERROR));
            assert_eq!(json_body(&outcome), true);
        } else {
            assert_eq!(outcome.headers[X_AMZ_FUNCTION_ERROR], "Unhandled");
            let error = json_body(&outcome);
            assert_ne!(error["errorType"], "Sandbox.Timedout", "{name}: {error}");
            if name == "heap" {
                assert_eq!(error["errorType"], "Sandbox.OutOfMemory");
            }
        }
    }
}

/// Send only headers. Hyper sends 100 Continue when the gateway first polls the body.
async fn begin_body(
    fixture: &Fixture,
    request: &HttpRequest,
    path: &str,
    length: Option<usize>,
) -> BufReader<TcpStream> {
    let mut stream = TcpStream::connect(fixture.addr()).await.unwrap();
    let mut head = format!(
        "{} {path} HTTP/1.1\r\nHost: {}\r\nExpect: 100-continue\r\n",
        request.method,
        fixture.addr()
    );
    if let Some(length) = length {
        head.push_str(&format!("Content-Length: {length}\r\n"));
    } else {
        head.push_str("Transfer-Encoding: chunked\r\n");
    }
    for (name, value) in &request.headers {
        if name != http::header::HOST {
            head.push_str(&format!("{name}: {}\r\n", value.to_str().unwrap()));
        }
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    BufReader::new(stream)
}

async fn read_head(stream: &mut BufReader<TcpStream>) -> (String, http::HeaderMap) {
    timeout(Duration::from_secs(3), async {
        let mut status = String::new();
        assert_ne!(stream.read_line(&mut status).await.unwrap(), 0);
        let mut headers = http::HeaderMap::new();
        loop {
            let mut line = String::new();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.insert(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                http::HeaderValue::from_str(value.trim()).unwrap(),
            );
        }
        (status, headers)
    })
    .await
    .unwrap()
}

async fn assert_early_error(mut stream: BufReader<TcpStream>, status: u16, error: &str) -> String {
    let (line, headers) = read_head(&mut stream).await;
    assert_eq!(
        line.split_ascii_whitespace().nth(1).unwrap(),
        status.to_string()
    );
    assert_eq!(headers[X_AMZN_ERROR_TYPE], error);
    let id = headers[X_AMZN_REQUEST_ID].to_str().unwrap();
    assert_eq!(id.len(), 36);
    assert_eq!(&id[14..15], "4");
    assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
    id.to_owned()
}

#[tokio::test]
async fn pre_body_auth_route_limit_and_shared_budget_reject_before_continue() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    let large = 70 * 1024 * 1024;
    let mut request = fixture.prepare(Method::POST, FUNCTIONS, None);
    let unsigned = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
    let unsigned_id = assert_early_error(unsigned, 403, "AccessDeniedException").await;

    request.headers.insert(
        AUTHORIZATION,
        "AWS4-HMAC-SHA256 Credential=bad".parse().unwrap(),
    );
    let malformed = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
    assert_early_error(malformed, 403, "AccessDeniedException").await;

    fixture.sign(&mut request, FUNCTIONS);
    let signed = request.headers[AUTHORIZATION].clone();
    let authorization = signed.to_str().unwrap();
    let (algorithm, scope) = authorization.split_once("Credential=").unwrap();
    let (_, scope) = scope.split_once('/').unwrap();
    request.headers.insert(
        AUTHORIZATION,
        format!("{algorithm}Credential=ASIA0000000000000000/{scope}")
            .parse()
            .unwrap(),
    );
    let unknown = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
    let unknown_id = assert_early_error(unknown, 403, "AccessDeniedException").await;
    assert_ne!(unsigned_id, unknown_id);

    let configuration = format!("{FUNCTIONS}/fn/configuration");
    let mut update = fixture.prepare(Method::PUT, &configuration, None);
    fixture.sign(&mut update, &configuration);
    let oversized = begin_body(&fixture, &update, &configuration, Some(262_145)).await;
    assert_early_error(oversized, 413, "RequestTooLargeException").await;

    let mut streamed = begin_body(&fixture, &update, &configuration, None).await;
    let (status, _) = read_head(&mut streamed).await;
    assert!(status.starts_with("HTTP/1.1 100 "), "{status}");
    let mut frame = Vec::from(b"40000\r\n".as_slice());
    frame.resize(frame.len() + 262_144, b'x');
    frame.extend_from_slice(b"\r\n1\r\nx\r\n0\r\n\r\n");
    streamed.get_mut().write_all(&frame).await.unwrap();
    assert_early_error(streamed, 413, "RequestTooLargeException").await;

    let invoke = format!("{FUNCTIONS}/fn/invocations");
    let mut invocation = fixture.prepare(Method::POST, &invoke, None);
    fixture.sign(&mut invocation, &invoke);
    let oversized = begin_body(&fixture, &invocation, &invoke, Some(6 * 1024 * 1024 + 1)).await;
    assert_early_error(oversized, 413, "RequestTooLargeException").await;

    request.headers.insert(AUTHORIZATION, signed);
    let mut held = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
    let (status, _) = read_head(&mut held).await;
    assert!(status.starts_with("HTTP/1.1 100 "), "{status}");
    let rejected = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
    assert_early_error(rejected, 429, "TooManyRequestsException").await;

    // Disconnecting releases the budget even though the client never completed the body.
    drop(held);
    timeout(Duration::from_secs(3), async {
        loop {
            let mut retried = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
            let (status, _) = read_head(&mut retried).await;
            if status.starts_with("HTTP/1.1 100 ") {
                break;
            }
            assert!(status.starts_with("HTTP/1.1 429 "), "{status}");
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_status(
        &fixture.request(Method::GET, FUNCTIONS, None, &[]).await,
        OK,
    );
}
