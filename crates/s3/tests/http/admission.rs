use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
async fn put_prefix(
    server: &Running,
    key: &str,
    full: &[u8],
    prefix: usize,
) -> tokio::net::TcpStream {
    put_prefix_connection(server, key, full, prefix, "close").await
}
async fn put_prefix_connection(
    server: &Running,
    key: &str,
    full: &[u8],
    prefix: usize,
    connection: &str,
) -> tokio::net::TcpStream {
    let path = format!("/test-bucket/{key}");
    let headers = signed_headers(
        server.address,
        "PUT",
        &path,
        full,
        &[],
        (ACCESS, Some(SECRET)),
    );
    let mut socket = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    let mut request = format!(
        "PUT {path} HTTP/1.1\r\nContent-Length: {}\r\nConnection: {connection}\r\n",
        full.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    socket.write_all(request.as_bytes()).await.unwrap();
    socket.write_all(&full[..prefix]).await.unwrap();
    socket
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_keepalive_pool_rotates_idle_connections_without_blocking_new_clients() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let server = Running::start_with_limits(
        store.clone(),
        directory.path(),
        None,
        None,
        Duration::from_secs(3),
        1,
        2,
    )
    .await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let socket = tokio::net::TcpStream::connect(server.address)
            .await
            .unwrap();
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(socket))
                .await
                .unwrap();
        let task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let response = sender
            .send_request(
                http::Request::builder()
                    .uri("/test-bucket/idle")
                    .header("host", server.address.to_string())
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
        response.into_body().collect().await.unwrap();
        held.push((sender, task));
    }
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        request(
            server.address,
            "PUT",
            "/test-bucket/new-client",
            b"durable".to_vec(),
            &[],
            Some(SECRET),
        ),
    )
    .await
    .expect("idle peers monopolized all connection slots");
    assert_eq!(response.status, 200);
    assert_eq!(store.history.lock().unwrap().len(), 1);
    // Pressure must not close an already-idle reusable connection behind a proxy's back.
    tokio::time::timeout(Duration::from_secs(1), held[0].0.ready())
        .await
        .unwrap()
        .unwrap();
    let response = held[0]
        .0
        .send_request(
            http::Request::builder()
                .uri("/test-bucket/still-reusable")
                .header("host", server.address.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    response.into_body().collect().await.unwrap();
    drop(held);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipelined_requests_flush_the_preceding_reply_before_waiting_on_its_permit() {
    let directory = tempfile::tempdir().unwrap();
    let server = Running::start_with_limits(
        Arc::new(MemoryStore::default()),
        directory.path(),
        None,
        None,
        Duration::from_secs(2),
        1,
        4,
    )
    .await;
    let mut socket = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    let bytes = format!(
        "GET /test-bucket/first HTTP/1.1\r\nHost: {}\r\n\r\nGET /test-bucket/second HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        server.address, server.address
    );
    socket.write_all(bytes.as_bytes()).await.unwrap();
    let mut replies = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut replies))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&replies)
            .matches("HTTP/1.1 403")
            .count(),
        2
    );
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_started_put_can_finish_after_http_timeout_without_gateway_retry() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let gate = Arc::new(PutGate::default());
    *store.put_gate.lock().unwrap() = Some(gate.clone());
    let server = Running::start_with_limits(
        store.clone(),
        directory.path(),
        None,
        None,
        Duration::from_millis(80),
        1,
        4,
    )
    .await;
    let mut socket = put_prefix(&server, "late-outcome", b"once", 4).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while !gate.started.load(Ordering::Acquire) {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(130)).await;
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut reply)).await;
    assert!(store.head_object(DatasetId(1), "late-outcome").is_err());
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    server
        .gateway
        .quiesce(Duration::from_secs(1))
        .await
        .unwrap();
    assert!(store.head_object(DatasetId(1), "late-outcome").is_ok());
    assert_eq!(gate.calls.load(Ordering::Relaxed), 1);
    assert_eq!(store.history.lock().unwrap().len(), 1);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sequential_streaming_responses_on_keepalive_release_the_only_request_slot() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let bytes = vec![41; 2 * 65536];
    store
        .put_object(
            DatasetId(1),
            "stream",
            &mut bytes.as_slice(),
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
    let server = Running::start_with_limits(
        store,
        directory.path(),
        None,
        None,
        Duration::from_secs(2),
        1,
        4,
    )
    .await;
    let socket = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(socket))
            .await
            .unwrap();
    let task = tokio::spawn(connection);
    for _ in 0..6 {
        let headers = signed_headers(
            server.address,
            "GET",
            "/test-bucket/stream",
            &[],
            &[],
            (ACCESS, Some(SECRET)),
        );
        let mut request = http::Request::builder()
            .method("GET")
            .uri("/test-bucket/stream");
        for (name, value) in headers {
            request = request.header(name, value);
        }
        tokio::time::timeout(Duration::from_secs(1), sender.ready())
            .await
            .unwrap()
            .unwrap();
        let response = tokio::time::timeout(
            Duration::from_secs(1),
            sender.send_request(request.body(Full::new(Bytes::new())).unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            bytes.as_slice()
        );
    }
    drop(sender);
    task.await.unwrap().unwrap();
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pressure_rotation_serves_first_request_and_never_aborts_its_active_put_body() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let server = Running::start_with_limits(
        store.clone(),
        directory.path(),
        None,
        None,
        Duration::from_secs(3),
        1,
        1,
    )
    .await;
    let mut first =
        put_prefix_connection(&server, "active-first", b"abcdef", 3, "keep-alive").await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while !spools(directory.path()).iter().any(|meta| meta.len() == 3) {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut second = put_prefix(&server, "next-client", b"gh", 2).await;
    let mut byte = [0; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(30), first.read(&mut byte))
            .await
            .is_err(),
        "rotation closed or rejected an admitted first upload"
    );
    first.write_all(b"def").await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), first.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 200"));
    assert!(
        String::from_utf8_lossy(&reply)
            .to_ascii_lowercase()
            .contains("connection: close")
    );
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), second.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 200"));
    assert_eq!(store.history.lock().unwrap().len(), 2);
    assert_eq!(
        store.objects.lock().unwrap()[&(1, "active-first".into())].1,
        b"abcdef"
    );
    server.stop().await;
}
fn spools(path: &std::path::Path) -> Vec<std::fs::Metadata> {
    std::fs::read_dir(path.join("temporary"))
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap())
        .filter(|entry| entry.is_file())
        .collect()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bounded_admission_waits_without_spooling_queued_body_and_drop_releases_slot() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let server = Running::start_with_admission(
        store.clone(),
        directory.path(),
        None,
        None,
        Duration::from_secs(2),
        1,
    )
    .await;
    let first = put_prefix(&server, "active", b"ab", 1).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while !spools(directory.path()).iter().any(|meta| meta.len() == 1) {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut queued = put_prefix(&server, "queued", b"cd", 2).await;
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(
        spools(directory.path()).len(),
        1,
        "queued body entered application spool before acquiring a request slot"
    );
    let mut byte = [0; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(20), queued.read(&mut byte))
            .await
            .is_err(),
        "queue rejected immediately rather than applying bounded backpressure"
    );
    drop(first);
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), queued.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert!(store.head_object(DatasetId(1), "active").is_err());
    assert!(store.head_object(DatasetId(1), "queued").is_ok());
    server.stop().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_timeout_and_abandoned_pending_request_do_not_leak_permits() {
    let directory = tempfile::tempdir().unwrap();
    let server = Running::start_with_admission(
        Arc::new(MemoryStore::default()),
        directory.path(),
        None,
        None,
        Duration::from_millis(100),
        1,
    )
    .await;
    let active = put_prefix(&server, "slow", b"ab", 1).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while !spools(directory.path()).iter().any(|meta| meta.len() == 1) {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let waiting = put_prefix(&server, "abandoned", b"cd", 2).await;
    drop(waiting);
    tokio::time::sleep(Duration::from_millis(160)).await;
    drop(active);
    let response = request(
        server.address,
        "PUT",
        "/test-bucket/after-timeout",
        b"fresh".to_vec(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(response.status, 200);
    server
        .gateway
        .quiesce(Duration::from_secs(1))
        .await
        .unwrap();
    server.stop().await;
}
