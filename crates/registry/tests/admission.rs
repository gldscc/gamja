#[allow(dead_code)]
mod support;
use std::{path::Path, time::Duration};
use support::{Running, begin, client};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn patch_prefix(
    address: std::net::SocketAddr,
    location: &str,
    full: &[u8],
    prefix: usize,
) -> tokio::net::TcpStream {
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!(
        "PATCH {} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer writer\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        client::path(location),
        full.len()
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    socket.write_all(&full[..prefix]).await.unwrap();
    socket
}
fn spools(path: &Path) -> Vec<std::fs::Metadata> {
    std::fs::read_dir(path.join("temporary"))
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap())
        .filter(|meta| meta.is_file())
        .collect()
}
async fn wait_spool(path: &Path) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while !spools(path).iter().any(|meta| meta.len() == 1) {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fifo_admission_does_not_reject_or_spool_queued_upload_bodies() {
    let directory = tempfile::tempdir().unwrap();
    let pool = support::pool(&directory.path().join("pool"));
    let spool = directory.path().join("spool");
    let server = Running::configured(&pool, &spool, |config| {
        config.max_active_requests = 1;
        config.max_connections = 2;
        config.request_timeout = Duration::from_secs(2);
    })
    .await;
    let first_location = begin(server.address, "test/first", "writer").await;
    let second_location = begin(server.address, "test/second", "writer").await;
    let first = patch_prefix(server.address, &first_location, b"ab", 1).await;
    wait_spool(&spool).await;
    let mut queued = patch_prefix(server.address, &second_location, b"cd", 2).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        spools(&spool).len(),
        1,
        "queued request read its body before admission"
    );
    let mut byte = [0; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(30), queued.read(&mut byte))
            .await
            .is_err(),
        "contended request was rejected immediately"
    );
    drop(first);
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), queued.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(
        reply.starts_with(b"HTTP/1.1 202"),
        "{}",
        String::from_utf8_lossy(&reply)
    );
    let status = client::call(
        server.address,
        "GET",
        &client::path(&second_location),
        &[],
        &[],
        Some("writer"),
    )
    .await;
    assert_eq!(status.status, 204);
    assert_eq!(status.headers["range"], "0-1");
    let status = client::call(
        server.address,
        "GET",
        &client::path(&first_location),
        &[],
        &[],
        Some("writer"),
    )
    .await;
    assert_eq!(status.headers["range"], "0-0");
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queue_timeout_and_abandoned_partial_upload_release_admission() {
    let directory = tempfile::tempdir().unwrap();
    let pool = support::pool(&directory.path().join("pool"));
    let spool = directory.path().join("spool");
    let server = Running::configured(&pool, &spool, |config| {
        config.max_active_requests = 1;
        config.max_connections = 3;
        config.request_timeout = Duration::from_millis(250);
    })
    .await;
    let first_location = begin(server.address, "test/first", "writer").await;
    let next_location = begin(server.address, "test/next", "writer").await;
    let active = patch_prefix(server.address, &first_location, b"ab", 1).await;
    wait_spool(&spool).await;
    let queued = patch_prefix(server.address, &next_location, b"cd", 1).await;
    drop(queued);
    tokio::time::sleep(Duration::from_millis(450)).await;
    drop(active);
    let status = client::call(
        server.address,
        "GET",
        &client::path(&next_location),
        &[],
        &[],
        Some("writer"),
    )
    .await;
    assert_eq!(status.status, 204);
    assert_eq!(status.headers["range"], "0-0");
    assert!(spools(&spool).is_empty());
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_drain_finishes_admitted_body_and_reopen_observes_durable_offset() {
    let directory = tempfile::tempdir().unwrap();
    let pool = support::pool(&directory.path().join("pool"));
    let spool = directory.path().join("spool");
    let server = Running::configured(&pool, &spool, |config| {
        config.max_active_requests = 1;
        config.max_connections = 2;
        config.request_timeout = Duration::from_secs(2);
    })
    .await;
    let address = server.address;
    let location = begin(address, "test/drain", "writer").await;
    let mut active = patch_prefix(address, &location, b"ab", 1).await;
    wait_spool(&spool).await;
    let idle = tokio::net::TcpStream::connect(address).await.unwrap();
    let stopped = tokio::spawn(server.stop());
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!stopped.is_finished(), "drain canceled an admitted body");
    active.write_all(b"b").await.unwrap();
    let mut reply = Vec::new();
    active.read_to_end(&mut reply).await.unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 202"));
    tokio::time::timeout(Duration::from_secs(1), stopped)
        .await
        .unwrap()
        .unwrap();
    drop(idle);
    let reopened = Running::start(&pool, &spool).await;
    let status = client::call(
        reopened.address,
        "GET",
        &client::path(&location),
        &[],
        &[],
        Some("writer"),
    )
    .await;
    assert_eq!(status.status, 204);
    assert_eq!(status.headers["range"], "0-1");
    reopened.stop().await;
}
