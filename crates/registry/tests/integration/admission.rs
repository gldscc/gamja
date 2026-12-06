use crate::support::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn patch_prefix(
    addr: std::net::SocketAddr,
    loc: &str,
    full: &[u8],
    n: usize,
) -> tokio::net::TcpStream {
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "PATCH {} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer writer\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        path(loc),
        full.len()
    );
    sock.write_all(req.as_bytes()).await.unwrap();
    sock.write_all(&full[..n]).await.unwrap();
    sock
}

async fn patch_prefix_admitted(
    addr: std::net::SocketAddr,
    loc: &str,
    full: &[u8],
    n: usize,
) -> tokio::net::TcpStream {
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "PATCH {} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer writer\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
        path(loc),
        full.len()
    );
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 16384);
            head.push(sock.read_u8().await.unwrap());
        }
    })
    .await
    .expect("admitted request must send 100 Continue");
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 100 "));
    sock.write_all(&full[..n]).await.unwrap();
    sock
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fifo_admission_abandoned_cleanup_and_graceful_drain_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let p = pool(&dir.path().join("pool"));
    let srv = Running::configured(&p, |c| {
        (c.max_active_requests, c.max_connections, c.request_timeout) =
            (1, 3, Duration::from_secs(2));
    })
    .await;
    for _ in 0..3 {
        drop(tokio::net::TcpStream::connect(srv.address).await.unwrap());
    }
    let (l1, l2, ld) = (
        srv.begin("test/first").await,
        srv.begin("test/second").await,
        srv.begin("test/drain").await,
    );

    // 1. FIFO queue without premature staging; abandoned uploads release admission cleanly.
    let first = patch_prefix_admitted(srv.address, &l1, b"ab", 1).await;
    drop(patch_prefix(srv.address, &ld, b"xy", 1).await);
    let mut queued = patch_prefix(srv.address, &l2, b"cd", 2).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(20), queued.read(&mut [0; 1]))
            .await
            .is_err()
    );
    drop(first);
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), queued.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 202"));
    for (loc, rng) in [(&l2, "0-1"), (&l1, "0-0")] {
        let st = srv.req("GET", &path(loc), &[], &[], Some("writer")).await;
        assert_eq!((st.status, st.hdr("range")), (204, rng));
    }

    // 2. Graceful drain finishes admitted body despite idle socket and persists across reopen.
    let addr = srv.address;
    let mut active = patch_prefix_admitted(addr, &ld, b"ab", 1).await;
    let idle = tokio::net::TcpStream::connect(addr).await.unwrap();
    let stopped = tokio::spawn(srv.stop());
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert!(!stopped.is_finished());
    active.write_all(b"b").await.unwrap();
    let mut reply = Vec::new();
    active.read_to_end(&mut reply).await.unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 202"));
    tokio::time::timeout(Duration::from_secs(1), stopped)
        .await
        .unwrap()
        .unwrap();
    drop(idle);

    let reopened = Running::start(&p).await;
    let st = reopened
        .req("GET", &path(&ld), &[], &[], Some("writer"))
        .await;
    assert_eq!((st.status, st.hdr("range")), (204, "0-1"));
    reopened.stop().await;
}
