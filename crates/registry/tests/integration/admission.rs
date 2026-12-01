use crate::support::*;
use std::{path::Path, time::Duration};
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

fn spools(p: &Path) -> Vec<std::fs::Metadata> {
    std::fs::read_dir(p.join("temporary"))
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap())
        .filter(|m| m.is_file())
        .collect()
}

async fn wait_spool(p: &Path) {
    let dl = tokio::time::Instant::now() + Duration::from_secs(1);
    while !spools(p).iter().any(|m| m.len() == 1) {
        assert!(tokio::time::Instant::now() < dl);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fifo_admission_abandoned_cleanup_and_graceful_drain_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (p, spool) = (pool(&dir.path().join("pool")), dir.path().join("spool"));
    let srv = Running::configured(&p, &spool, |c| {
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

    // 1. FIFO queue without premature spooling; abandoned uploads release admission & spools.
    let first = patch_prefix(srv.address, &l1, b"ab", 1).await;
    wait_spool(&spool).await;
    drop(patch_prefix(srv.address, &ld, b"xy", 1).await);
    let mut queued = patch_prefix(srv.address, &l2, b"cd", 2).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(spools(&spool).len(), 1);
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
    assert!(spools(&spool).is_empty());

    // 2. Graceful drain finishes admitted body despite idle socket and persists across reopen.
    let addr = srv.address;
    let mut active = patch_prefix(addr, &ld, b"ab", 1).await;
    wait_spool(&spool).await;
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

    let reopened = Running::start(&p, &spool).await;
    let st = reopened
        .req("GET", &path(&ld), &[], &[], Some("writer"))
        .await;
    assert_eq!((st.status, st.hdr("range")), (204, "0-1"));
    reopened.stop().await;
}
