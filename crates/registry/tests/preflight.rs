#[allow(dead_code)]
mod support;
use std::{net::SocketAddr, path::Path, time::Duration};
use support::{Running, begin, client, pool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn read_headers(socket: &mut tokio::net::TcpStream) -> String {
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !bytes.ends_with(b"\r\n\r\n") {
            assert!(bytes.len() < 16384);
            bytes.push(socket.read_u8().await.unwrap());
        }
    })
    .await
    .expect("server must decide from headers before requesting body bytes");
    String::from_utf8(bytes).unwrap()
}
async fn paused(
    address: SocketAddr,
    method: &str,
    target: &str,
    principal: &str,
    length: u64,
    extra: &str,
) -> (tokio::net::TcpStream, String) {
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let header = format!(
        "{method} {target} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {principal}\r\nContent-Length: {length}\r\nContent-Type: application/octet-stream\r\nExpect: 100-continue\r\nConnection: close\r\n{extra}\r\n"
    );
    socket.write_all(header.as_bytes()).await.unwrap();
    let response = read_headers(&mut socket).await;
    (socket, response)
}
fn no_spool_files(path: &Path) {
    assert_eq!(
        std::fs::read_dir(path.join("temporary")).unwrap().count(),
        0
    );
}
async fn reject(
    server: &Running,
    spool: &Path,
    target: &str,
    principal: &str,
    length: u64,
    extra: &str,
    expected: u16,
) -> String {
    let (socket, headers) = paused(server.address, "PATCH", target, principal, length, extra).await;
    assert!(
        headers.starts_with(&format!("HTTP/1.1 {expected} ")),
        "unexpected response before body: {headers}"
    );
    assert!(!headers.contains("100 Continue"));
    no_spool_files(spool);
    drop(socket);
    headers
}
fn mutate(
    records: &dyn contracts::StateStore,
    location: &str,
    field: &str,
    value: serde_json::Value,
) {
    let key = format!(
        "upload/{}",
        client::path(location).rsplit('/').next().unwrap()
    );
    let mut row: serde_json::Value =
        serde_json::from_slice(&records.load(&key).unwrap().unwrap()).unwrap();
    row[field] = value;
    records
        .save(&key, &serde_json::to_vec(&row).unwrap())
        .unwrap();
}

#[tokio::test]
async fn invalid_uploads_reject_paused_expect_bodies_without_spooling() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir.path().join("pool.img"));
    let spool = dir.path().join("spool");
    let server = Running::configured(&pool, &spool, |config| {
        config.max_blob_bytes = 1024;
        config.max_patch_bytes = 64;
        config.max_spool_bytes = 1024;
    })
    .await;
    let records = pool.protocol_records("registry-state").unwrap();
    let location = begin(server.address, "preflight", "writer").await;
    assert_eq!(
        client::call(
            server.address,
            "PATCH",
            &client::path(&location),
            b"abc",
            &[],
            Some("writer")
        )
        .await
        .status,
        202
    );
    let control = records.load("control").unwrap();
    let unknown = "/v2/preflight/blobs/uploads/00000000-0000-0000-0000-000000000000";
    reject(&server, &spool, unknown, "writer", 1, "", 404).await;
    reject(
        &server,
        &spool,
        &client::path(&location),
        "other",
        1,
        "",
        404,
    )
    .await;
    reject(
        &server,
        &spool,
        &client::path(&location).replace("/preflight/", "/other/"),
        "writer",
        1,
        "",
        404,
    )
    .await;
    let headers = reject(
        &server,
        &spool,
        &client::path(&location),
        "writer",
        1,
        "Content-Range: 0-0\r\n",
        416,
    )
    .await;
    assert!(headers.to_lowercase().contains("range: 0-2\r\n"));
    reject(
        &server,
        &spool,
        &client::path(&location),
        "writer",
        1,
        "Content-Range: invalid\r\n",
        416,
    )
    .await;
    reject(
        &server,
        &spool,
        &client::path(&location),
        "writer",
        65,
        "",
        413,
    )
    .await;
    assert_eq!(records.load("control").unwrap(), control);
    for (field, value, status) in [
        ("expires", serde_json::json!(0), 404),
        ("parts", serde_json::json!(4096), 413),
        ("bytes", serde_json::json!(1024), 413),
        ("phase", serde_json::json!("finalizing"), 404),
        ("phase", serde_json::json!("complete"), 404),
        ("phase", serde_json::json!("aborted"), 404),
    ] {
        let location = begin(server.address, "preflight", "writer").await;
        mutate(records.as_ref(), &location, field, value);
        let control = records.load("control").unwrap();
        reject(
            &server,
            &spool,
            &client::path(&location),
            "writer",
            1,
            "",
            status,
        )
        .await;
        assert_eq!(records.load("control").unwrap(), control);
    }
    let control = records.load("control").unwrap();
    let (socket, headers) = paused(
        server.address,
        "POST",
        "/v2/preflight/blobs/uploads/",
        "writer",
        1025,
        "",
    )
    .await;
    assert!(headers.starts_with("HTTP/1.1 413 "));
    no_spool_files(&spool);
    assert_eq!(
        records.load("control").unwrap(),
        control,
        "invalid monolithic headers must not reserve an upload"
    );
    drop(socket);
    assert_eq!(pool.blob().stats().unwrap().pending_operations, 0);
    server.stop().await;
}

#[tokio::test]
async fn append_is_rechecked_after_body_without_locking_out_other_appends() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir.path().join("pool.img"));
    let spool = dir.path().join("spool");
    let server = Running::start(&pool, &spool).await;
    let location = begin(server.address, "concurrent", "writer").await;
    let (mut socket, headers) = paused(
        server.address,
        "PATCH",
        &client::path(&location),
        "writer",
        1,
        "Content-Range: 0-0\r\n",
    )
    .await;
    assert!(headers.starts_with("HTTP/1.1 100 "));
    no_spool_files(&spool);
    let winner = client::call(
        server.address,
        "PATCH",
        &client::path(&location),
        b"b",
        &[("content-range", "0-0")],
        Some("writer"),
    )
    .await;
    assert_eq!(winner.status, 202);
    socket.write_all(b"a").await.unwrap();
    let rejected = read_headers(&mut socket).await;
    assert!(rejected.starts_with("HTTP/1.1 416 "), "{rejected}");
    assert!(rejected.to_lowercase().contains("range: 0-0\r\n"));
    drop(socket);
    no_spool_files(&spool);
    let complete = client::call(
        server.address,
        "PUT",
        &client::parameter(&location, "digest", &client::digest(b"b")),
        &[],
        &[],
        Some("writer"),
    )
    .await;
    assert_eq!(complete.status, 201);
    let body = client::call(
        server.address,
        "GET",
        &client::path(&complete.location()),
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(body.body, b"b");

    // A body that turns out empty must still recheck the session phase after
    // another request finalizes it. It cannot return a successful PATCH replay.
    let location = begin(server.address, "concurrent", "writer").await;
    let mut socket = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    socket.write_all(format!("PATCH {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer writer\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n", client::path(&location), server.address).as_bytes()).await.unwrap();
    assert!(read_headers(&mut socket).await.starts_with("HTTP/1.1 100 "));
    assert_eq!(
        client::call(
            server.address,
            "PUT",
            &client::parameter(&location, "digest", &client::digest(b"")),
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        201
    );
    socket.write_all(b"0\r\n\r\n").await.unwrap();
    assert!(read_headers(&mut socket).await.starts_with("HTTP/1.1 404 "));
    drop(socket);
    no_spool_files(&spool);
    server.stop().await;
}

#[tokio::test]
async fn empty_append_and_finalization_need_no_temporary_directory() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir.path().join("pool.img"));
    let spool = dir.path().join("spool");
    let server = Running::start(&pool, &spool).await;
    std::fs::remove_dir(spool.join("temporary")).unwrap();
    let location = begin(server.address, "empty", "writer").await;
    assert_eq!(
        client::call(
            server.address,
            "PATCH",
            &client::path(&location),
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        202
    );
    let closing = client::parameter(&location, "digest", &client::digest(b""));
    for _ in 0..2 {
        assert_eq!(
            client::call(server.address, "PUT", &closing, &[], &[], Some("writer"))
                .await
                .status,
            201
        );
    }
    let mut socket = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    socket.write_all(format!("PUT {closing} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer writer\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n", server.address).as_bytes()).await.unwrap();
    assert!(read_headers(&mut socket).await.starts_with("HTTP/1.1 100 "));
    socket.write_all(b"0\r\n\r\n").await.unwrap();
    assert!(read_headers(&mut socket).await.starts_with("HTTP/1.1 201 "));
    drop(socket);
    assert!(!spool.join("temporary").exists());
    server.stop().await;
}
