use crate::support::*;
use contracts::StateStore;
use std::{net::SocketAddr, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn read_head(sock: &mut tokio::net::TcpStream) -> String {
    let mut b = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !b.ends_with(b"\r\n\r\n") {
            assert!(b.len() < 16384);
            b.push(sock.read_u8().await.unwrap());
        }
    })
    .await
    .expect("must decide from headers before body");
    String::from_utf8(b).unwrap()
}

async fn paused(
    addr: SocketAddr,
    m: &str,
    tgt: &str,
    who: &str,
    len: u64,
    extra: &str,
) -> (tokio::net::TcpStream, String) {
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let raw = format!(
        "{m} {tgt} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {who}\r\nContent-Length: {len}\r\nContent-Type: application/octet-stream\r\nExpect: 100-continue\r\nConnection: close\r\n{extra}\r\n"
    );
    sock.write_all(raw.as_bytes()).await.unwrap();
    let head = read_head(&mut sock).await;
    (sock, head)
}

fn no_staging(recs: &dyn StateStore) {
    assert!(recs.list("intent/", None, 128).unwrap().keys.is_empty());
}

#[tokio::test]
async fn preflight_rejects_invalid_headers_without_staging_and_rechecks_concurrent_appends() {
    let dir = tempfile::tempdir().unwrap();
    let p = pool(&dir.path().join("pool.img"));
    let srv = Running::configured(&p, |c| {
        (c.max_blob_bytes, c.max_patch_bytes, c.max_spool_bytes) = (1024, 64, 1024);
    })
    .await;
    let recs = p.protocol_records("registry-state").unwrap();

    // 1. Invalid uploads reject paused Expect: 100-continue bodies without staging or mutating control.
    let loc = srv.begin("preflight").await;
    assert_eq!(
        srv.req("PATCH", &path(&loc), b"abc", &[], Some("writer"))
            .await
            .status,
        202
    );
    let c0 = recs.load("control").unwrap();
    let unknown = "/v2/preflight/blobs/uploads/00000000-0000-0000-0000-000000000000";
    let lp = path(&loc);
    let wrong_repo = lp.replace("/preflight/", "/other/");
    for (tgt, who, len, extra, want, sub) in [
        (unknown, "writer", 1u64, "", 404u16, None),
        (lp.as_str(), "other", 1, "", 404, None),
        (wrong_repo.as_str(), "writer", 1, "", 404, None),
        (
            lp.as_str(),
            "writer",
            1,
            "Content-Range: 0-0\r\n",
            416,
            Some("range: 0-2\r\n"),
        ),
        (
            lp.as_str(),
            "writer",
            1,
            "Content-Range: invalid\r\n",
            416,
            None,
        ),
        (lp.as_str(), "writer", 65, "", 413, None),
    ] {
        let (_s, h) = paused(srv.address, "PATCH", tgt, who, len, extra).await;
        assert!(
            h.starts_with(&format!("HTTP/1.1 {want} ")) && !h.contains("100 Continue"),
            "{h}"
        );
        if let Some(sub) = sub {
            assert!(h.to_lowercase().contains(sub));
        }
        no_staging(recs.as_ref());
    }
    assert_eq!(recs.load("control").unwrap(), c0);

    for (field, val, want) in [
        ("expires", serde_json::json!(0), 404),
        ("parts", serde_json::json!(4096), 413),
        ("bytes", serde_json::json!(1024), 413),
        ("phase", serde_json::json!("finalizing"), 404),
        ("phase", serde_json::json!("complete"), 404),
        ("phase", serde_json::json!("aborted"), 404),
    ] {
        let loc = srv.begin("preflight").await;
        let key = format!("upload/{}", path(&loc).rsplit('/').next().unwrap());
        let mut row: serde_json::Value =
            serde_json::from_slice(&recs.load(&key).unwrap().unwrap()).unwrap();
        row[field] = val;
        recs.save(&key, &serde_json::to_vec(&row).unwrap()).unwrap();
        let c0 = recs.load("control").unwrap();
        let (_s, h) = paused(srv.address, "PATCH", &path(&loc), "writer", 1, "").await;
        assert!(h.starts_with(&format!("HTTP/1.1 {want} ")) && !h.contains("100 Continue"));
        no_staging(recs.as_ref());
        assert_eq!(recs.load("control").unwrap(), c0);
    }
    let c0 = recs.load("control").unwrap();
    let (_s, h) = paused(
        srv.address,
        "POST",
        "/v2/preflight/blobs/uploads/",
        "writer",
        1025,
        "",
    )
    .await;
    assert!(h.starts_with("HTTP/1.1 413 "));
    no_staging(recs.as_ref());
    assert_eq!(
        (
            recs.load("control").unwrap(),
            p.blob().stats().unwrap().pending_operations
        ),
        (c0, 0)
    );

    // 2. Concurrent append rechecks offset and phase after body without locking out siblings.
    let loc = srv.begin("concurrent").await;
    let (mut sock, h) = paused(
        srv.address,
        "PATCH",
        &path(&loc),
        "writer",
        1,
        "Content-Range: 0-0\r\n",
    )
    .await;
    assert!(h.starts_with("HTTP/1.1 100 "));
    no_staging(recs.as_ref());
    assert_eq!(srv.patch(&loc, b"b", Some("0-0")).await.status, 202);
    sock.write_all(b"a").await.unwrap();
    let rej = read_head(&mut sock).await;
    assert!(rej.starts_with("HTTP/1.1 416 ") && rej.to_lowercase().contains("range: 0-0\r\n"));
    drop(sock);
    no_staging(recs.as_ref());
    let done = srv.put(&param(&loc, "digest", &digest(b"b")), &[]).await;
    assert_eq!(done.status, 201);
    assert_eq!(srv.get(&path(&done.location())).await.body, b"b");

    // Empty chunked PATCH rechecks session phase after concurrent finalization.
    let loc = srv.begin("concurrent").await;
    let mut sock = tokio::net::TcpStream::connect(srv.address).await.unwrap();
    let raw = format!(
        "PATCH {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer writer\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
        path(&loc),
        srv.address
    );
    sock.write_all(raw.as_bytes()).await.unwrap();
    assert!(read_head(&mut sock).await.starts_with("HTTP/1.1 100 "));
    assert_eq!(
        srv.put(&param(&loc, "digest", &digest(b"")), &[])
            .await
            .status,
        201
    );
    sock.write_all(b"0\r\n\r\n").await.unwrap();
    assert!(read_head(&mut sock).await.starts_with("HTTP/1.1 404 "));
    drop(sock);
    no_staging(recs.as_ref());
    srv.stop().await;

    // 3. Streamed (> inline buffer) concurrent range conflict cleans up staged object and intent.
    let objs = p.tenant_protocol_objects("stream-conflict-blobs").unwrap();
    let srecs = p.protocol_records("stream-conflict-state").unwrap();
    let ssrv = Running::with_stores(objs.clone(), srecs.clone(), |c| {
        c.stream_buffer_bytes = 4096;
        c.stream_buffer_count = 1;
    })
    .await;
    let loc = ssrv.begin("stream-conflict").await;
    let large = pattern(16 * 1024, 13);
    let (mut sock, h) = paused(
        ssrv.address,
        "PATCH",
        &path(&loc),
        "writer",
        large.len() as u64,
        &format!("Content-Range: 0-{}\r\n", large.len() - 1),
    )
    .await;
    assert!(h.starts_with("HTTP/1.1 100 "));
    let winner = pattern(16 * 1024, 29);
    assert_eq!(
        ssrv.patch(&loc, &winner, Some(&format!("0-{}", winner.len() - 1)))
            .await
            .status,
        202
    );
    sock.write_all(&large).await.unwrap();
    let rej = read_head(&mut sock).await;
    assert!(rej.starts_with("HTTP/1.1 416 "));
    drop(sock);
    no_staging(srecs.as_ref());
    assert_eq!(
        objs.list_objects(DATASET, "upload-data/", None, 128)
            .unwrap()
            .objects
            .len(),
        1
    );
    let done = ssrv
        .put(&param(&loc, "digest", &digest(&winner)), &[])
        .await;
    assert_eq!(done.status, 201);
    assert_eq!(ssrv.get(&path(&done.location())).await.body, winner);
    assert_eq!(
        (
            ctl(srecs.as_ref()).0,
            ctl(srecs.as_ref()).1 - ssrv.gateway.leased_spool_bytes()
        ),
        (0, 0)
    );
    assert!(
        objs.list_objects(DATASET, "upload-data/", None, 128)
            .unwrap()
            .objects
            .is_empty()
    );
    ssrv.stop().await;
    assert_eq!(ctl(srecs.as_ref()), (0, 0));
}
