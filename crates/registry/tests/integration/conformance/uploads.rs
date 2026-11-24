use crate::support::{client::*, *};

#[tokio::test]
async fn resumable_upload_offset_owner_and_final_body_survive_native_reopen() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("native.img");
    let spool = dir.path().join("spool");
    let pool = pool(&image);
    let server = Running::start(&pool, &spool).await;
    let location = begin(server.address, "nested/repo__name", "writer").await;
    let patch = call(
        server.address,
        "PATCH",
        &path(&location),
        b"abc",
        &[
            ("content-type", "application/octet-stream"),
            ("content-range", "0-2"),
        ],
        Some("writer"),
    )
    .await;
    assert_eq!(
        patch.status,
        202,
        "{}",
        String::from_utf8_lossy(&patch.body)
    );
    assert_eq!(patch.headers["range"], "0-2");
    let location = patch.location();
    let wrong_repository = path(&location).replace("/nested/repo__name/", "/elsewhere/");
    assert_eq!(
        call(
            server.address,
            "GET",
            &wrong_repository,
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        404
    );
    let wrong = call(
        server.address,
        "PATCH",
        &path(&location),
        b"wrong",
        &[
            ("content-type", "application/octet-stream"),
            ("content-range", "0-4"),
        ],
        Some("writer"),
    )
    .await;
    assert_eq!(wrong.status, 416);
    assert_eq!(wrong.headers["range"], "0-2");
    let intruder = call(
        server.address,
        "GET",
        &path(&location),
        &[],
        &[],
        Some("other"),
    )
    .await;
    assert!([403, 404].contains(&intruder.status));

    // Disconnected PATCH must not ack offset or create native pending preparations.
    let disconnected = begin(server.address, "disconnect", "writer").await;
    let mut socket = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    let header = format!(
        "PATCH {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer writer\r\nContent-Type: application/octet-stream\r\nContent-Range: 0-1023\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n",
        path(&disconnected),
        server.address
    );
    socket.write_all(header.as_bytes()).await.unwrap();
    socket.write_all(b"short").await.unwrap();
    socket.shutdown().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        socket.take(16384).read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    let status = call(
        server.address,
        "GET",
        &path(&disconnected),
        &[],
        &[],
        Some("writer"),
    )
    .await;
    assert_eq!(status.status, 204);
    assert_eq!(status.headers["range"], "0-0");
    assert_eq!(
        pool.blob().stats().unwrap().pending_operations,
        0,
        "HTTP failure must finish before entering irreversible native preparation"
    );
    assert_eq!(
        call(
            server.address,
            "DELETE",
            &path(&disconnected),
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        204
    );

    server.stop().await;
    drop(pool);
    std::fs::remove_dir_all(&spool).unwrap();
    let pool = pool::Pool::open(&[image], volume::Limits::default()).unwrap();
    let server = Running::configured(&pool, &spool, |config| {
        config.max_blob_bytes = 64;
        config.max_patch_bytes = 32;
        config.max_spool_bytes = 64;
        config.max_uploads = 1;
    })
    .await;
    // Active upload persisted across reopen enforces max_uploads=1 (429) and max_patch_bytes (413).
    assert_eq!(
        call(
            server.address,
            "POST",
            "/v2/quota/blobs/uploads/",
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        429
    );
    assert_eq!(
        call(
            server.address,
            "PATCH",
            &path(&location),
            &[1; 33],
            &[
                ("content-type", "application/octet-stream"),
                ("content-range", "3-35"),
            ],
            Some("writer")
        )
        .await
        .status,
        413
    );
    let status = call(
        server.address,
        "GET",
        &path(&location),
        &[],
        &[],
        Some("writer"),
    )
    .await;
    assert_eq!(status.status, 204);
    assert_eq!(status.headers["range"], "0-2");
    let digest = digest(b"abcdefg");
    let finished = call(
        server.address,
        "PUT",
        &parameter(&status.location(), "digest", &digest),
        b"defg",
        &[
            ("content-type", "application/octet-stream"),
            ("content-range", "3-6"),
        ],
        Some("writer"),
    )
    .await;
    assert_eq!(
        finished.status,
        201,
        "{}",
        String::from_utf8_lossy(&finished.body)
    );
    let get = call(
        server.address,
        "GET",
        &path(&finished.location()),
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(get.status, 200);
    assert_eq!(get.body, b"abcdefg");
    assert_eq!(get.headers["docker-content-digest"], digest);
    let range = call(
        server.address,
        "GET",
        &path(&finished.location()),
        &[],
        &[("range", "bytes=2-4")],
        Some("reader"),
    )
    .await;
    assert_eq!(range.status, 206);
    assert_eq!(range.body, b"cde");
    assert_eq!(range.headers["content-range"], "bytes 2-4/7");
    let head = call(
        server.address,
        "HEAD",
        &path(&finished.location()),
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(head.status, 200);
    assert_eq!(head.headers["content-length"], "7");
    assert!(head.body.is_empty());

    // Canceling an active upload frees the upload quota slot for a fresh session.
    let first = begin(server.address, "quota", "writer").await;
    assert_eq!(
        call(
            server.address,
            "POST",
            "/v2/quota/blobs/uploads/",
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        429
    );
    assert_eq!(
        call(
            server.address,
            "DELETE",
            &path(&first),
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        204
    );
    let second = begin(server.address, "quota", "writer").await;
    assert_ne!(first, second);
    server.stop().await;
}

#[tokio::test]
async fn digest_rejection_authentication_and_repository_visibility_are_separate() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir.path().join("native.img"));
    let server = Running::start(&pool, &dir.path().join("spool")).await;
    let unauthorized = call(server.address, "GET", "/v2/", &[], &[], None).await;
    assert_eq!(unauthorized.status, 401);
    assert!(unauthorized.headers.contains_key("www-authenticate"));
    assert_eq!(unauthorized.error_code(), "UNAUTHORIZED");
    let denied = call(
        server.address,
        "POST",
        "/v2/source/blobs/uploads/",
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(denied.status, 403);
    assert!(!denied.headers.contains_key("www-authenticate"));
    let location = begin(server.address, "source", "writer").await;
    let bad = digest(b"expected");
    let failed = call(
        server.address,
        "PUT",
        &parameter(&location, "digest", &bad),
        b"different",
        &[("content-type", "application/octet-stream")],
        Some("writer"),
    )
    .await;
    assert_eq!(failed.status, 400);
    assert_eq!(failed.error_code(), "DIGEST_INVALID");
    assert_eq!(
        call(
            server.address,
            "HEAD",
            &format!("/v2/source/blobs/{bad}"),
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        404
    );
    let digest = blob(server.address, "source", b"shared bytes").await;
    assert_eq!(
        call(
            server.address,
            "HEAD",
            &format!("/v2/destination/blobs/{digest}"),
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        404
    );
    let denied_mount = call(
        server.address,
        "POST",
        &format!("/v2/destination/blobs/uploads/?mount={digest}&from=source"),
        &[],
        &[],
        Some("destination"),
    )
    .await;
    assert_eq!(
        denied_mount.status, 202,
        "unavailable source access must fall back to a fresh upload"
    );
    assert_eq!(
        call(
            server.address,
            "HEAD",
            &format!("/v2/destination/blobs/{digest}"),
            &[],
            &[],
            Some("destination")
        )
        .await
        .status,
        404
    );
    let mount = call(
        server.address,
        "POST",
        &format!("/v2/destination/blobs/uploads/?mount={digest}&from=source"),
        &[],
        &[],
        Some("writer"),
    )
    .await;
    assert_eq!(
        mount.status,
        201,
        "{}",
        String::from_utf8_lossy(&mount.body)
    );
    assert_eq!(
        call(
            server.address,
            "GET",
            &path(&mount.location()),
            &[],
            &[],
            Some("reader")
        )
        .await
        .body,
        b"shared bytes"
    );
    let deleted = call(
        server.address,
        "DELETE",
        &format!("/v2/source/blobs/{digest}"),
        &[],
        &[],
        Some("writer"),
    )
    .await;
    assert_eq!(deleted.status, 202);
    assert_eq!(
        call(
            server.address,
            "HEAD",
            &format!("/v2/source/blobs/{digest}"),
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        404
    );
    assert_eq!(
        call(
            server.address,
            "GET",
            &format!("/v2/destination/blobs/{digest}"),
            &[],
            &[],
            Some("reader")
        )
        .await
        .body,
        b"shared bytes"
    );
    server.stop().await;
}

#[tokio::test]
async fn monolithic_post_and_empty_blob_finalization_preserve_digest_and_length() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir.path().join("native.img"));
    let server = Running::start(&pool, &dir.path().join("spool")).await;
    let bytes = b"single POST blob";
    let digest = digest(bytes);
    let monolithic = call(
        server.address,
        "POST",
        &format!("/v2/monolithic/blobs/uploads/?digest={digest}"),
        bytes,
        &[("content-type", "application/octet-stream")],
        Some("writer"),
    )
    .await;
    assert_eq!(monolithic.status, 201);
    assert_eq!(
        call(
            server.address,
            "GET",
            &path(&monolithic.location()),
            &[],
            &[],
            Some("reader")
        )
        .await
        .body,
        bytes
    );
    let empty = blob(server.address, "monolithic", b"").await;
    let head = call(
        server.address,
        "HEAD",
        &format!("/v2/monolithic/blobs/{empty}"),
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(head.status, 200);
    assert_eq!(head.headers["content-length"], "0");
    server.stop().await;
}
