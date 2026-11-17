use super::*;
fn gzip_bytes() -> Vec<u8> {
    hex::decode("1f8b08000000000002ffcb2f482c2c4d5548afca2c5048aa2c492d56282e49ac5448cd4bce4f494de10200ab3787c41f000000").unwrap()
}
async fn assert_encoded(address: SocketAddr, key: &str, encoding: Option<&str>) {
    let path = format!("/test-bucket/{key}");
    for method in ["GET", "HEAD"] {
        let response = request(address, method, &path, vec![], &[], Some(SECRET)).await;
        assert_eq!(response.status, 200, "{}", response.text());
        assert_eq!(
            response
                .headers
                .get("content-encoding")
                .and_then(|v| v.to_str().ok()),
            encoding
        );
        assert_eq!(
            response.headers["content-length"].to_str().unwrap(),
            gzip_bytes().len().to_string()
        );
        if method == "GET" {
            assert_eq!(response.body, gzip_bytes());
        }
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_gzip_object_preserves_bytes_metadata_and_copy_directives() {
    let dir = tempfile::tempdir().unwrap();
    let server = Running::start(Arc::new(MemoryStore::default()), dir.path()).await;
    let response = request(
        server.address,
        "PUT",
        "/test-bucket/gzip",
        gzip_bytes(),
        &[("content-encoding", "gzip")],
        Some(SECRET),
    )
    .await;
    assert_eq!(response.status, 200, "{}", response.text());
    assert_encoded(server.address, "gzip", Some("gzip")).await;
    let range = request(
        server.address,
        "GET",
        "/test-bucket/gzip",
        vec![],
        &[("range", "bytes=0-9")],
        Some(SECRET),
    )
    .await;
    assert_eq!(range.status, 206);
    assert_eq!(range.headers["content-encoding"], "gzip");
    assert_eq!(range.body, gzip_bytes()[..10]);
    for (key, headers, expected) in [
        (
            "copied",
            vec![("x-amz-copy-source", "/test-bucket/gzip")],
            Some("gzip"),
        ),
        (
            "replaced",
            vec![
                ("x-amz-copy-source", "/test-bucket/gzip"),
                ("x-amz-metadata-directive", "REPLACE"),
                ("content-encoding", "gzip, br"),
            ],
            Some("gzip, br"),
        ),
        (
            "cleared",
            vec![
                ("x-amz-copy-source", "/test-bucket/gzip"),
                ("x-amz-metadata-directive", "REPLACE"),
            ],
            None,
        ),
    ] {
        let copied = request(
            server.address,
            "PUT",
            &format!("/test-bucket/{key}"),
            vec![],
            &headers,
            Some(SECRET),
        )
        .await;
        assert_eq!(copied.status, 200, "{}", copied.text());
        assert_encoded(server.address, key, expected).await;
    }
    let compound = request(
        server.address,
        "PUT",
        "/test-bucket/compound",
        gzip_bytes(),
        &[("content-encoding", "gzip, br")],
        Some(SECRET),
    )
    .await;
    assert_eq!(compound.status, 200, "{}", compound.text());
    assert_encoded(server.address, "compound", Some("gzip, br")).await;
    for value in [
        "gzip,,br",
        "gzip;level=1",
        "aws-chunked",
        "gzip, aws-chunked",
    ] {
        let bad = request(
            server.address,
            "PUT",
            "/test-bucket/bad",
            gzip_bytes(),
            &[("content-encoding", value)],
            Some(SECRET),
        )
        .await;
        assert_eq!(bad.status, 400, "encoding {value}: {}", bad.text());
    }
    let too_long = "x".repeat(513);
    let bad = request(
        server.address,
        "PUT",
        "/test-bucket/large",
        gzip_bytes(),
        &[("content-encoding", &too_long)],
        Some(SECRET),
    )
    .await;
    assert_eq!(bad.status, 400, "{}", bad.text());
    let unsupported = request(
        server.address,
        "PUT",
        "/test-bucket/unsupported",
        gzip_bytes(),
        &[("cache-control", "no-cache")],
        Some(SECRET),
    )
    .await;
    assert_eq!(unsupported.status, 501);
    server.stop().await;
}
async fn stage(address: SocketAddr) -> (String, String) {
    let created = request(
        address,
        "POST",
        "/test-bucket/multipart-gzip?uploads",
        vec![],
        &[("content-encoding", "gzip")],
        Some(SECRET),
    )
    .await;
    assert_eq!(created.status, 200, "{}", created.text());
    let id = created.tag("UploadId");
    let part = request(
        address,
        "PUT",
        &format!("/test-bucket/multipart-gzip?uploadId={id}&partNumber=1"),
        gzip_bytes(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(part.status, 200, "{}", part.text());
    (id, part.headers["etag"].to_str().unwrap().to_owned())
}
async fn finish(address: SocketAddr, id: &str, etag: &str) {
    let xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    let completed = request(
        address,
        "POST",
        &format!("/test-bucket/multipart-gzip?uploadId={id}"),
        xml.into_bytes(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(completed.status, 200, "{}", completed.text());
    assert_encoded(address, "multipart-gzip", Some("gzip")).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_multipart_session_retains_encoding_after_gateway_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let server = Running::start(store.clone(), dir.path()).await;
    let (id, etag) = stage(server.address).await;
    server.stop().await;
    let server = Running::start(store, dir.path()).await;
    finish(server.address, &id, &etag).await;
    server.stop().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_multipart_session_retains_encoding_after_raw_reopen_and_spool_loss() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let transient = dir.path().join("temporary");
    let pool =
        pool::Pool::create_image(&image, 128 * 1024 * 1024, volume::Limits::default()).unwrap();
    let server = Running::start_with_state(
        pool.user_objects(),
        &transient,
        None,
        Some(native_state(&pool)),
    )
    .await;
    let (id, etag) = stage(server.address).await;
    server.stop().await;
    drop(pool);
    std::fs::remove_dir_all(&transient).unwrap();
    let pool = pool::Pool::open(&[image], volume::Limits::default()).unwrap();
    let server = Running::start_with_state(
        pool.user_objects(),
        &transient,
        None,
        Some(native_state(&pool)),
    )
    .await;
    finish(server.address, &id, &etag).await;
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decoded_aws_chunked_removes_only_transport_coding() {
    use base64::Engine;
    let dir = tempfile::tempdir().unwrap();
    let server = Running::start(Arc::new(MemoryStore::default()), dir.path()).await;
    for (key, codings, expected) in [
        ("aws-only", "aws-chunked", None),
        ("aws-gzip", "gzip, aws-chunked", Some("gzip")),
    ] {
        let path = format!("/test-bucket/{key}");
        let payload = gzip_bytes();
        let checksum = base64::engine::general_purpose::STANDARD
            .encode(crc32fast::hash(&payload).to_be_bytes());
        let mut frame = format!("{:x}\r\n", payload.len()).into_bytes();
        frame.extend(&payload);
        frame.extend(format!("\r\n0\r\n\r\nx-amz-checksum-crc32: {checksum}\r\n\r\n").into_bytes());
        let decoded = payload.len().to_string();
        let mut headers = signed_headers(
            server.address,
            "PUT",
            &path,
            &frame,
            &[
                ("content-encoding", codings),
                ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
                ("x-amz-decoded-content-length", &decoded),
                ("x-amz-trailer", "x-amz-checksum-crc32"),
            ],
            (ACCESS, None),
        );
        let amzdate = &headers["x-amz-date"];
        let date = &amzdate[..8];
        let scope = format!("{date}/us-east-1/s3/aws4_request");
        let signed = headers.keys().cloned().collect::<Vec<_>>().join(";");
        let canonical_headers = headers
            .iter()
            .map(|(key, value)| format!("{key}:{}\n", value.trim()))
            .collect::<String>();
        let canonical = format!(
            "PUT\n{path}\n\n{canonical_headers}\n{signed}\n{}",
            headers["x-amz-content-sha256"]
        );
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amzdate}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical.as_bytes()))
        );
        let signing = hmac(
            &hmac(
                &hmac(&hmac(format!("AWS4{SECRET}").as_bytes(), date), "us-east-1"),
                "s3",
            ),
            "aws4_request",
        );
        let signature = hex::encode(hmac(&signing, &string_to_sign));
        headers.insert("authorization".into(),format!("AWS4-HMAC-SHA256 Credential={ACCESS}/{scope}, SignedHeaders={signed}, Signature={signature}"));
        let put = send(
            server.address,
            "PUT",
            &path,
            frame,
            headers.into_iter().collect(),
        )
        .await;
        assert_eq!(put.status, 200, "{}", put.text());
        assert_encoded(server.address, key, expected).await;
    }
    server.stop().await;
}
