//! Header-only signed requests prove rejection precedes incoming-body polling/spooling.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn reject_without_continue(
    server: &Running,
    path: &str,
    declared: u64,
    extra: &[(&str, &str)],
) -> (u16, String) {
    let declared = declared.to_string();
    let mut fields = vec![
        ("content-length", declared.as_str()),
        ("expect", "100-continue"),
    ];
    fields.extend_from_slice(extra);
    let headers = signed_headers(
        server.address,
        "PUT",
        path,
        &[],
        &fields,
        (ACCESS, Some(SECRET)),
    );
    let mut socket = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    let mut request = format!("PUT {path} HTTP/1.1\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    socket.write_all(request.as_bytes()).await.unwrap();
    // Do not send any body bytes. Hyper emits 100 Continue when its incoming body is polled.
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !response.ends_with(b"\r\n\r\n") {
            let byte = socket.read_u8().await.unwrap();
            response.push(byte);
            assert!(response.len() < 16384);
        }
    })
    .await
    .expect("header-rejectable request waited for its body");
    let head = String::from_utf8(response.clone()).unwrap();
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(
        status >= 200,
        "request body was polled before rejection: {head}"
    );
    tokio::time::timeout(Duration::from_secs(1), socket.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    (status, String::from_utf8(response).unwrap())
}
fn assert_no_spools(path: &std::path::Path) {
    assert_eq!(
        std::fs::read_dir(path.join("temporary")).unwrap().count(),
        0,
        "preflight rejection created transient body storage"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declared_oversize_put_and_part_reject_before_100_continue_or_spool() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let server = Running::start(store.clone(), directory.path()).await;
    let created = request(
        server.address,
        "POST",
        "/test-bucket/multipart?uploads",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(created.status, 200, "{}", created.text());
    let id = created.tag("UploadId");
    let limit = server.gateway.config().max_object_bytes;
    for path in [
        "/test-bucket/oversized".to_owned(),
        format!("/test-bucket/multipart?partNumber=1&uploadId={id}"),
    ] {
        let (status, response) = reject_without_continue(&server, &path, limit + 1, &[]).await;
        assert_eq!(status, 400, "{response}");
        assert!(
            response.contains("<Code>EntityTooLarge</Code>"),
            "{response}"
        );
        assert_no_spools(directory.path());
    }
    assert!(store.objects.lock().unwrap().is_empty());
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_put_conditions_reject_before_100_continue_or_spool() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let server = Running::start(store.clone(), directory.path()).await;
    let original = b"original bytes";
    let put = request(
        server.address,
        "PUT",
        "/test-bucket/existing",
        original.to_vec(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(put.status, 200, "{}", put.text());
    for (key, name, condition) in [
        ("existing", "if-none-match", "*"),
        ("existing", "if-match", "\"wrong-etag\""),
        ("missing", "if-match", "*"),
    ] {
        let (status, response) = reject_without_continue(
            &server,
            &format!("/test-bucket/{key}"),
            1024 * 1024,
            &[(name, condition)],
        )
        .await;
        assert_eq!(status, 412, "{response}");
        assert!(
            response.contains("<Code>PreconditionFailed</Code>"),
            "{response}"
        );
        assert_no_spools(directory.path());
    }
    let get = request(
        server.address,
        "GET",
        "/test-bucket/existing",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(get.body, original);
    std::fs::remove_dir(directory.path().join("temporary")).unwrap();
    let oversized_metadata = "x".repeat(2049);
    let copy = request(
        server.address,
        "PUT",
        "/test-bucket/bad-copy",
        vec![],
        &[
            ("x-amz-copy-source", "/test-bucket/existing"),
            ("x-amz-metadata-directive", "REPLACE"),
            ("x-amz-meta-description", &oversized_metadata),
        ],
        Some(SECRET),
    )
    .await;
    assert_eq!(copy.status, 400, "{}", copy.text());
    assert!(copy.text().contains("<Code>MetadataTooLarge</Code>"));
    assert!(!directory.path().join("temporary").exists());
    assert_eq!(store.objects.lock().unwrap().len(), 1);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn known_empty_put_and_parts_need_no_transient_file_in_reference_or_native_mode() {
    for native in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let transient = directory.path().join("workspace");
        let pool = native.then(|| {
            pool::Pool::create_image(
                directory.path().join("pool.img"),
                128 * 1024 * 1024,
                volume::Limits::default(),
            )
            .unwrap()
        });
        let store: Arc<dyn ObjectService> = match &pool {
            Some(pool) => pool.user_objects(),
            None => Arc::new(MemoryStore::default()),
        };
        let persistent = pool.as_ref().map(native_state);
        let server = Running::start_with_state(store, &transient, None, persistent).await;
        // Any attempt to create a transient file now fails: zero-byte writes must not need one.
        std::fs::rename(
            transient.join("temporary"),
            transient.join("unused-temporary"),
        )
        .unwrap();
        let put = request(
            server.address,
            "PUT",
            "/test-bucket/empty",
            vec![],
            &[],
            Some(SECRET),
        )
        .await;
        assert_eq!(put.status, 200, "native={native}: {}", put.text());
        assert_eq!(put.headers["etag"], "\"d41d8cd98f00b204e9800998ecf8427e\"");
        let bad = request(
            server.address,
            "PUT",
            "/test-bucket/bad-empty-checksum",
            vec![],
            &[("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")],
            Some(SECRET),
        )
        .await;
        assert_eq!(bad.status, 400, "{}", bad.text());
        assert!(bad.text().contains("<Code>BadDigest</Code>"));
        assert_eq!(
            request(
                server.address,
                "HEAD",
                "/test-bucket/bad-empty-checksum",
                vec![],
                &[],
                Some(SECRET)
            )
            .await
            .status,
            404
        );
        let empty = request(
            server.address,
            "GET",
            "/test-bucket/empty",
            vec![],
            &[],
            Some(SECRET),
        )
        .await;
        assert_eq!(empty.status, 200);
        assert!(empty.body.is_empty());
        let created = request(
            server.address,
            "POST",
            "/test-bucket/empty-multipart?uploads",
            vec![],
            &[],
            Some(SECRET),
        )
        .await;
        assert_eq!(created.status, 200, "{}", created.text());
        let id = created.tag("UploadId");
        let part = request(
            server.address,
            "PUT",
            &format!("/test-bucket/empty-multipart?partNumber=1&uploadId={id}"),
            vec![],
            &[],
            Some(SECRET),
        )
        .await;
        assert_eq!(part.status, 200, "native={native}: {}", part.text());
        let etag = part.headers["etag"].to_str().unwrap();
        let complete = format!(
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
        );
        let done = request(
            server.address,
            "POST",
            &format!("/test-bucket/empty-multipart?uploadId={id}"),
            complete.into_bytes(),
            &[],
            Some(SECRET),
        )
        .await;
        assert_eq!(done.status, 200, "native={native}: {}", done.text());
        let empty = request(
            server.address,
            "GET",
            "/test-bucket/empty-multipart",
            vec![],
            &[],
            Some(SECRET),
        )
        .await;
        assert_eq!(empty.status, 200);
        assert!(empty.body.is_empty());
        assert!(!transient.join("temporary").exists());
        assert_eq!(
            std::fs::read_dir(transient.join("unused-temporary"))
                .unwrap()
                .count(),
            0
        );
        server.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_flush_preserves_native_put_part_and_copy_after_raw_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("pool.img");
    let transient = directory.path().join("workspace");
    let pool =
        pool::Pool::create_image(&image, 128 * 1024 * 1024, volume::Limits::default()).unwrap();
    let server = Running::start_with_state(
        pool.user_objects(),
        &transient,
        None,
        Some(native_state(&pool)),
    )
    .await;
    let payload: Vec<u8> = (0..(257 * 1024 + 23))
        .map(|index| (index % 251) as u8)
        .collect();
    let put = request(
        server.address,
        "PUT",
        "/test-bucket/flush-source",
        payload.clone(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(put.status, 200, "{}", put.text());
    let copy = request(
        server.address,
        "PUT",
        "/test-bucket/flush-copy",
        vec![],
        &[("x-amz-copy-source", "/test-bucket/flush-source")],
        Some(SECRET),
    )
    .await;
    assert_eq!(copy.status, 200, "{}", copy.text());
    let created = request(
        server.address,
        "POST",
        "/test-bucket/flush-multipart?uploads",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(created.status, 200, "{}", created.text());
    let id = created.tag("UploadId");
    let part = request(
        server.address,
        "PUT",
        &format!("/test-bucket/flush-multipart?partNumber=1&uploadId={id}"),
        payload.clone(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(part.status, 200, "{}", part.text());
    let etag = part.headers["etag"].to_str().unwrap();
    let body = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    let done = request(
        server.address,
        "POST",
        &format!("/test-bucket/flush-multipart?uploadId={id}"),
        body.into_bytes(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(done.status, 200, "{}", done.text());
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
    for key in ["flush-source", "flush-copy", "flush-multipart"] {
        let got = request(
            server.address,
            "GET",
            &format!("/test-bucket/{key}"),
            vec![],
            &[],
            Some(SECRET),
        )
        .await;
        assert_eq!(got.status, 200, "{}", got.text());
        assert_eq!(
            got.body, payload,
            "{key} differs after raw reopen and spool loss"
        );
    }
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leased_put_publishes_only_after_checksums_and_can_fall_back_before_reading() {
    check_leased_put(false).await;
    check_leased_put(true).await;
}

async fn check_leased_put(native: bool) {
    struct Lease(Arc<AtomicU64>, u64);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.fetch_sub(self.1, Ordering::Relaxed);
        }
    }

    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let used = Arc::new(AtomicU64::new(0));
    let mut config = Config::new(directory.path().to_owned());
    config.buckets.insert("test-bucket".into(), DatasetId(1));
    config.credentials.push(Credential {
        access_key: ACCESS.into(),
        secret_key: SECRET.into(),
        buckets: vec!["test-bucket".into()],
        read: true,
        write: true,
    });
    let reserve = Arc::new({
        let used = used.clone();
        move |bytes| {
            if bytes == b"fallback".len() {
                return Err(Error::ResourceExhausted(
                    "test byte credits exhausted".into(),
                ));
            }
            let bytes = bytes as u64;
            used.fetch_add(bytes, Ordering::Relaxed);
            Ok(Box::new(Lease(used.clone(), bytes)) as Box<dyn std::any::Any + Send>)
        }
    });
    if native {
        config.put_memory_reserve = Some(reserve);
    } else {
        config.memory_reserve = Some(Arc::new(move |bytes| Ok(reserve(bytes)? as Box<dyn Send>)));
    }
    let server = Running::serve_config(store.clone(), config).await;
    let bytes = vec![81; contracts::MAX_BUFFERED_PUT_BYTES];
    let path = "/test-bucket/buffered";
    let bad = request(
        server.address,
        "PUT",
        path,
        bytes.clone(),
        &[("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")],
        Some(SECRET),
    )
    .await;
    assert_eq!(bad.status, 400, "{}", bad.text());
    assert_eq!(used.load(Ordering::Relaxed), 0);
    assert_eq!(store.buffered_puts.load(Ordering::Relaxed), 0);
    assert!(store.objects.lock().unwrap().is_empty());

    let good = request(
        server.address,
        "PUT",
        path,
        bytes.clone(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(good.status, 200, "{}", good.text());
    assert_eq!(store.buffered_puts.load(Ordering::Relaxed), 1);
    assert_eq!(used.load(Ordering::Relaxed), 0);
    let read = request(server.address, "GET", path, vec![], &[], Some(SECRET)).await;
    assert_eq!(read.status, 200);
    assert_eq!(Sha256::digest(&read.body), Sha256::digest(&bytes));

    let fallback = request(
        server.address,
        "PUT",
        path,
        b"fallback".to_vec(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(fallback.status, 200, "{}", fallback.text());
    assert_eq!(store.buffered_puts.load(Ordering::Relaxed), 1);
    assert_no_spools(directory.path());
    server.stop().await;
}
