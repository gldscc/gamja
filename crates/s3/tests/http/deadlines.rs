use super::*;
use futures_util::StreamExt;
use hyper::body::Frame;
use std::sync::atomic::AtomicBool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct LongRead {
    started: AtomicBool,
    finished: AtomicBool,
}

impl ObjectService for LongRead {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: dataset,
                key: key.into(),
                generation: 1,
                receipt: PreparedReceipt {
                    dataset_id: dataset,
                    operation_id: OperationId(1),
                    content_hash: ChunkId([0; 32]),
                    logical_bytes: 64 * 1024 * 1024,
                },
            },
            Vec::new(),
        )
    }
    fn get_range(&self, _: &ObjectInfo, _: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        self.started.store(true, Ordering::Release);
        let bytes = [7; 65536];
        let result = (|| {
            for _ in 0..length / 65536 {
                output.write_all(&bytes)?;
            }
            Ok(())
        })();
        self.finished.store(true, Ordering::Release);
        result
    }
    fn put_object(
        &self,
        _: DatasetId,
        _: &str,
        _: &mut dyn Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<ObjectInfo> {
        Err(Error::NotFound)
    }
    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
        Err(Error::NotFound)
    }
    fn list_objects(&self, _: DatasetId, _: &str, _: Option<&str>, _: usize) -> Result<ObjectPage> {
        Err(Error::NotFound)
    }
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Err(Error::NotFound)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keepalive_body_budget_and_stalled_put_or_response_expire_without_leaking_worker() {
    // 1. Reused keepalive request receives a fresh body budget near the prior connection age.
    let directory = tempfile::tempdir().unwrap();
    let server = Running::start_with_timeout(
        Arc::new(MemoryStore::default()),
        directory.path(),
        None,
        None,
        Duration::from_millis(250),
    )
    .await;
    let socket = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    type TestBody = http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake::<_, TestBody>(hyper_util::rt::TokioIo::new(socket))
            .await
            .unwrap();
    let client = tokio::spawn(connection);
    let empty = Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed_unsync();
    let response = sender
        .send_request(
            http::Request::builder()
                .uri("/test-bucket/first")
                .header("host", server.address.to_string())
                .body(empty)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    response.into_body().collect().await.unwrap();
    tokio::time::sleep(Duration::from_millis(160)).await;
    let bytes = vec![42; 1024];
    let headers = signed_headers(
        server.address,
        "PUT",
        "/test-bucket/reused",
        &bytes,
        &[],
        (ACCESS, Some(SECRET)),
    );
    let first = futures_util::stream::once(async {
        Ok::<_, std::io::Error>(Frame::data(Bytes::from(vec![42; 256])))
    });
    let last = futures_util::stream::once(async {
        tokio::time::sleep(Duration::from_millis(160)).await;
        Ok::<_, std::io::Error>(Frame::data(Bytes::from(vec![42; 768])))
    });
    let body = http_body_util::StreamBody::new(first.chain(last)).boxed_unsync();
    let mut req = http::Request::builder()
        .method("PUT")
        .uri("/test-bucket/reused")
        .header("content-length", 1024);
    for (name, value) in headers {
        req = req.header(name, value);
    }
    tokio::time::timeout(Duration::from_secs(1), sender.ready())
        .await
        .unwrap()
        .unwrap();
    let response = sender
        .send_request(req.body(body).unwrap())
        .await
        .expect("connection birth timeout interrupted a valid later request");
    assert_eq!(response.status(), http::StatusCode::OK);
    response.into_body().collect().await.unwrap();
    drop(sender);
    client.await.unwrap().unwrap();
    server.stop().await;

    // 2. Stalled PUT body expires without publishing or leaking worker.
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let server = Running::start_with_timeout(
        store.clone(),
        directory.path(),
        None,
        None,
        Duration::from_millis(100),
    )
    .await;
    let body = vec![23; 128 * 1024];
    let headers = signed_headers(
        server.address,
        "PUT",
        "/test-bucket/stalled",
        &body,
        &[],
        (ACCESS, Some(SECRET)),
    );
    let mut socket = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    let mut req = format!(
        "PUT /test-bucket/stalled HTTP/1.1\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    socket.write_all(req.as_bytes()).await.unwrap();
    socket.write_all(&body[..65536]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(160)).await;
    let mut response = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        socket.take(4096).read_to_end(&mut response),
    )
    .await;
    assert!(store.objects.lock().unwrap().is_empty());
    server
        .gateway
        .quiesce(Duration::from_secs(1))
        .await
        .unwrap();
    server.stop().await;

    // 3. Stalled response reader cannot hold the streaming worker past response deadline.
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(LongRead {
        started: AtomicBool::new(false),
        finished: AtomicBool::new(false),
    });
    let server = Running::start_with_timeout(
        store.clone(),
        directory.path(),
        None,
        None,
        Duration::from_millis(120),
    )
    .await;
    let headers = signed_headers(
        server.address,
        "GET",
        "/test-bucket/large",
        &[],
        &[],
        (ACCESS, Some(SECRET)),
    );
    let mut socket = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    let mut req = "GET /test-bucket/large HTTP/1.1\r\n".to_owned();
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    socket.write_all(req.as_bytes()).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !store.finished.load(Ordering::Acquire) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "slow reader retained backend stream worker"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(store.started.load(Ordering::Acquire));
    server
        .gateway
        .quiesce(Duration::from_secs(1))
        .await
        .unwrap();
    drop(socket);
    server.stop().await;
}
