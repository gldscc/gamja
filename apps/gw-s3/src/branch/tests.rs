#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use super::handlers::BRANCH_ENVELOPE_PREFIX;
use super::http_wire::{
    BodyReadError, ChunkedDecoder, MAX_BRANCH_BODY_BYTES, ProxyTimeouts, ReadHeadError,
    hmac_sha256, read_full_body_with_limit, read_http_head_from,
};
use super::{BranchProxyState, serve_branch_proxy, serve_branch_proxy_with_timeouts};
use auth::sigv4::{hex_encode_lower, sha256_hex};
use contracts::{
    ObjectService,
    containers::{Container, Create, Directory, Kind as ContainerKind},
};
use model::{
    ChunkId, DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage, Result,
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::Instant,
};

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

#[derive(Default)]
struct TestObjects {
    data: Mutex<ObjectMap>,
}

impl ObjectService for TestObjects {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.data
            .lock()
            .unwrap()
            .get(&(dataset.0, key.to_owned()))
            .map(|(info, _)| info.clone())
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        _condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        let hash = ChunkId::from_bytes(&buf);
        let mut map = self.data.lock().unwrap();
        let seq = map.len() as u64 + 1;
        let info = ObjectInfo::from_file(
            dataset,
            key.to_owned(),
            FileReference {
                export_id: [1; 16],
                inode: seq,
                generation: seq,
                change: seq,
            },
            buf.len() as u64,
            Some(hash),
            metadata.to_vec(),
            Some(1_700_000_000),
        )?;
        map.insert((dataset.0, key.to_owned()), (info.clone(), buf));
        Ok(info)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let map = self.data.lock().unwrap();
        let (_, bytes) = map
            .get(&(object.dataset_id.0, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let start = offset as usize;
        let end = start.saturating_add(length as usize).min(bytes.len());
        output.write_all(&bytes[start..end])?;
        Ok(())
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        _condition: ObjectCondition,
    ) -> Result<()> {
        self.data
            .lock()
            .unwrap()
            .remove(&(dataset.0, key.to_owned()))
            .map(|_| ())
            .ok_or(Error::NotFound)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let map = self.data.lock().unwrap();
        let mut objs = Vec::new();
        for ((ds, k), (info, _)) in map.iter() {
            if *ds == dataset.0 && k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a) {
                objs.push(info.clone());
                if objs.len() >= limit {
                    break;
                }
            }
        }
        Ok(ObjectPage {
            objects: objs,
            next_cursor: None,
        })
    }

    fn rename_object(&self, _dataset: DatasetId, _source: &str, _destination: &str) -> Result<()> {
        Err(Error::InvalidArgument("unsupported"))
    }
}

struct TestDirectory;

impl Directory for TestDirectory {
    fn containers(&self, _kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(Vec::new())
    }
    fn create(&self, _request: Create) -> Result<Container> {
        Err(Error::InvalidArgument("unsupported"))
    }
    fn delete(&self, _kind: ContainerKind, _name: &str, _revision: u64) -> Result<()> {
        Err(Error::InvalidArgument("unsupported"))
    }
    fn enter(&self, _dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

fn sign_request_headers(
    method: &str,
    host: &str,
    target: &str,
    payload_hash: &str,
    ak: &str,
    sk: &str,
) -> (String, String) {
    let amz_date = "20261129T030000Z";
    let date = &amz_date[..8];
    let region = "us-east-1";
    let service = "s3";
    let signed = "host;x-amz-content-sha256;x-amz-date";
    let canon_hdrs =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let canon_req = format!("{method}\n{target}\n\n{canon_hdrs}\n{signed}\n{payload_hash}");
    let canon_hash = sha256_hex(canon_req.as_bytes());
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canon_hash}");
    let k_date = hmac_sha256(format!("AWS4{sk}").as_bytes(), date.as_bytes()).unwrap();
    let k_region = hmac_sha256(&k_date, region.as_bytes()).unwrap();
    let k_service = hmac_sha256(&k_region, service.as_bytes()).unwrap();
    let k_signing = hmac_sha256(&k_service, b"aws4_request").unwrap();
    let sig = hex_encode_lower(&hmac_sha256(&k_signing, sts.as_bytes()).unwrap());
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed}, Signature={sig}"
    );
    (amz_date.to_owned(), auth)
}

fn make_test_state(inner_s3_addr: SocketAddr, objects: Arc<TestObjects>) -> Arc<BranchProxyState> {
    let mut buckets = BTreeMap::new();
    buckets.insert("demo".to_owned(), DatasetId(1));
    Arc::new(BranchProxyState {
        objects,
        catalog: Arc::new(TestDirectory),
        buckets,
        static_credentials: vec![s3::Credential {
            access_key: "AKWRITE01".to_owned(),
            secret_key: "SKWRITE01".to_owned(),
            buckets: vec!["demo".to_owned()],
            read: true,
            write: true,
        }],
        authority: None,
        quarantine: Arc::new(auth::QuarantineSet::new()),
        writers: Arc::new(crate::shield::RecentWriterTracker::new()),
        shield: Arc::new(crate::shield::GatewayShieldDetector::with_defaults()),
        inner_s3_addr,
    })
}

async fn read_single_http_response(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "unexpected EOF waiting for response head");
        buf.extend_from_slice(&tmp[..n]);
    };
    let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let content_len = head_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < content_len {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "unexpected EOF reading response body");
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    (head_str, body)
}

#[test]
fn chunked_decoder_rejects_overflow_size_with_400_no_panic() {
    for malicious in [
        b"ffffffffffffffff\r\n".as_slice(),
        b"fffffffffffffffe\r\n".as_slice(),
        b"10000000000000000\r\n".as_slice(),
        b"+5\r\n".as_slice(),
    ] {
        let mut dec = ChunkedDecoder::new(MAX_BRANCH_BODY_BYTES);
        let mut out = Vec::new();
        let err = dec.push(malicious, Some(&mut out)).unwrap_err();
        assert!(
            matches!(err, BodyReadError::InvalidArgument(_)),
            "expected InvalidArgument for {malicious:?}, got {err:?}"
        );
        assert_eq!(err.status_and_code().0, 400);
    }
}

#[test]
fn chunked_decoder_rejects_oversize_chunk_with_413() {
    let mut dec = ChunkedDecoder::new(64);
    let mut out = Vec::new();
    let err = dec.push(b"41\r\n", Some(&mut out)).unwrap_err();
    assert_eq!(err, BodyReadError::PayloadTooLarge);
    assert_eq!(err.status_and_code().0, 413);
}

#[test]
fn chunked_decoder_incremental_preserves_pipelined_leftover() {
    let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Tr: v\r\n\r\nGET /next HTTP/1.1\r\n";
    let mut dec = ChunkedDecoder::new(MAX_BRANCH_BODY_BYTES);
    let mut out = Vec::new();
    let mut total_consumed = 0usize;
    for byte in wire.chunks(1) {
        let (consumed, done) = dec.push(byte, Some(&mut out)).unwrap();
        total_consumed += consumed;
        if done {
            break;
        }
    }
    assert_eq!(out, b"hello world");
    assert_eq!(&wire[total_consumed..], b"GET /next HTTP/1.1\r\n");
}

#[tokio::test]
async fn read_full_body_with_limit_rejects_oversize_content_length_without_reading() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client_task = tokio::spawn(async move {
        let _sock = TcpStream::connect(addr).await.unwrap();
        // Intentionally send zero body bytes and hold socket open.
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let (mut server_sock, _) = listener.accept().await.unwrap();
    let headers = vec![("content-length".to_owned(), "65".to_owned())];
    let mut carry = Vec::new();
    let start = Instant::now();
    let err = read_full_body_with_limit(
        &mut server_sock,
        &headers,
        &mut carry,
        64,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err, BodyReadError::PayloadTooLarge);
    assert!(start.elapsed() < Duration::from_millis(500));
    client_task.abort();
}

#[tokio::test]
async fn read_http_head_from_slowloris_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client_task = tokio::spawn(async move {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(b"GET /demo/k.txt HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let (mut server_sock, _) = listener.accept().await.unwrap();
    let mut carry = Vec::new();
    let (_stop_tx, mut stop_rx) = watch::channel(false);
    let timeouts = ProxyTimeouts {
        head_read: Duration::from_millis(50),
        ..Default::default()
    };
    let start = Instant::now();
    let err = read_http_head_from(&mut server_sock, &mut carry, false, timeouts, &mut stop_rx)
        .await
        .unwrap_err();
    assert!(matches!(err, ReadHeadError::Timeout));
    assert!(start.elapsed() < Duration::from_millis(500));
    client_task.abort();
}

#[tokio::test]
async fn unauthenticated_huge_content_length_returns_403_without_reading_body() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let objects = Arc::new(TestObjects::default());
    let state = make_test_state("127.0.0.1:1".parse().unwrap(), objects);
    let srv = tokio::spawn(serve_branch_proxy(proxy_listener, state, stop_rx));

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "PUT /demo/huge.bin HTTP/1.1\r\nHost: {proxy_addr}\r\nx-gamja-branch: exp\r\nContent-Length: 999999999999\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.unwrap();

    let (head, _) = read_single_http_response(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 403 Forbidden"), "head: {head}");

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn authenticated_huge_content_length_returns_413_without_oom() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let objects = Arc::new(TestObjects::default());
    let state = make_test_state("127.0.0.1:1".parse().unwrap(), objects);
    let srv = tokio::spawn(serve_branch_proxy(proxy_listener, state, stop_rx));

    let host = proxy_addr.to_string();
    let (amz_date, auth) = sign_request_headers(
        "PUT",
        &host,
        "/demo/huge.bin",
        "UNSIGNED-PAYLOAD",
        "AKWRITE01",
        "SKWRITE01",
    );
    let huge_len = MAX_BRANCH_BODY_BYTES + 1;
    let req = format!(
        "PUT /demo/huge.bin HTTP/1.1\r\nHost: {host}\r\nx-gamja-branch: exp\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: UNSIGNED-PAYLOAD\r\nAuthorization: {auth}\r\nContent-Length: {huge_len}\r\n\r\n"
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(req.as_bytes()).await.unwrap();

    let (head, body) = read_single_http_response(&mut client).await;
    assert!(
        head.starts_with("HTTP/1.1 413 Payload Too Large"),
        "head: {head}"
    );
    assert!(String::from_utf8_lossy(&body).contains("EntityTooLarge"));

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn malicious_chunk_size_overflow_returns_400_no_panic() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let objects = Arc::new(TestObjects::default());
    let state = make_test_state("127.0.0.1:1".parse().unwrap(), objects);
    let srv = tokio::spawn(serve_branch_proxy(proxy_listener, state, stop_rx));

    let host = proxy_addr.to_string();
    let (amz_date, auth) = sign_request_headers(
        "PUT",
        &host,
        "/demo/badchunk.bin",
        "UNSIGNED-PAYLOAD",
        "AKWRITE01",
        "SKWRITE01",
    );
    let req = format!(
        "PUT /demo/badchunk.bin HTTP/1.1\r\nHost: {host}\r\nx-gamja-branch: exp\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: UNSIGNED-PAYLOAD\r\nAuthorization: {auth}\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n"
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(req.as_bytes()).await.unwrap();

    let (head, _) = read_single_http_response(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 400 Bad Request"), "head: {head}");

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn keepalive_main_followed_by_branch_is_isolated() {
    let inner_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner_addr = inner_listener.local_addr().unwrap();
    let inner_hits = Arc::new(AtomicUsize::new(0));
    let inner_hits_srv = Arc::clone(&inner_hits);
    let inner_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = inner_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&inner_hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nmain-v1",
                    )
                    .await;
            });
        }
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let objects = Arc::new(TestObjects::default());
    let state = make_test_state(inner_addr, Arc::clone(&objects));
    let srv = tokio::spawn(serve_branch_proxy(proxy_listener, state, stop_rx));

    let host = proxy_addr.to_string();
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();

    // Request #1: main latest over Keep-Alive
    let req1 =
        format!("GET /demo/k.txt HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n");
    client.write_all(req1.as_bytes()).await.unwrap();
    let (head1, body1) = read_single_http_response(&mut client).await;
    assert!(head1.starts_with("HTTP/1.1 200 OK"), "head1: {head1}");
    assert!(
        head1
            .to_ascii_lowercase()
            .contains("connection: keep-alive"),
        "head1: {head1}"
    );
    assert_eq!(body1, b"main-v1");

    // Request #2 on the SAME TCP socket: PUT to branch `exp`
    let payload = b"exp-v2";
    let payload_hash = sha256_hex(payload);
    let (amz_date, auth) = sign_request_headers(
        "PUT",
        &host,
        "/demo/k.txt",
        &payload_hash,
        "AKWRITE01",
        "SKWRITE01",
    );
    let req2 = format!(
        "PUT /demo/k.txt HTTP/1.1\r\nHost: {host}\r\nx-gamja-branch: exp\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload_hash}\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    client.write_all(req2.as_bytes()).await.unwrap();
    client.write_all(payload).await.unwrap();
    let (head2, _) = read_single_http_response(&mut client).await;
    assert!(head2.starts_with("HTTP/1.1 200 OK"), "head2: {head2}");
    assert!(
        head2.to_ascii_lowercase().contains("x-gamja-branch: exp"),
        "head2: {head2}"
    );

    // Request #3 on the SAME TCP socket: GET from branch `exp`
    let empty_hash = sha256_hex(b"");
    let (amz_date3, auth3) = sign_request_headers(
        "GET",
        &host,
        "/demo/k.txt",
        &empty_hash,
        "AKWRITE01",
        "SKWRITE01",
    );
    let req3 = format!(
        "GET /demo/k.txt HTTP/1.1\r\nHost: {host}\r\nx-gamja-branch: exp\r\nx-amz-date: {amz_date3}\r\nx-amz-content-sha256: {empty_hash}\r\nAuthorization: {auth3}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(req3.as_bytes()).await.unwrap();
    let (head3, body3) = read_single_http_response(&mut client).await;
    assert!(head3.starts_with("HTTP/1.1 200 OK"), "head3: {head3}");
    assert!(
        head3.to_ascii_lowercase().contains("x-gamja-branch: exp"),
        "head3: {head3}"
    );
    assert_eq!(body3, b"exp-v2");

    // Inner main server MUST have only seen Request #1!
    assert_eq!(inner_hits.load(Ordering::SeqCst), 1);

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
    inner_srv.abort();
}

#[tokio::test]
async fn keepalive_main_put_and_pipelined_branch_put_are_isolated() {
    let inner_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner_addr = inner_listener.local_addr().unwrap();
    let inner_hits = Arc::new(AtomicUsize::new(0));
    let inner_hits_srv = Arc::clone(&inner_hits);
    let inner_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = inner_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&inner_hits_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        && buf.len() >= pos + 4 + 7
                    {
                        break;
                    }
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let objects = Arc::new(TestObjects::default());
    let state = make_test_state(inner_addr, Arc::clone(&objects));
    let srv = tokio::spawn(serve_branch_proxy(proxy_listener, state, stop_rx));

    let host = proxy_addr.to_string();
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();

    // Pipeline Request #1 (main PUT Content-Length: 7) and Request #2 (exp PUT) in one TCP write.
    let req1 =
        format!("PUT /demo/main.txt HTTP/1.1\r\nHost: {host}\r\nContent-Length: 7\r\n\r\nmain-v1");
    let payload2 = b"exp-pipe";
    let payload2_hash = sha256_hex(payload2);
    let (amz_date, auth) = sign_request_headers(
        "PUT",
        &host,
        "/demo/main.txt",
        &payload2_hash,
        "AKWRITE01",
        "SKWRITE01",
    );
    let req2 = format!(
        "PUT /demo/main.txt HTTP/1.1\r\nHost: {host}\r\nx-gamja-branch: exp\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload2_hash}\r\nAuthorization: {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload2.len()
    );
    let mut combined = Vec::new();
    combined.extend_from_slice(req1.as_bytes());
    combined.extend_from_slice(req2.as_bytes());
    combined.extend_from_slice(payload2);
    client.write_all(&combined).await.unwrap();

    let (head1, _) = read_single_http_response(&mut client).await;
    assert!(head1.starts_with("HTTP/1.1 200 OK"), "head1: {head1}");
    let (head2, _) = read_single_http_response(&mut client).await;
    assert!(head2.starts_with("HTTP/1.1 200 OK"), "head2: {head2}");
    assert!(
        head2.to_ascii_lowercase().contains("x-gamja-branch: exp"),
        "head2: {head2}"
    );

    assert_eq!(inner_hits.load(Ordering::SeqCst), 1);
    let stored = objects
        .data
        .lock()
        .unwrap()
        .get(&(1, format!("{BRANCH_ENVELOPE_PREFIX}exp\x1e\x1emain.txt")))
        .map(|(_, data)| data.clone());
    assert_eq!(stored.as_deref(), Some(b"exp-pipe".as_slice()));

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
    inner_srv.abort();
}

#[tokio::test]
async fn slowloris_partial_header_returns_408_cleanly() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let objects = Arc::new(TestObjects::default());
    let state = make_test_state("127.0.0.1:1".parse().unwrap(), objects);
    let timeouts = ProxyTimeouts {
        head_read: Duration::from_millis(50),
        ..Default::default()
    };
    let srv = tokio::spawn(serve_branch_proxy_with_timeouts(
        proxy_listener,
        state,
        stop_rx,
        timeouts,
    ));

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client
        .write_all(b"GET /demo/k.txt HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();

    let (head, _) = read_single_http_response(&mut client).await;
    assert!(
        head.starts_with("HTTP/1.1 408 Request Timeout"),
        "head: {head}"
    );

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}
