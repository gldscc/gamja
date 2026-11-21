#[path = "http/admission.rs"]
mod admission;
#[path = "http/deadlines.rs"]
mod deadlines;
#[path = "http/maintenance.rs"]
mod maintenance;
#[path = "http/shared_read_bench.rs"]
mod shared_read_bench;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use contracts::ObjectService;
use hmac::{Hmac, KeyInit, Mac};
use http_body_util::{BodyExt, Full};
use md5::{Digest, Md5};
use model::*;
use s3::{Config, Credential, Gateway};
use sha2::Sha256;

const ACCESS: &str = "test-access";
const SECRET: &str = "test-secret";

#[derive(Default)]
struct MemoryStore {
    objects: Mutex<StoredObjects>,
    history: Mutex<BTreeMap<(u64, u128), Vec<u8>>>,
    next: AtomicU64,
    buffered_puts: AtomicU64,
    put_gate: Mutex<Option<Arc<PutGate>>>,
}
#[derive(Default)]
struct PutGate {
    started: std::sync::atomic::AtomicBool,
    released: Mutex<bool>,
    changed: std::sync::Condvar,
    calls: AtomicU64,
}
type StoredObjects = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;
impl ObjectService for MemoryStore {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.objects
            .lock()
            .unwrap()
            .get(&(dataset.0, key.to_owned()))
            .map(|(object, _)| object.clone())
            .ok_or(Error::NotFound)
    }
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        if let Some(gate) = self.put_gate.lock().unwrap().clone() {
            gate.calls.fetch_add(1, Ordering::Relaxed);
            gate.started.store(true, Ordering::Release);
            let mut released = gate.released.lock().unwrap();
            while !*released {
                released = gate.changed.wait(released).unwrap();
            }
        }
        let mut bytes = Vec::new();
        input.read_to_end(&mut bytes)?;
        let mut objects = self.objects.lock().unwrap();
        let current = objects
            .get(&(dataset.0, key.to_owned()))
            .map_or(0, |(object, _)| object.generation);
        let previous = objects
            .get(&(dataset.0, key.to_owned()))
            .map(|(object, _)| object);
        if !matches_condition(condition, previous) {
            return Err(Error::Conflict("version".to_owned()));
        }
        let operation = OperationId(self.next.fetch_add(1, Ordering::Relaxed) as u128 + 1);
        let object = CommittedObject {
            dataset_id: dataset,
            key: key.to_owned(),
            generation: current + 1,
            receipt: PreparedReceipt {
                dataset_id: dataset,
                operation_id: operation,
                content_hash: ChunkId::from_bytes(&bytes),
                logical_bytes: bytes.len() as u64,
            },
        };
        let mut object = ObjectInfo::from_blob(object, application_metadata.to_vec())?;
        object.modified_unix_seconds = Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
        self.history
            .lock()
            .unwrap()
            .insert((dataset.0, operation.0), bytes.clone());
        objects.insert((dataset.0, key.to_owned()), (object.clone(), bytes));
        Ok(object)
    }
    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        mut bytes: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.buffered_puts.fetch_add(1, Ordering::Relaxed);
        self.put_object(dataset, key, &mut bytes, condition, metadata)
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let history = self.history.lock().unwrap();
        let ObjectReference::Blob(receipt) = &object.reference else {
            return Err(Error::InvalidArgument("reference"));
        };
        let bytes = history
            .get(&(object.dataset_id.0, receipt.operation_id.0))
            .ok_or(Error::NotFound)?;
        let end = offset
            .checked_add(length)
            .ok_or(Error::InvalidArgument("range"))?;
        let range = bytes
            .get(offset as usize..end as usize)
            .ok_or(Error::InvalidArgument("range"))?;
        output.write_all(range)?;
        Ok(())
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let mut objects = self.objects.lock().unwrap();
        if !matches_condition(
            condition,
            objects
                .get(&(dataset.0, key.to_owned()))
                .map(|(object, _)| object),
        ) {
            return Err(Error::Conflict("version".to_owned()));
        }
        objects.remove(&(dataset.0, key.to_owned()));
        Ok(())
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let objects = self.objects.lock().unwrap();
        let mut found = objects
            .iter()
            .filter(|((id, key), _)| {
                *id == dataset.0
                    && key.starts_with(prefix)
                    && after.is_none_or(|after| key.as_str() > after)
            })
            .map(|(_, (object, _))| object.clone())
            .take(limit + 1)
            .collect::<Vec<_>>();
        let more = found.len() > limit;
        found.truncate(limit);
        let next_cursor = if more {
            found.last().map(|object| object.key.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            objects: found,
            next_cursor,
        })
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let mut objects = self.objects.lock().unwrap();
        let (mut object, data) = objects
            .remove(&(dataset.0, source.to_owned()))
            .ok_or(Error::NotFound)?;
        object.key = destination.to_owned();
        objects.insert((dataset.0, destination.to_owned()), (object, data));
        Ok(())
    }
}

fn matches_condition(condition: ObjectCondition, previous: Option<&ObjectInfo>) -> bool {
    match condition {
        ObjectCondition::Any => true,
        ObjectCondition::Missing => previous.is_none(),
        ObjectCondition::Version(version) => {
            previous.is_some_and(|object| object.version == version)
        }
    }
}
struct Running {
    gateway: Gateway,
    address: SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<()>>,
}
impl Running {
    async fn start(store: Arc<dyn ObjectService>, path: &std::path::Path) -> Self {
        Self::start_with_policy(store, path, None).await
    }
    async fn start_with_policy(
        store: Arc<dyn ObjectService>,
        path: &std::path::Path,
        policy: Option<s3::Policy>,
    ) -> Self {
        Self::start_with_state(store, path, policy, None).await
    }
    async fn start_with_state(
        store: Arc<dyn ObjectService>,
        path: &std::path::Path,
        policy: Option<s3::Policy>,
        persistent: Option<s3::PersistentState>,
    ) -> Self {
        Self::start_with_timeout(store, path, policy, persistent, Duration::from_secs(10)).await
    }
    async fn start_with_timeout(
        store: Arc<dyn ObjectService>,
        path: &std::path::Path,
        policy: Option<s3::Policy>,
        persistent: Option<s3::PersistentState>,
        timeout: Duration,
    ) -> Self {
        Self::start_with_admission(store, path, policy, persistent, timeout, 4).await
    }
    async fn start_with_admission(
        store: Arc<dyn ObjectService>,
        path: &std::path::Path,
        policy: Option<s3::Policy>,
        persistent: Option<s3::PersistentState>,
        timeout: Duration,
        active: usize,
    ) -> Self {
        Self::start_with_limits(store, path, policy, persistent, timeout, active, 64).await
    }
    async fn start_with_limits(
        store: Arc<dyn ObjectService>,
        path: &std::path::Path,
        policy: Option<s3::Policy>,
        persistent: Option<s3::PersistentState>,
        timeout: Duration,
        active: usize,
        connections: usize,
    ) -> Self {
        let mut config = Config::new(path.to_owned());
        config
            .buckets
            .insert("test-bucket".to_owned(), DatasetId(1));
        config.credentials.push(Credential {
            access_key: ACCESS.to_owned(),
            secret_key: SECRET.to_owned(),
            buckets: vec!["test-bucket".to_owned()],
            read: true,
            write: true,
        });
        config.max_object_bytes = 8 * 1024 * 1024;
        config.max_spool_bytes = 64 * 1024 * 1024;
        config.request_timeout = timeout;
        config.max_active_requests = active;
        config.max_connections = connections;
        config.persistent_state = persistent;
        if let Some(policy) = policy {
            config.policies.insert(ACCESS.to_owned(), policy);
        }
        Self::serve_config(store, config).await
    }

    async fn serve_config(store: Arc<dyn ObjectService>, config: Config) -> Self {
        let gateway = Gateway::new(store, config).unwrap();
        let handle = gateway.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            gateway
                .serve(listener, async {
                    let _ = rx.await;
                })
                .await
        });
        Self {
            gateway: handle,
            address,
            stop,
            task,
        }
    }
    async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(12), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn shutdown_closes_idle_keepalive_without_waiting_for_request_timeout() {
    let directory = tempfile::tempdir().unwrap();
    let server = Running::start(Arc::new(MemoryStore::default()), directory.path()).await;
    let socket = tokio::net::TcpStream::connect(server.address)
        .await
        .unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(socket))
            .await
            .unwrap();
    let client = tokio::spawn(connection);
    let response = sender
        .send_request(
            http::Request::builder()
                .uri("/test-bucket/no-credentials")
                .header("host", server.address.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    response.into_body().collect().await.unwrap();
    // Keep the client sender alive so server shutdown, rather than client drop, closes the socket.
    tokio::time::timeout(Duration::from_secs(2), server.stop())
        .await
        .expect("idle connection delayed drain until its ten-second request timeout");
    tokio::time::timeout(Duration::from_secs(1), client)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(sender);
}

struct FailRecordBatch {
    inner: Arc<dyn contracts::StateStore>,
    prefix: &'static str,
    phase: Option<&'static str>,
    armed: std::sync::atomic::AtomicBool,
}
impl contracts::StateStore for FailRecordBatch {
    fn load(&self, key: &str) -> Result<Option<contracts::StateValue>> {
        self.inner.load(key)
    }
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.inner.save(key, bytes)
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.inner.remove(key)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<contracts::StatePage> {
        self.inner.list(prefix, after, limit)
    }
    fn apply(&self, changes: &[contracts::StateMutation]) -> Result<()> {
        let matches = changes.iter().any(|change| {
            change.key.starts_with(self.prefix)
                && change.value.as_ref().is_some_and(|bytes| {
                    self.phase.is_none_or(|phase| {
                        serde_json::from_slice::<serde_json::Value>(bytes)
                            .ok()
                            .and_then(|value| {
                                value
                                    .get("phase")
                                    .and_then(|value| value.as_str())
                                    .map(str::to_owned)
                            })
                            .as_deref()
                            == Some(phase)
                    })
                })
        });
        if matches && self.armed.swap(false, Ordering::AcqRel) {
            return Err(Error::Io(std::io::Error::other(
                "injected state publication failure",
            )));
        }
        self.inner.apply(changes)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_failed_part_reference_is_recovered_without_quota_leak() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        dir.path().join("pool.img"),
        128 * 1024 * 1024,
        volume::Limits::default(),
    )
    .unwrap();
    let records: Arc<dyn contracts::StateStore> = Arc::new(FailRecordBatch {
        inner: pool.protocol_records("s3-state").unwrap(),
        prefix: "p/",
        phase: None,
        armed: std::sync::atomic::AtomicBool::new(true),
    });
    let persistent = s3::PersistentState {
        records: records.clone(),
        parts: pool.tenant_protocol_objects("s3-parts").unwrap(),
    };
    let server = Running::start_with_state(
        pool.user_objects(),
        &dir.path().join("tmp"),
        None,
        Some(persistent),
    )
    .await;
    let created = request(
        server.address,
        "POST",
        "/test-bucket/retry?uploads",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    let id = created.tag("UploadId");
    let body = b"retry payload";
    let failed = request(
        server.address,
        "PUT",
        &format!("/test-bucket/retry?uploadId={id}&partNumber=1"),
        body.to_vec(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(failed.status, 500, "{}", failed.text());
    assert_eq!(records.list("q/", None, 128).unwrap().keys.len(), 1);
    let retry = request(
        server.address,
        "PUT",
        &format!("/test-bucket/retry?uploadId={id}&partNumber=1"),
        body.to_vec(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(retry.status, 200, "{}", retry.text());
    let control: serde_json::Value =
        serde_json::from_slice(&records.load("control").unwrap().unwrap()).unwrap();
    assert_eq!(
        control["bytes"].as_u64(),
        Some(64 * 1024 + 4096 + body.len() as u64)
    );
    assert_eq!(control["slots"].as_u64(), Some(1));
    assert_eq!(
        request(
            server.address,
            "DELETE",
            &format!("/test-bucket/retry?uploadId={id}"),
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .status,
        204
    );
    let control: serde_json::Value =
        serde_json::from_slice(&records.load("control").unwrap().unwrap()).unwrap();
    assert_eq!(control["bytes"].as_u64(), Some(0));
    assert_eq!(control["slots"].as_u64(), Some(0));
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_publication_ledger_replays_original_after_external_overwrite_or_delete_recreate() {
    for shared in [false, true] {
        for delete_first in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let image = dir.path().join("pool.img");
            let transient = dir.path().join("tmp");
            let pool =
                pool::Pool::create_image(&image, 128 * 1024 * 1024, volume::Limits::default())
                    .unwrap();
            let backend: Arc<dyn ObjectService> = if shared {
                Arc::new(
                    objects::FileObjects::new(pool.filesystem(DatasetId(1), true).unwrap())
                        .unwrap(),
                )
            } else {
                pool.user_objects()
            };
            let persistent = s3::PersistentState {
                records: Arc::new(FailRecordBatch {
                    inner: pool.protocol_records("s3-state").unwrap(),
                    prefix: "u/",
                    phase: Some("Done"),
                    armed: std::sync::atomic::AtomicBool::new(true),
                }),
                parts: pool.tenant_protocol_objects("s3-parts").unwrap(),
            };
            let server =
                Running::start_with_state(backend.clone(), &transient, None, Some(persistent))
                    .await;
            let created = request(
                server.address,
                "POST",
                "/test-bucket/replay?uploads",
                vec![],
                &[],
                Some(SECRET),
            )
            .await;
            let id = created.tag("UploadId");
            let part = request(
                server.address,
                "PUT",
                &format!("/test-bucket/replay?uploadId={id}&partNumber=1"),
                b"completed body".to_vec(),
                &[],
                Some(SECRET),
            )
            .await;
            let etag = part.headers["etag"].to_str().unwrap();
            let xml = format!(
                "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
            );
            let failed = request(
                server.address,
                "POST",
                &format!("/test-bucket/replay?uploadId={id}"),
                xml.clone().into_bytes(),
                &[],
                Some(SECRET),
            )
            .await;
            assert_eq!(failed.status, 500, "{}", failed.text());
            let original = request(
                server.address,
                "HEAD",
                "/test-bucket/replay",
                vec![],
                &[],
                Some(SECRET),
            )
            .await;
            assert_eq!(original.status, 200);
            let original_etag = original.headers["etag"].to_str().unwrap().to_owned();
            if delete_first {
                let deleted = request(
                    server.address,
                    "DELETE",
                    "/test-bucket/replay",
                    vec![],
                    &[],
                    Some(SECRET),
                )
                .await;
                assert_eq!(deleted.status, 204);
            }
            let overwritten = request(
                server.address,
                "PUT",
                "/test-bucket/replay",
                b"external replacement".to_vec(),
                &[],
                Some(SECRET),
            )
            .await;
            assert_eq!(overwritten.status, 200, "{}", overwritten.text());
            let version = backend.head_object(DatasetId(1), "replay").unwrap().version;
            server.stop().await;
            drop(backend);
            drop(pool);
            std::fs::remove_dir_all(&transient).unwrap();
            let pool = pool::Pool::open(&[image], volume::Limits::default()).unwrap();
            let backend: Arc<dyn ObjectService> = if shared {
                Arc::new(
                    objects::FileObjects::new(pool.filesystem(DatasetId(1), false).unwrap())
                        .unwrap(),
                )
            } else {
                pool.user_objects()
            };
            let server = Running::start_with_state(
                backend.clone(),
                &transient,
                None,
                Some(native_state(&pool)),
            )
            .await;
            let replay = request(
                server.address,
                "POST",
                &format!("/test-bucket/replay?uploadId={id}"),
                xml.into_bytes(),
                &[],
                Some(SECRET),
            )
            .await;
            assert_eq!(replay.status, 200, "{}", replay.text());
            assert_eq!(replay.tag("ETag"), original_etag);
            let visible = request(
                server.address,
                "GET",
                "/test-bucket/replay",
                vec![],
                &[],
                Some(SECRET),
            )
            .await;
            assert_eq!(visible.body, b"external replacement");
            assert_eq!(
                backend.head_object(DatasetId(1), "replay").unwrap().version,
                version
            );
            server.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_crc64_completion_and_expiration_use_raw_records_only() {
    use s3s::crypto::Checksum as _;
    let dir = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        dir.path().join("pool.img"),
        128 * 1024 * 1024,
        volume::Limits::default(),
    )
    .unwrap();
    let records = pool.protocol_records("s3-state").unwrap();
    let server = Running::start_with_state(
        pool.user_objects(),
        &dir.path().join("tmp"),
        None,
        Some(native_state(&pool)),
    )
    .await;
    let mut digest = s3s::checksum::ChecksumHasher {
        crc64nvme: Some(s3s::crypto::Crc64Nvme::new()),
        ..Default::default()
    };
    let body = b"raw checksum body";
    digest.update(body);
    let checksum = digest.finalize().checksum_crc64nvme.unwrap();
    let created = request(
        server.address,
        "POST",
        "/test-bucket/crc?uploads",
        vec![],
        &[
            ("x-amz-checksum-algorithm", "CRC64NVME"),
            ("x-amz-checksum-type", "FULL_OBJECT"),
        ],
        Some(SECRET),
    )
    .await;
    let id = created.tag("UploadId");
    let part = request(
        server.address,
        "PUT",
        &format!("/test-bucket/crc?uploadId={id}&partNumber=1"),
        body.to_vec(),
        &[("x-amz-checksum-crc64nvme", &checksum)],
        Some(SECRET),
    )
    .await;
    assert_eq!(part.status, 200, "{}", part.text());
    let etag = part.headers["etag"].to_str().unwrap();
    let xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag><ChecksumCRC64NVME>{checksum}</ChecksumCRC64NVME></Part></CompleteMultipartUpload>"
    );
    let completed = request(
        server.address,
        "POST",
        &format!("/test-bucket/crc?uploadId={id}"),
        xml.into_bytes(),
        &[
            ("x-amz-checksum-crc64nvme", &checksum),
            ("x-amz-checksum-type", "FULL_OBJECT"),
        ],
        Some(SECRET),
    )
    .await;
    assert_eq!(completed.status, 200, "{}", completed.text());
    assert!(completed.text().contains(&checksum));
    let key = format!("u/{id}");
    let old = records.load(&key).unwrap().unwrap();
    let mut upload: serde_json::Value = serde_json::from_slice(&old).unwrap();
    let touched = upload["session"]["touched"].as_u64().unwrap();
    upload["session"]["touched"] = serde_json::Value::from(0);
    records
        .apply(&[
            contracts::StateMutation {
                key,
                condition: contracts::StateCondition::Revision(ChunkId::from_bytes(&old)),
                value: Some(serde_json::to_vec(&upload).unwrap()),
            },
            contracts::StateMutation {
                key: format!("t/{touched:020}/{id}"),
                condition: contracts::StateCondition::Any,
                value: None,
            },
            contracts::StateMutation {
                key: format!("t/{:020}/{id}", 0),
                condition: contracts::StateCondition::Missing,
                value: Some(id.as_bytes().to_vec()),
            },
        ])
        .unwrap();
    server.gateway.cleanup_multipart().await.unwrap();
    assert!(records.load(&format!("u/{id}")).unwrap().is_none());
    let control: serde_json::Value =
        serde_json::from_slice(&records.load("control").unwrap().unwrap()).unwrap();
    assert_eq!(control["slots"].as_u64(), Some(0));
    assert_eq!(control["bytes"].as_u64(), Some(0));
    assert_eq!(
        request(
            server.address,
            "GET",
            "/test-bucket/crc",
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .body,
        body
    );
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_upload_listing_uses_ordered_paged_index() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        dir.path().join("pool.img"),
        128 * 1024 * 1024,
        volume::Limits::default(),
    )
    .unwrap();
    let server = Running::start_with_state(
        pool.user_objects(),
        &dir.path().join("tmp"),
        None,
        Some(native_state(&pool)),
    )
    .await;
    for key in ["a/x", "a-", "b"] {
        let created = request(
            server.address,
            "POST",
            &format!("/test-bucket/{key}?uploads"),
            vec![],
            &[],
            Some(SECRET),
        )
        .await;
        assert_eq!(created.status, 200, "{}", created.text());
    }
    let first = request(
        server.address,
        "GET",
        "/test-bucket?uploads&max-uploads=1",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(first.status, 200, "{}", first.text());
    assert!(first.text().contains("<Key>a-</Key>"), "{}", first.text());
    let marker = first.tag("NextUploadIdMarker");
    let second = request(
        server.address,
        "GET",
        &format!("/test-bucket?uploads&max-uploads=1&key-marker=a-&upload-id-marker={marker}"),
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(second.status, 200, "{}", second.text());
    assert!(
        second.text().contains("<Key>a/x</Key>"),
        "{}",
        second.text()
    );
    server.stop().await;
}

fn native_state(pool: &pool::Pool) -> s3::PersistentState {
    s3::PersistentState {
        records: pool.protocol_records("s3-state").unwrap(),
        parts: pool.tenant_protocol_objects("s3-parts").unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_parts_survive_raw_pool_reopen_after_transient_directory_is_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let transient = dir.path().join("transient");
    let pool =
        pool::Pool::create_image(&image, 256 * 1024 * 1024, volume::Limits::default()).unwrap();
    let server = Running::start_with_state(
        pool.user_objects(),
        &transient,
        None,
        Some(native_state(&pool)),
    )
    .await;
    assert!(!transient.join("uploads").exists());
    assert!(!transient.join("objects").exists());
    let created = request(
        server.address,
        "POST",
        "/test-bucket/raw-multi?uploads",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(created.status, 200, "{}", created.text());
    let id = created.tag("UploadId");
    let first = request(
        server.address,
        "PUT",
        &format!("/test-bucket/raw-multi?uploadId={id}&partNumber=1"),
        vec![7; 5 * 1024 * 1024],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(first.status, 200, "{}", first.text());
    let etag = first.headers["etag"].to_str().unwrap().to_owned();
    let listed = request(
        server.address,
        "GET",
        "/test-bucket?list-type=2",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(listed.status, 200, "{}", listed.text());
    assert!(
        !listed.text().contains("<Key>"),
        "private part leaked: {}",
        listed.text()
    );
    server.stop().await;
    drop(pool);
    std::fs::remove_dir_all(&transient).unwrap();
    let pool = pool::Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
    let server = Running::start_with_state(
        pool.user_objects(),
        &transient,
        None,
        Some(native_state(&pool)),
    )
    .await;
    let listed = request(
        server.address,
        "GET",
        &format!("/test-bucket/raw-multi?uploadId={id}"),
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(listed.status, 200, "{}", listed.text());
    assert!(listed.text().contains("<PartNumber>1</PartNumber>"));
    let xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    let completed = request(
        server.address,
        "POST",
        &format!("/test-bucket/raw-multi?uploadId={id}"),
        xml.clone().into_bytes(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(completed.status, 200, "{}", completed.text());
    let object = request(
        server.address,
        "GET",
        "/test-bucket/raw-multi",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(object.status, 200, "{}", object.text());
    assert_eq!(object.body.len(), 5 * 1024 * 1024);
    assert!(object.body.iter().all(|byte| *byte == 7));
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
    let replay = request(
        server.address,
        "POST",
        &format!("/test-bucket/raw-multi?uploadId={id}"),
        xml.into_bytes(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(replay.status, 200, "{}", replay.text());
    assert_eq!(completed.tag("ETag"), replay.tag("ETag"));
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_filesystem_shared_namespace_is_visible_in_both_directions() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = Arc::new(
        metadata::MetadataStore::create(dir.path().join("metadata"), 1024 * 1024).unwrap(),
    );
    let blob = Arc::new(blob::BlobStore::create(dir.path().join("blob")).unwrap());
    let filesystem = Arc::new(
        filesystem::FileSystem::create(
            dir.path().join("filesystem"),
            DatasetId(1),
            metadata,
            blob,
            1024 * 1024,
        )
        .unwrap(),
    );
    let objects = Arc::new(objects::FileObjects::new(filesystem.clone()).unwrap());
    let server = Running::start(objects.clone(), &dir.path().join("gateway")).await;
    let put = request(
        server.address,
        "PUT",
        "/test-bucket/dir/file",
        b"hello".to_vec(),
        &[("content-type", "text/plain"), ("x-amz-meta-source", "s3")],
        Some(SECRET),
    )
    .await;
    assert_eq!(put.status, 200, "{}", put.text());
    let old_etag = put.headers["etag"].to_str().unwrap().to_owned();
    let parent = filesystem.lookup(1, "dir").unwrap();
    let inode = filesystem.lookup(parent, "file").unwrap();
    let mut bytes = [0u8; 5];
    filesystem.read(inode, 0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"hello");
    assert_eq!(
        objects
            .head_object(DatasetId(1), "dir/file")
            .unwrap()
            .content_hash,
        Some(ChunkId::from_bytes(b"hello"))
    );
    filesystem.write(inode, 0, b"world").unwrap();
    let get = request(
        server.address,
        "GET",
        "/test-bucket/dir/file",
        vec![],
        &[("x-amz-checksum-mode", "ENABLED")],
        Some(SECRET),
    )
    .await;
    assert_eq!(get.status, 200, "{}", get.text());
    assert_eq!(get.body, b"world");
    assert!(get.headers["etag"].to_str().unwrap().starts_with("\"v1-"));
    assert_ne!(get.headers["etag"], old_etag);
    assert!(!get.headers.contains_key("x-amz-meta-source"));
    assert!(!get.headers.contains_key("x-amz-checksum-sha256"));
    assert_eq!(
        objects
            .head_object(DatasetId(1), "dir/file")
            .unwrap()
            .content_hash,
        None
    );
    let conditional = request(
        server.address,
        "PUT",
        "/test-bucket/dir/file",
        b"stale".to_vec(),
        &[("if-match", &old_etag)],
        Some(SECRET),
    )
    .await;
    assert_eq!(conditional.status, 412, "{}", conditional.text());
    let native = filesystem
        .create_node(
            1,
            "native",
            filesystem::model::Kind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    filesystem
        .write(native, 0, b"from native filesystem")
        .unwrap();
    let get = request(
        server.address,
        "GET",
        "/test-bucket/native",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(get.status, 200, "{}", get.text());
    assert_eq!(get.body, b"from native filesystem");
    let deleted = request(
        server.address,
        "DELETE",
        "/test-bucket/dir/file",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(deleted.status, 204);
    assert!(filesystem.lookup(parent, "file").is_err());
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iam_explicit_prefix_deny_overrides_allow_including_copy_source() {
    let dir = tempfile::tempdir().unwrap();
    let policy=s3::Policy::from_json(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"},{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::test-bucket/private/*"}]}"#).unwrap();
    let server =
        Running::start_with_policy(Arc::new(MemoryStore::default()), dir.path(), Some(policy))
            .await;
    assert_eq!(
        request(
            server.address,
            "PUT",
            "/test-bucket/private/secret",
            b"secret".to_vec(),
            &[],
            Some(SECRET)
        )
        .await
        .status,
        200
    );
    assert_eq!(
        request(
            server.address,
            "GET",
            "/test-bucket/private/secret",
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .status,
        403
    );
    assert_eq!(
        request(
            server.address,
            "HEAD",
            "/test-bucket/private/secret",
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .status,
        403
    );
    assert_eq!(
        request(
            server.address,
            "PUT",
            "/test-bucket/public-copy",
            vec![],
            &[("x-amz-copy-source", "/test-bucket/private/secret")],
            Some(SECRET)
        )
        .await
        .status,
        403
    );
    assert_eq!(
        request(
            server.address,
            "PUT",
            "/test-bucket/public",
            b"public".to_vec(),
            &[],
            Some(SECRET)
        )
        .await
        .status,
        200
    );
    assert_eq!(
        request(
            server.address,
            "GET",
            "/test-bucket/public",
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .status,
        200
    );
    server.stop().await;
}

struct Response {
    status: u16,
    headers: http::HeaderMap,
    body: Vec<u8>,
}
impl Response {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn tag(&self, name: &str) -> String {
        let text = self.text();
        text.split_once(&format!("<{name}>"))
            .unwrap()
            .1
            .split_once(&format!("</{name}>"))
            .unwrap()
            .0
            .to_owned()
    }
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

async fn request(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: Vec<u8>,
    extra: &[(&str, &str)],
    secret: Option<&str>,
) -> Response {
    request_using(address, method, path, body, extra, (ACCESS, secret)).await
}

async fn request_using(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: Vec<u8>,
    extra: &[(&str, &str)],
    credential: (&str, Option<&str>),
) -> Response {
    let headers = signed_headers(address, method, path, &body, extra, credential);
    send(address, method, path, body, headers.into_iter().collect()).await
}

fn signed_headers(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
    extra: &[(&str, &str)],
    credential: (&str, Option<&str>),
) -> BTreeMap<String, String> {
    let (access, secret) = credential;
    let mut timestamp = Vec::new();
    s3s::dto::Timestamp::from(std::time::SystemTime::now())
        .format(s3s::dto::TimestampFormat::DateTime, &mut timestamp)
        .unwrap();
    let timestamp = String::from_utf8(timestamp).unwrap();
    let amzdate = timestamp[..19].replace(['-', ':'], "") + "Z";
    let date = &amzdate[..8];
    let payload = hex::encode(Sha256::digest(body));
    let mut headers = BTreeMap::new();
    headers.insert("host".to_owned(), address.to_string());
    headers.insert("x-amz-content-sha256".to_owned(), payload.clone());
    headers.insert("x-amz-date".to_owned(), amzdate.clone());
    for (name, value) in extra {
        headers.insert(name.to_ascii_lowercase(), (*value).to_owned());
    }
    if let Some(secret) = secret {
        let (uri, query) = path.split_once('?').unwrap_or((path, ""));
        let mut query = query
            .split('&')
            .filter(|part| !part.is_empty())
            .map(|part| {
                let (key, value) = part.split_once('=').unwrap_or((part, ""));
                (key, value)
            })
            .collect::<Vec<_>>();
        query.sort_unstable();
        let query = query
            .into_iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("&");
        let signed = headers.keys().cloned().collect::<Vec<_>>().join(";");
        let canonical_headers = headers
            .iter()
            .map(|(key, value)| format!("{key}:{}\n", value.trim()))
            .collect::<String>();
        let canonical =
            format!("{method}\n{uri}\n{query}\n{canonical_headers}\n{signed}\n{payload}");
        let scope = format!("{date}/us-east-1/s3/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amzdate}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical.as_bytes()))
        );
        let datekey = hmac(format!("AWS4{secret}").as_bytes(), date);
        let regionkey = hmac(&datekey, "us-east-1");
        let servicekey = hmac(&regionkey, "s3");
        let signingkey = hmac(&servicekey, "aws4_request");
        let signature = hex::encode(hmac(&signingkey, &string_to_sign));
        headers.insert("authorization".to_owned(),format!("AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed}, Signature={signature}"));
    }
    headers
}

async fn send(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
) -> Response {
    let socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let io = hyper_util::rt::TokioIo::new(socket);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut request = http::Request::builder()
        .method(method)
        .uri(path)
        .header("connection", "close");
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = sender
        .send_request(request.body(Full::new(Bytes::from(body))).unwrap())
        .await
        .unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    Response {
        status,
        headers,
        body,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_http_objects_ranges_conditions_copy_and_default_deny() {
    let dir = tempfile::tempdir().unwrap();
    let server = Running::start(Arc::new(MemoryStore::default()), dir.path()).await;
    let address = server.address;
    assert_eq!(
        request(address, "GET", "/test-bucket/key", vec![], &[], None)
            .await
            .status,
        403
    );
    assert_eq!(
        request(
            address,
            "GET",
            "/test-bucket/key",
            vec![],
            &[],
            Some("wrong-secret")
        )
        .await
        .status,
        403
    );
    assert_eq!(
        request(
            address,
            "GET",
            "/other-bucket/key",
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .status,
        403
    );
    let put = request(
        address,
        "PUT",
        "/test-bucket/key",
        b"hello world".to_vec(),
        &[
            ("content-type", "text/plain"),
            ("x-amz-meta-origin", "integration"),
        ],
        Some(SECRET),
    )
    .await;
    assert_eq!(put.status, 200, "{}", put.text());
    let etag = put.headers["etag"].to_str().unwrap().to_owned();
    assert_eq!(
        etag,
        format!("\"{}\"", hex::encode(Md5::digest(b"hello world")))
    );
    let head = request(
        address,
        "HEAD",
        "/test-bucket/key",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(head.status, 200);
    assert_eq!(head.headers["content-length"], "11");
    assert_eq!(head.headers["x-amz-meta-origin"], "integration");
    let get = request(
        address,
        "GET",
        "/test-bucket/key",
        vec![],
        &[("range", "bytes=6-10")],
        Some(SECRET),
    )
    .await;
    assert_eq!(get.status, 206, "{}", get.text());
    assert_eq!(get.body, b"world");
    assert_eq!(get.headers["content-range"], "bytes 6-10/11");
    assert_eq!(
        request(
            address,
            "GET",
            "/test-bucket/key",
            vec![],
            &[("if-none-match", &etag)],
            Some(SECRET)
        )
        .await
        .status,
        304
    );
    assert_eq!(
        request(
            address,
            "PUT",
            "/test-bucket/key",
            b"new".to_vec(),
            &[("if-none-match", "*")],
            Some(SECRET)
        )
        .await
        .status,
        412
    );
    assert_eq!(
        request(
            address,
            "PUT",
            "/test-bucket/bad",
            b"bad".to_vec(),
            &[("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")],
            Some(SECRET)
        )
        .await
        .status,
        400
    );
    assert_eq!(
        request(
            address,
            "HEAD",
            "/test-bucket/bad",
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .status,
        404
    );
    let copied = request(
        address,
        "PUT",
        "/test-bucket/copy",
        vec![],
        &[("x-amz-copy-source", "/test-bucket/key")],
        Some(SECRET),
    )
    .await;
    assert_eq!(copied.status, 200, "{}", copied.text());
    assert_eq!(
        request(
            address,
            "GET",
            "/test-bucket/copy",
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .body,
        b"hello world"
    );
    assert_eq!(
        request(
            address,
            "DELETE",
            "/test-bucket/key",
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .status,
        204
    );
    assert_eq!(
        request(
            address,
            "DELETE",
            "/test-bucket/key",
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .status,
        204
    );
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_v2_paginates_and_groups_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    let server = Running::start(Arc::new(MemoryStore::default()), dir.path()).await;
    let address = server.address;
    for key in ["a/one", "a/two", "b", "c"] {
        assert_eq!(
            request(
                address,
                "PUT",
                &format!("/test-bucket/{key}"),
                vec![1],
                &[],
                Some(SECRET)
            )
            .await
            .status,
            200
        );
    }
    let list = request(
        address,
        "GET",
        "/test-bucket?list-type=2&delimiter=%2F&max-keys=1",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(list.status, 200, "{}", list.text());
    assert!(list.text().contains("<Prefix>a/</Prefix>"));
    let token = list.tag("NextContinuationToken");
    let next = request(
        address,
        "GET",
        &format!("/test-bucket?list-type=2&delimiter=%2F&max-keys=1&continuation-token={token}"),
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(next.status, 200, "{}", next.text());
    assert!(next.text().contains("<Key>b</Key>"), "{}", next.text());
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multipart_survives_gateway_restart_completes_and_aborts() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let server = Running::start(store.clone(), dir.path()).await;
    let created = request(
        server.address,
        "POST",
        "/test-bucket/multi?uploads",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(created.status, 200, "{}", created.text());
    let id = created.tag("UploadId");
    let first = request(
        server.address,
        "PUT",
        &format!("/test-bucket/multi?uploadId={id}&partNumber=1"),
        vec![7; 5 * 1024 * 1024],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(first.status, 200, "{}", first.text());
    let first_etag = first.headers["etag"].to_str().unwrap().to_owned();
    server.stop().await;
    let server = Running::start(store, dir.path()).await;
    let parts = request(
        server.address,
        "GET",
        &format!("/test-bucket/multi?uploadId={id}"),
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(parts.status, 200, "{}", parts.text());
    assert!(parts.text().contains("<PartNumber>1</PartNumber>"));
    let last = request(
        server.address,
        "PUT",
        &format!("/test-bucket/multi?uploadId={id}&partNumber=2"),
        b"end".to_vec(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(last.status, 200, "{}", last.text());
    let last_etag = last.headers["etag"].to_str().unwrap().to_owned();
    let xml=format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{first_etag}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{last_etag}</ETag></Part></CompleteMultipartUpload>").into_bytes();
    let completed = request(
        server.address,
        "POST",
        &format!("/test-bucket/multi?uploadId={id}"),
        xml.clone(),
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(completed.status, 200, "{}", completed.text());
    let repeated = request(
        server.address,
        "POST",
        &format!("/test-bucket/multi?uploadId={id}"),
        xml,
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(repeated.status, 200, "{}", repeated.text());
    assert_eq!(completed.tag("ETag"), repeated.tag("ETag"));
    let get = request(
        server.address,
        "GET",
        "/test-bucket/multi",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    assert_eq!(get.status, 200, "{}", get.text());
    assert_eq!(get.body.len(), 5 * 1024 * 1024 + 3);
    assert_eq!(&get.body[get.body.len() - 3..], b"end");
    let created = request(
        server.address,
        "POST",
        "/test-bucket/abort?uploads",
        vec![],
        &[],
        Some(SECRET),
    )
    .await;
    let abort_id = created.tag("UploadId");
    assert_eq!(
        request(
            server.address,
            "DELETE",
            &format!("/test-bucket/abort?uploadId={abort_id}"),
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .status,
        204
    );
    assert_eq!(
        request(
            server.address,
            "GET",
            &format!("/test-bucket/abort?uploadId={abort_id}"),
            vec![],
            &[],
            Some(SECRET)
        )
        .await
        .status,
        404
    );
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crc64_full_object_checksums_are_verified_for_put_and_multipart() {
    use s3s::crypto::Checksum as _;
    let data = b"checksum payload";
    let mut hasher = s3s::checksum::ChecksumHasher {
        crc64nvme: Some(s3s::crypto::Crc64Nvme::new()),
        ..Default::default()
    };
    hasher.update(data);
    let checksum = hasher.finalize().checksum_crc64nvme.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let server = Running::start(Arc::new(MemoryStore::default()), dir.path()).await;
    let put = request(
        server.address,
        "PUT",
        "/test-bucket/checksum",
        data.to_vec(),
        &[("x-amz-checksum-crc64nvme", &checksum)],
        Some(SECRET),
    )
    .await;
    assert_eq!(put.status, 200, "{}", put.text());
    assert_eq!(put.headers["x-amz-checksum-crc64nvme"], checksum);
    let head = request(
        server.address,
        "HEAD",
        "/test-bucket/checksum",
        vec![],
        &[("x-amz-checksum-mode", "ENABLED")],
        Some(SECRET),
    )
    .await;
    assert_eq!(head.status, 200);
    assert_eq!(head.headers["x-amz-checksum-crc64nvme"], checksum);
    let bad = request(
        server.address,
        "PUT",
        "/test-bucket/bad-checksum",
        data.to_vec(),
        &[("x-amz-checksum-crc64nvme", "AAAAAAAAAAA=")],
        Some(SECRET),
    )
    .await;
    assert_eq!(bad.status, 400, "{}", bad.text());
    let created = request(
        server.address,
        "POST",
        "/test-bucket/multi-checksum?uploads",
        vec![],
        &[
            ("x-amz-checksum-algorithm", "CRC64NVME"),
            ("x-amz-checksum-type", "FULL_OBJECT"),
        ],
        Some(SECRET),
    )
    .await;
    assert_eq!(created.status, 200, "{}", created.text());
    let id = created.tag("UploadId");
    let part = request(
        server.address,
        "PUT",
        &format!("/test-bucket/multi-checksum?uploadId={id}&partNumber=1"),
        data.to_vec(),
        &[("x-amz-checksum-crc64nvme", &checksum)],
        Some(SECRET),
    )
    .await;
    assert_eq!(part.status, 200, "{}", part.text());
    let etag = part.headers["etag"].to_str().unwrap();
    let xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag><ChecksumCRC64NVME>{checksum}</ChecksumCRC64NVME></Part></CompleteMultipartUpload>"
    );
    let completed = request(
        server.address,
        "POST",
        &format!("/test-bucket/multi-checksum?uploadId={id}"),
        xml.into_bytes(),
        &[
            ("x-amz-checksum-crc64nvme", &checksum),
            ("x-amz-checksum-type", "FULL_OBJECT"),
        ],
        Some(SECRET),
    )
    .await;
    assert_eq!(completed.status, 200, "{}", completed.text());
    assert!(completed.text().contains(&checksum));
    server.stop().await;
}

#[path = "http/authentication.rs"]
mod authentication;

#[path = "http/encoding.rs"]
mod encoding;

#[path = "http/preflight.rs"]
mod preflight;
