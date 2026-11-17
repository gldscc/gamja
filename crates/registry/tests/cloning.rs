#[allow(dead_code)]
mod support;
use contracts::{ObjectCloning, ObjectService, StateStore};
use model::*;
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use support::{DATASET, TestAuth, begin, client};

struct Observed {
    inner: Arc<dyn ObjectService>,
    enabled: bool,
    lost_reply: AtomicBool,
    clones: AtomicUsize,
    source_read_bytes: AtomicU64,
}
impl ObjectCloning for Observed {
    fn domain_id(&self) -> [u8; 16] {
        self.inner.cloning().unwrap().domain_id()
    }
    fn max_bytes(&self) -> u64 {
        self.inner.cloning().unwrap().max_bytes()
    }
    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.clones.fetch_add(1, Ordering::Relaxed);
        let object = self
            .inner
            .cloning()
            .unwrap()
            .clone_object(domain, source, target, condition, metadata)?;
        if self.lost_reply.swap(false, Ordering::AcqRel) {
            return Err(Error::OutcomeUnknown("injected clone reply loss".into()));
        }
        Ok(object)
    }
}
impl ObjectService for Observed {
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        self.enabled.then_some(self)
    }
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.inner.head_object(dataset, key)
    }
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.inner
            .put_object(dataset, key, input, condition, metadata)
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        if object.key.starts_with("upload-data/") {
            self.source_read_bytes.fetch_add(length, Ordering::Relaxed);
        }
        self.inner.get_range(object, offset, length, output)
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.inner.delete_object(dataset, key, condition)
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.inner.list_objects(dataset, prefix, after, limit)
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, target: &str) -> Result<()> {
        self.inner.rename_object(dataset, source, target)
    }
}
struct Server {
    address: std::net::SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    objects: Arc<Observed>,
    records: Arc<dyn StateStore>,
}
impl Server {
    async fn start(
        pool: &pool::Pool,
        spool: std::path::PathBuf,
        enabled: bool,
        lost: bool,
    ) -> Self {
        let objects = Arc::new(Observed {
            inner: pool.tenant_protocol_objects("clone-blobs").unwrap(),
            enabled,
            lost_reply: AtomicBool::new(lost),
            clones: AtomicUsize::new(0),
            source_read_bytes: AtomicU64::new(0),
        });
        let records = pool.protocol_records("clone-state").unwrap();
        let gateway = registry::Gateway::new(
            objects.clone(),
            records.clone(),
            registry::Config::new(DATASET, spool),
            Arc::new(TestAuth),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            gateway
                .serve(listener, async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
            gateway.quiesce(Duration::from_secs(5)).await.unwrap();
        });
        Self {
            address,
            stop,
            task,
            objects,
            records,
        }
    }
    async fn stop(self) {
        let _ = self.stop.send(());
        self.task.await.unwrap();
    }
    fn counts(&self) -> serde_json::Value {
        serde_json::from_slice(&self.records.load("control").unwrap().unwrap()).unwrap()
    }
}
fn bytes() -> Vec<u8> {
    let mut seed = 17u64;
    (0..1024 * 1024)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}

#[tokio::test]
async fn one_mib_native_clone_reduces_actual_roots_and_fallback_preserves_actual_sha_read() {
    let body = bytes();
    let mut counts = Vec::new();
    for enabled in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let pool = support::pool(&dir.path().join("pool.img"));
        let server = Server::start(&pool, dir.path().join("spool"), enabled, false).await;
        let before = pool.raw_store().generation().unwrap();
        let location = begin(server.address, "measured", "writer").await;
        let target = client::parameter(&location, "digest", &client::digest(&body));
        let response =
            client::call(server.address, "PUT", &target, &body, &[], Some("writer")).await;
        assert_eq!(
            response.status,
            201,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        counts.push(pool.raw_store().generation().unwrap() - before);
        assert_eq!(
            server.objects.clones.load(Ordering::Relaxed),
            usize::from(enabled)
        );
        assert_eq!(
            server.objects.source_read_bytes.load(Ordering::Relaxed),
            body.len() as u64,
            "actual source bytes must be SHA verified once in either path"
        );
        assert_eq!(server.counts()["bytes"], 0);
        let read = client::call(
            server.address,
            "GET",
            &client::path(&response.location()),
            &[],
            &[],
            Some("reader"),
        )
        .await;
        assert_eq!(read.body, body);
        // A wrong digest must be rejected before calling clone, without leaking quota on cancel.
        let location = begin(server.address, "wrong", "writer").await;
        let response = client::call(
            server.address,
            "PUT",
            &client::parameter(&location, "digest", &client::digest(b"wrong")),
            &body,
            &[],
            Some("writer"),
        )
        .await;
        assert_eq!(response.status, 400);
        assert_eq!(
            server.objects.clones.load(Ordering::Relaxed),
            usize::from(enabled)
        );
        assert_eq!(
            client::call(
                server.address,
                "DELETE",
                &client::path(&location),
                &[],
                &[],
                Some("writer")
            )
            .await
            .status,
            204
        );
        assert_eq!(server.counts()["bytes"], 0);
        server.stop().await;
    }
    eprintln!(
        "1MiB roots same-source generic={} clone={}",
        counts[0], counts[1]
    );
    assert!(counts[1] < counts[0]);
}

#[tokio::test]
async fn lost_clone_reply_keeps_source_quota_and_reopens_for_explicit_final_retry() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let body = bytes();
    let target;
    {
        let pool = support::pool(&image);
        let server = Server::start(&pool, dir.path().join("spool"), true, true).await;
        let location = begin(server.address, "lost", "writer").await;
        target = client::parameter(&location, "digest", &client::digest(&body));
        assert_eq!(
            client::call(server.address, "PUT", &target, &body, &[], Some("writer"))
                .await
                .status,
            503
        );
        assert_eq!(
            server.objects.clones.load(Ordering::Relaxed),
            1,
            "unknown commit must not be automatically retried"
        );
        assert_eq!(server.counts()["uploads"], 1);
        assert_eq!(server.counts()["bytes"], body.len());
        assert_eq!(
            server
                .objects
                .list_objects(DATASET, "upload-data/", None, 128)
                .unwrap()
                .objects
                .len(),
            1,
            "source survives clone publication until terminal/cleanup"
        );
        server.stop().await;
    }
    let pool = pool::Pool::open(&[image], volume::Limits::default()).unwrap();
    let server = Server::start(&pool, dir.path().join("spool"), true, false).await;
    let response = client::call(server.address, "PUT", &target, &[], &[], Some("writer")).await;
    assert_eq!(response.status, 201);
    assert_eq!(
        server.objects.source_read_bytes.load(Ordering::Relaxed),
        body.len() as u64
    );
    assert_eq!(server.counts()["uploads"], 0);
    assert_eq!(server.counts()["bytes"], 0);
    assert!(
        server
            .records
            .list("gc/", None, 128)
            .unwrap()
            .keys
            .is_empty()
    );
    assert!(
        server
            .objects
            .list_objects(DATASET, "upload-data/", None, 128)
            .unwrap()
            .objects
            .is_empty()
    );
    assert_eq!(
        client::call(
            server.address,
            "GET",
            &client::path(&response.location()),
            &[],
            &[],
            Some("reader")
        )
        .await
        .body,
        body
    );
    server.stop().await;
}

#[tokio::test]
async fn corrupted_private_source_fails_actual_read_before_clone_publication() {
    use std::io::{Seek, SeekFrom};
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let pool = support::pool(&image);
    let server = Server::start(&pool, dir.path().join("spool"), true, false).await;
    let body = bytes();
    let location = begin(server.address, "corrupt", "writer").await;
    assert_eq!(
        client::call(
            server.address,
            "PATCH",
            &client::path(&location),
            &body,
            &[],
            Some("writer")
        )
        .await
        .status,
        202
    );
    let source = server
        .objects
        .list_objects(DATASET, "upload-data/", None, 128)
        .unwrap()
        .objects
        .pop()
        .unwrap();
    let ObjectReference::Blob(receipt) = source.reference else {
        panic!()
    };
    let mut cursor = pool.blob().manifest(&receipt).unwrap();
    let entry = cursor.next_chunk().unwrap().unwrap();
    let locator = cursor.locator(entry.handle).unwrap();
    drop(cursor);
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&image)
        .unwrap();
    let offset = volume::format::physical(locator.address).unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut byte = [0];
    file.read_exact(&mut byte).unwrap();
    byte[0] ^= 0x40;
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(&byte).unwrap();
    file.sync_all().unwrap();
    let digest = client::digest(&body);
    assert_eq!(
        client::call(
            server.address,
            "PUT",
            &client::parameter(&location, "digest", &digest),
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        500
    );
    assert_eq!(server.objects.clones.load(Ordering::Relaxed), 0);
    assert_eq!(
        client::call(
            server.address,
            "HEAD",
            &format!("/v2/corrupt/blobs/{digest}"),
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        404
    );
    server.stop().await;
}
