#[allow(dead_code)]
mod support;
use contracts::{ObjectService, StateMutation, StatePage, StateStore};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use std::io::{Read, Write};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use support::{Running, begin, client, pool};

struct CleanupGate {
    armed: AtomicUsize,
    entered: tokio::sync::Notify,
    released: Mutex<bool>,
    changed: Condvar,
}
impl CleanupGate {
    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
    }
}
struct ReleaseOnDrop(Arc<CleanupGate>);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}
struct PausedCleanup {
    inner: Arc<dyn ObjectService>,
    gate: Arc<CleanupGate>,
}
impl ObjectService for PausedCleanup {
    fn cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
        self.inner.cloning()
    }
    fn publication(&self) -> Option<&dyn contracts::ObjectPublication> {
        self.inner.publication()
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
        self.inner.get_range(object, offset, length, output)
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        if key.starts_with("upload-data/") && self.gate.armed.swap(0, Ordering::AcqRel) == 1 {
            self.gate.entered.notify_one();
            let released = self.gate.released.lock().unwrap();
            let _ = self
                .gate
                .changed
                .wait_timeout_while(released, std::time::Duration::from_secs(10), |released| {
                    !*released
                })
                .unwrap();
            // The first cleanup fails after being paused, leaving durable GC work.
            return Err(Error::ResourceExhausted(
                "injected private cleanup failure".into(),
            ));
        }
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

#[tokio::test]
async fn durable_terminal_releases_repository_before_private_cleanup_and_gc_recovers_failure() {
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let spool = dir.path().join("spool");
    let body = b"first durable layer";
    let first_digest = client::digest(body);
    let second_digest = client::digest(b"second durable layer");
    let first_target;
    {
        let pool = pool(&image);
        let records = pool.protocol_records("registry-state").unwrap();
        let gate = Arc::new(CleanupGate {
            armed: AtomicUsize::new(1),
            entered: tokio::sync::Notify::new(),
            released: Mutex::new(false),
            changed: Condvar::new(),
        });
        let _release_on_failure = ReleaseOnDrop(gate.clone());
        let gateway = registry::Gateway::new(
            Arc::new(PausedCleanup {
                inner: pool.tenant_protocol_objects("registry-blobs").unwrap(),
                gate: gate.clone(),
            }),
            records.clone(),
            registry::Config::new(support::DATASET, spool.clone()),
            Arc::new(support::TestAuth),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            gateway
                .serve(listener, async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
            gateway.quiesce(Duration::from_secs(5)).await.unwrap();
        });
        let first = begin(address, "shared", "writer").await;
        first_target = client::parameter(&first, "digest", &first_digest);
        let pending_target = first_target.clone();
        let pending = tokio::spawn(async move {
            client::call(address, "PUT", &pending_target, body, &[], Some("writer")).await
        });
        tokio::time::timeout(Duration::from_secs(3), gate.entered.notified())
            .await
            .unwrap();
        let id = client::path(&first).rsplit('/').next().unwrap().to_owned();
        let upload: serde_json::Value =
            serde_json::from_slice(&records.load(&format!("upload/{id}")).unwrap().unwrap())
                .unwrap();
        assert_eq!(
            upload["phase"], "complete",
            "terminal must commit before releasing the repository"
        );
        assert_eq!(upload["digest"], first_digest);
        assert!(records.load(&format!("gc/{id}")).unwrap().is_some());

        // This needs the same repository lock while the first worker is still in cleanup.
        tokio::time::timeout(Duration::from_secs(3), async {
            assert_eq!(
                support::blob(address, "shared", b"second durable layer").await,
                second_digest
            );
            let empty = support::blob(address, "shared", b"").await;
            let manifest = support::manifest(&empty, 0, &first_digest, body.len(), None);
            assert_eq!(
                support::put_manifest(address, "shared", "tag", &manifest)
                    .await
                    .status,
                201
            );
            assert_eq!(
                client::call(
                    address,
                    "DELETE",
                    &format!("/v2/shared/blobs/{second_digest}"),
                    &[],
                    &[],
                    Some("writer")
                )
                .await
                .status,
                202
            );
        })
        .await
        .expect("private cleanup must not retain the repository lock");
        assert!(
            !pending.is_finished(),
            "the first worker remains paused in private cleanup"
        );
        gate.release();
        assert_eq!(pending.await.unwrap().status, 201);
        assert_eq!(
            client::call(address, "PUT", &first_target, &[], &[], Some("writer"))
                .await
                .status,
            201
        );
        let counters: serde_json::Value =
            serde_json::from_slice(&records.load("control").unwrap().unwrap()).unwrap();
        assert_eq!(counters["uploads"], 0);
        assert_eq!(
            counters["bytes"],
            body.len(),
            "failed cleanup keeps quota charged"
        );
        assert!(records.load(&format!("gc/{id}")).unwrap().is_some());
        stop.send(()).unwrap();
        server.await.unwrap();
    }
    let pool = pool::Pool::open(&[image], volume::Limits::default()).unwrap();
    let server = Running::start(&pool, &spool).await;
    let records = pool.protocol_records("registry-state").unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if records.list("gc/", None, 128).unwrap().keys.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("bounded restart cleanup must recover the durable marker");
    let counters: serde_json::Value =
        serde_json::from_slice(&records.load("control").unwrap().unwrap()).unwrap();
    assert_eq!(counters["uploads"], 0);
    assert_eq!(counters["bytes"], 0);
    assert_eq!(
        client::call(
            server.address,
            "PUT",
            &first_target,
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        201
    );
    let received = client::call(
        server.address,
        "GET",
        &format!("/v2/shared/blobs/{first_digest}"),
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(received.body, body);
    assert_eq!(
        client::call(
            server.address,
            "HEAD",
            &format!("/v2/shared/blobs/{second_digest}"),
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        404
    );
    assert_eq!(
        client::call(
            server.address,
            "GET",
            "/v2/shared/manifests/tag",
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        200
    );
    server.stop().await;
}

struct LostReplies {
    inner: Arc<dyn StateStore>,
    remaining: AtomicUsize,
}
impl StateStore for LostReplies {
    fn load(&self, key: &str) -> Result<Option<contracts::StateValue>> {
        self.inner.load(key)
    }
    fn save(&self, key: &str, value: &[u8]) -> Result<()> {
        self.inner.save(key, value)
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.inner.remove(key)
    }
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        self.inner.list(prefix, after, limit)
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let part_added = changes
            .iter()
            .any(|change| change.key.starts_with("part/") && change.value.is_some());
        let frozen = changes.iter().any(|change| {
            change.key.starts_with("upload/")
                && change.value.as_ref().is_some_and(|raw| {
                    serde_json::from_slice::<serde_json::Value>(raw)
                        .is_ok_and(|value| value["phase"] == "finalizing")
                })
        });
        let cleaned = changes
            .iter()
            .any(|change| change.key.starts_with("part/") && change.value.is_none())
            && changes
                .iter()
                .any(|change| change.key.starts_with("gc/") && change.value.is_none());
        let flag = if part_added && frozen {
            1
        } else if cleaned {
            2
        } else {
            0
        };
        self.inner.apply(changes)?;
        if flag != 0 && self.remaining.fetch_and(!flag, Ordering::AcqRel) & flag != 0 {
            return Err(Error::OutcomeUnknown(
                "injected committed state reply loss".into(),
            ));
        }
        Ok(())
    }
}

#[tokio::test]
async fn combined_freeze_and_last_cleanup_resolve_lost_replies_once_and_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let body = vec![7; 65536];
    {
        let pool = pool(&image);
        let records = Arc::new(LostReplies {
            inner: pool.protocol_records("fault-state").unwrap(),
            remaining: AtomicUsize::new(3),
        });
        let gateway = registry::Gateway::new(
            pool.tenant_protocol_objects("fault-blobs").unwrap(),
            records.clone(),
            registry::Config::new(support::DATASET, dir.path().join("spool")),
            Arc::new(support::TestAuth),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            gateway
                .serve(listener, async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
            gateway
                .quiesce(std::time::Duration::from_secs(5))
                .await
                .unwrap();
        });
        let location = begin(address, "faults", "writer").await;
        let target = client::parameter(&location, "digest", &client::digest(&body));
        let response = client::call(address, "PUT", &target, &body, &[], Some("writer")).await;
        assert_eq!(
            response.status,
            201,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert_eq!(
            records.remaining.load(Ordering::Acquire),
            0,
            "both committed replies were lost"
        );
        assert_eq!(
            client::call(address, "PUT", &target, &[], &[], Some("writer"))
                .await
                .status,
            201
        );
        let control: serde_json::Value =
            serde_json::from_slice(&records.load("control").unwrap().unwrap()).unwrap();
        assert_eq!(control["uploads"], 0);
        assert_eq!(
            control["bytes"], 0,
            "quota is decremented exactly once despite reply loss"
        );
        assert!(records.list("gc/", None, 128).unwrap().keys.is_empty());
        assert!(records.list("part/", None, 128).unwrap().keys.is_empty());
        assert!(records.list("intent/", None, 128).unwrap().keys.is_empty());
        stop.send(()).unwrap();
        server.await.unwrap();
    }
    let pool = pool::Pool::open(&[image], volume::Limits::default()).unwrap();
    let records = pool.protocol_records("fault-state").unwrap();
    let control: serde_json::Value =
        serde_json::from_slice(&records.load("control").unwrap().unwrap()).unwrap();
    assert_eq!(control["bytes"], 0);
    let objects = pool.tenant_protocol_objects("fault-blobs").unwrap();
    let key = format!(
        "r/{}/blobs/{}",
        hex::encode("faults"),
        &client::digest(&body)[7..]
    );
    let object = objects.head_object(support::DATASET, &key).unwrap();
    let mut received = Vec::new();
    objects
        .get_range(&object, 0, object.size, &mut received)
        .unwrap();
    assert_eq!(received, body);
}

#[tokio::test]
async fn native_upload_commits_are_bounded_and_final_retries_do_not_commit() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let pool = pool(&image);
    let server = Running::start(&pool, &dir.path().join("spool")).await;
    for (bytes, expected) in [
        (Vec::new(), 4),
        (vec![1; 4096], 8),
        (vec![2; 65536], 8),
        (vec![3; 65537], 14),
        (vec![4; 1024 * 1024], 14),
    ] {
        let repo = format!("commits/{}", bytes.len());
        let before = pool.raw_store().generation().unwrap();
        let location = begin(server.address, &repo, "writer").await;
        let target = client::parameter(&location, "digest", &client::digest(&bytes));
        let response =
            client::call(server.address, "PUT", &target, &bytes, &[], Some("writer")).await;
        assert_eq!(
            response.status,
            201,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let commits = pool.raw_store().generation().unwrap() - before;
        eprintln!(
            "native registry bytes={} root_commits={commits}",
            bytes.len()
        );
        assert_eq!(commits, expected);
        let before_retry = pool.raw_store().generation().unwrap();
        assert_eq!(
            client::call(server.address, "PUT", &target, &[], &[], Some("writer"))
                .await
                .status,
            201
        );
        assert_eq!(pool.raw_store().generation().unwrap(), before_retry);
        let received = client::call(
            server.address,
            "GET",
            &client::path(&response.location()),
            &[],
            &[],
            Some("reader"),
        )
        .await;
        assert_eq!(received.body, bytes);
    }
    let records = pool.protocol_records("registry-state").unwrap();
    let control: serde_json::Value =
        serde_json::from_slice(&records.load("control").unwrap().unwrap()).unwrap();
    assert_eq!(control["uploads"], 0);
    assert_eq!(control["bytes"], 0);
    assert!(records.list("gc/", None, 128).unwrap().keys.is_empty());
    assert!(records.list("intent/", None, 128).unwrap().keys.is_empty());
    server.stop().await;
}
