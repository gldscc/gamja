//! Counts logical part reads; neither client buffers nor syscall counts are server-RSS evidence.
use crate::support::{self, DATASET, TestAuth, client};
use contracts::{BlobPort, DecisionOutbox, MetadataPort, NamespacePort, ObjectService};
use model::*;
use registry::{Config, Gateway};
use std::{
    io::{Cursor, Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
struct Observed {
    inner: Arc<dyn ObjectService>,
    bytes: Arc<AtomicU64>,
    fault: Arc<AtomicU64>,
}
impl ObjectService for Observed {
    fn cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
        self.inner.cloning()
    }
    fn head_object(&self, d: DatasetId, k: &str) -> Result<ObjectInfo> {
        self.inner.head_object(d, k)
    }
    fn put_object(
        &self,
        d: DatasetId,
        k: &str,
        r: &mut dyn Read,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        self.inner.put_object(d, k, r, c, m)
    }
    fn get_range(&self, o: &ObjectInfo, p: u64, n: u64, w: &mut dyn Write) -> Result<()> {
        if o.key.starts_with("upload-data/") {
            self.bytes.fetch_add(n, Ordering::Relaxed);
        }
        self.inner.get_range(o, p, n, w)?;
        if o.key.starts_with("upload-data/") {
            match self.fault.swap(0, Ordering::AcqRel) {
                1 => return Err(std::io::Error::other("read failed after complete bytes").into()),
                2 => panic!("injected producer panic after complete bytes"),
                _ => {}
            }
        }
        Ok(())
    }
    fn delete_object(&self, d: DatasetId, k: &str, c: ObjectCondition) -> Result<()> {
        self.inner.delete_object(d, k, c)
    }
    fn list_objects(&self, d: DatasetId, p: &str, a: Option<&str>, n: usize) -> Result<ObjectPage> {
        self.inner.list_objects(d, p, a, n)
    }
    fn rename_object(&self, d: DatasetId, s: &str, t: &str) -> Result<()> {
        self.inner.rename_object(d, s, t)
    }
}
async fn server_with_fault(
    pool: &pool::Pool,
    spool: &std::path::Path,
    bytes: Arc<AtomicU64>,
    fault: Arc<AtomicU64>,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let objects = Arc::new(Observed {
        inner: pool.tenant_protocol_objects("counted-registry").unwrap(),
        bytes,
        fault,
    });
    let gateway = Gateway::new(
        objects,
        pool.protocol_records("counted-registry-state").unwrap(),
        Config::new(DATASET, spool.to_owned()),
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
    (address, stop, task)
}
struct EndError(Cursor<Vec<u8>>);
impl Read for EndError {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(out)?;
        if n == 0 {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "terminal digest failure",
            ))
        } else {
            Ok(n)
        }
    }
}
struct FailAbort {
    inner: Arc<pool::blob::NativeBlob>,
    fail: AtomicBool,
}
impl BlobPort for FailAbort {
    fn prepare(&self, d: DatasetId, o: OperationId, r: &mut dyn Read) -> Result<PreparedReceipt> {
        self.inner.prepare(d, o, r)
    }
    fn read_range(&self, r: &PreparedReceipt, p: u64, n: u64, w: &mut dyn Write) -> Result<()> {
        self.inner.read_range(r, p, n, w)
    }
    fn apply_decision(&self, d: &OperationDecision) -> Result<()> {
        if matches!(d, OperationDecision::Aborted(_)) && self.fail.swap(false, Ordering::AcqRel) {
            Err(std::io::Error::other("abort delivery interrupted").into())
        } else {
            self.inner.apply_decision(d)
        }
    }
}
struct UncertainCommit {
    inner: Arc<metadata::MetadataStore>,
    aborts: AtomicU64,
    commit_first: bool,
    decision_unavailable: AtomicBool,
}
impl MetadataPort for UncertainCommit {
    fn decision_outbox(&self) -> Option<&dyn DecisionOutbox> {
        self.inner.decision_outbox()
    }
    fn begin_upload(&self, r: &UploadRequest) -> Result<()> {
        self.inner.begin_upload(r)
    }
    fn commit_upload(&self, r: &UploadRequest, p: &PreparedReceipt) -> Result<CommittedObject> {
        self.inner.commit_upload(r, p)
    }
    fn abort_upload(&self, d: DatasetId, o: OperationId) -> Result<OperationDecision> {
        self.aborts.fetch_add(1, Ordering::Relaxed);
        self.inner.abort_upload(d, o)
    }
    fn decision(&self, d: DatasetId, o: OperationId) -> Result<OperationDecision> {
        if self.decision_unavailable.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("decision read unavailable".into()));
        }
        self.inner.decision(d, o)
    }
    fn head(&self, d: DatasetId, k: &str) -> Result<CommittedObject> {
        self.inner.head(d, k)
    }
    fn scan_decisions(
        &self,
        a: Option<(DatasetId, OperationId)>,
        n: usize,
    ) -> Result<Vec<OperationDecision>> {
        self.inner.scan_decisions(a, n)
    }
}
impl NamespacePort for UncertainCommit {
    fn commit_object(
        &self,
        r: &UploadRequest,
        p: &PreparedReceipt,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<CommittedObject> {
        if self.commit_first {
            self.inner.commit_object(r, p, c, m)?;
        }
        Err(Error::OutcomeUnknown("commit reply unavailable".into()))
    }
    fn object_metadata(&self, d: DatasetId, o: OperationId) -> Result<Vec<u8>> {
        self.inner.object_metadata(d, o)
    }
    fn allocate_operation(&self, d: DatasetId) -> Result<OperationId> {
        self.inner.allocate_operation(d)
    }
    fn delete_object(&self, d: DatasetId, k: &str, c: ObjectCondition) -> Result<()> {
        self.inner.delete_object(d, k, c)
    }
    fn list_objects(
        &self,
        d: DatasetId,
        p: &str,
        a: Option<&str>,
        n: usize,
    ) -> Result<NamespacePage> {
        self.inner.list_objects(d, p, a, n)
    }
    fn rename_object(&self, d: DatasetId, s: &str, t: &str) -> Result<()> {
        self.inner.rename_object(d, s, t)
    }
}
fn decisions_for(store: &dyn MetadataPort, dataset: DatasetId) -> Vec<OperationDecision> {
    store
        .scan_decisions(None, 128)
        .unwrap()
        .into_iter()
        .filter(|decision| match decision {
            OperationDecision::Pending(r) | OperationDecision::Aborted(r) => {
                r.dataset_id == dataset
            }
            OperationDecision::Committed(c) => c.dataset_id == dataset,
        })
        .collect()
}

#[tokio::test]
async fn producer_error_or_panic_after_exact_bytes_is_not_clean_eof_or_visible_blob() {
    let dir = tempfile::tempdir().unwrap();
    let pool = support::pool(&dir.path().join("producer.img"));
    let fault = Arc::new(AtomicU64::new(0));
    let (address, stop, task) = server_with_fault(
        &pool,
        &dir.path().join("spool"),
        Arc::new(AtomicU64::new(0)),
        fault.clone(),
    )
    .await;
    for mode in [1, 2] {
        let location = support::begin(address, "producer", "writer").await;
        let payload = vec![mode as u8; 65536];
        let patched = client::call(
            address,
            "PATCH",
            &client::path(&location),
            &payload,
            &[("content-type", "application/octet-stream")],
            Some("writer"),
        )
        .await;
        assert_eq!(patched.status, 202);
        fault.store(mode, Ordering::Release);
        let digest = client::digest(&payload);
        let failed = client::call(
            address,
            "PUT",
            &client::parameter(&location, "digest", &digest),
            &[],
            &[],
            Some("writer"),
        )
        .await;
        assert_eq!(failed.status, 500);
        assert_eq!(
            client::call(
                address,
                "HEAD",
                &format!("/v2/producer/blobs/{digest}"),
                &[],
                &[],
                Some("writer")
            )
            .await
            .status,
            404
        );
        assert_eq!(pool.blob().stats().unwrap().pending_operations, 0);
    }
    stop.send(()).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn finalization_single_pass_reads_digest_rejection_and_unknown_cleanup_503() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("parts.img");
    let spool = dir.path().join("spool");
    let pool = support::pool(&image);
    let bytes = Arc::new(AtomicU64::new(0));
    let (address, stop, task) =
        server_with_fault(&pool, &spool, bytes.clone(), Arc::new(AtomicU64::new(0))).await;
    let mut sessions = Vec::new();
    for (case, size, parts) in [(0, 0, 0), (1, 65536, 1), (2, 65537, 1), (3, 192 * 1024, 3)] {
        let location = support::begin(address, "reads", "writer").await;
        let payload = (0..size).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        let mut offset = 0;
        for index in 0..parts {
            let end = if index + 1 == parts {
                size
            } else {
                offset + size / parts
            };
            let range = format!("{offset}-{}", end - 1);
            let patch = client::call(
                address,
                "PATCH",
                &client::path(&location),
                &payload[offset..end],
                &[
                    ("content-type", "application/octet-stream"),
                    ("content-range", &range),
                ],
                Some("writer"),
            )
            .await;
            assert_eq!(patch.status, 202);
            offset = end;
        }
        sessions.push((case, location, payload));
    }
    stop.send(()).unwrap();
    task.await.unwrap();
    drop(pool);
    std::fs::remove_dir_all(&spool).unwrap();
    let pool = pool::Pool::open(&[image], volume::Limits::default()).unwrap();
    let (address, stop, task) =
        server_with_fault(&pool, &spool, bytes.clone(), Arc::new(AtomicU64::new(0))).await;
    for (case, location, payload) in sessions {
        bytes.store(0, Ordering::Relaxed);
        let digest = client::digest(&payload);
        let finished = client::call(
            address,
            "PUT",
            &client::parameter(&location, "digest", &digest),
            &[],
            &[],
            Some("writer"),
        )
        .await;
        assert_eq!(
            finished.status,
            201,
            "case{case}:{}",
            String::from_utf8_lossy(&finished.body)
        );
        assert_eq!(
            bytes.load(Ordering::Relaxed),
            payload.len() as u64,
            "one actual part read, not separate hash+copy passes"
        );
    }

    // Wrong digest rejects across empty and multi-chunk sizes without pending leak or clobbering.
    let original = b"previously committed blob";
    let existing = support::blob(address, "existing", original).await;
    let wrong = client::digest(b"not the uploaded payload");
    for size in [0, 65537] {
        for (repo, target_digest, byte) in [("bad-digest", &wrong, 3u8), ("existing", &existing, 8)]
        {
            let location = support::begin(address, repo, "writer").await;
            if size > 0 {
                assert_eq!(
                    client::call(
                        address,
                        "PATCH",
                        &client::path(&location),
                        &vec![byte; size],
                        &[("content-type", "application/octet-stream")],
                        Some("writer"),
                    )
                    .await
                    .status,
                    202
                );
            }
            let failed = client::call(
                address,
                "PUT",
                &client::parameter(&location, "digest", target_digest),
                &[],
                &[],
                Some("writer"),
            )
            .await;
            assert_eq!(failed.status, 400);
            assert_eq!(failed.error_code(), "DIGEST_INVALID");
            assert_eq!(pool.blob().stats().unwrap().pending_operations, 0);
        }
        assert_eq!(
            client::call(
                address,
                "HEAD",
                &format!("/v2/bad-digest/blobs/{wrong}"),
                &[],
                &[],
                Some("writer")
            )
            .await
            .status,
            404
        );
        let preserved = client::call(
            address,
            "GET",
            &format!("/v2/existing/blobs/{existing}"),
            &[],
            &[],
            Some("writer"),
        )
        .await;
        assert_eq!(preserved.status, 200);
        assert_eq!(preserved.body, original);
    }
    stop.send(()).unwrap();
    task.await.unwrap();

    // Digest failure with unresolved private cleanup must return 503, not a false completed 400.
    let metadata = Arc::new(UncertainCommit {
        inner: pool.metadata(),
        aborts: AtomicU64::new(0),
        commit_first: true,
        decision_unavailable: AtomicBool::new(false),
    });
    let gateway = Gateway::new(
        Arc::new(storage::Storage::new(metadata.clone(), pool.blob())),
        pool.protocol_records("uncertain-registry-state").unwrap(),
        Config::new(DATASET, dir.path().join("spool-uncertain")),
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
    let location = support::begin(address, "uncertain", "writer").await;
    assert_eq!(
        client::call(
            address,
            "PATCH",
            &client::path(&location),
            b"complete part",
            &[("content-type", "application/octet-stream")],
            Some("writer")
        )
        .await
        .status,
        202
    );
    metadata.decision_unavailable.store(true, Ordering::Release);
    let wrong = client::digest(b"different");
    let failed = client::call(
        address,
        "PUT",
        &client::parameter(&location, "digest", &wrong),
        &[],
        &[],
        Some("writer"),
    )
    .await;
    assert_eq!(
        failed.status, 503,
        "unresolved private cleanup must remain a recovery outcome"
    );
    assert_eq!(metadata.aborts.load(Ordering::Relaxed), 0);
    assert_eq!(
        client::call(
            address,
            "HEAD",
            &format!("/v2/uncertain/blobs/{wrong}"),
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        404
    );
    stop.send(()).unwrap();
    task.await.unwrap();
}

#[test]
fn implicit_upload_abort_outbox_and_unknown_commit_safety() {
    let dir = tempfile::tempdir().unwrap();
    let pool = support::pool(&dir.path().join("implicit.img"));

    // 1. Failed implicit begin never aborts a colliding manual upload request (first allocated ID).
    let manual = UploadRequest {
        dataset_id: DatasetId(1),
        operation_id: OperationId((1u128 << 127) | 1),
        key: "manual".into(),
        expected_generation: 0,
    };
    pool.metadata().begin_upload(&manual).unwrap();
    assert!(
        pool.objects()
            .put_object(
                DatasetId(1),
                "automatic",
                &mut Cursor::new(b"not started"),
                ObjectCondition::Missing,
                &[],
            )
            .is_err()
    );
    assert_eq!(
        pool.metadata()
            .decision(manual.dataset_id, manual.operation_id)
            .unwrap(),
        OperationDecision::Pending(manual)
    );
    assert!(
        pool.metadata()
            .object_metadata(DatasetId(1), OperationId((1u128 << 127) | 1))
            .is_err()
    );

    // 2. Implicit input failure aborts private op while explicit upload remains resumable.
    for size in [0, 65537] {
        assert!(
            pool.objects()
                .put_object(
                    DatasetId(2),
                    &format!("bad-{size}"),
                    &mut EndError(Cursor::new(vec![7; size])),
                    ObjectCondition::Missing,
                    &[],
                )
                .is_err()
        );
        assert!(
            pool.objects()
                .head_object(DatasetId(2), &format!("bad-{size}"))
                .is_err()
        );
        assert_eq!(pool.blob().stats().unwrap().pending_operations, 0);
    }
    assert!(
        decisions_for(pool.metadata().as_ref(), DatasetId(2))
            .iter()
            .all(|decision| matches!(decision, OperationDecision::Aborted(_)))
    );
    let explicit = UploadRequest {
        dataset_id: DatasetId(2),
        operation_id: OperationId(17),
        key: "explicit".into(),
        expected_generation: 0,
    };
    assert!(
        pool.objects()
            .upload(&explicit, &mut EndError(Cursor::new(vec![9; 65536])))
            .is_err()
    );
    assert_eq!(
        pool.metadata()
            .decision(explicit.dataset_id, explicit.operation_id)
            .unwrap(),
        OperationDecision::Pending(explicit.clone())
    );
    pool.objects()
        .abort(explicit.dataset_id, explicit.operation_id)
        .unwrap();

    // 3. Interrupted abort delivery remains in durable outbox and reconciles cleanly.
    let outbox_storage = storage::Storage::new(
        pool.metadata(),
        Arc::new(FailAbort {
            inner: pool.blob(),
            fail: AtomicBool::new(true),
        }),
    );
    assert!(
        outbox_storage
            .put_object(
                DatasetId(3),
                "bad",
                &mut EndError(Cursor::new(b"bad input".to_vec())),
                ObjectCondition::Missing,
                &[],
            )
            .is_err()
    );
    assert_eq!(pool.metadata().scan_outbox(None, 128).unwrap().len(), 1);
    assert!(matches!(
        decisions_for(pool.metadata().as_ref(), DatasetId(3))[0],
        OperationDecision::Aborted(_)
    ));
    assert_eq!(outbox_storage.reconcile_outbox(128).unwrap().applied, 1);
    assert!(pool.metadata().scan_outbox(None, 128).unwrap().is_empty());
    assert_eq!(pool.blob().stats().unwrap().pending_operations, 0);

    // 4. Unknown commit is never aborted and lost committed replies still resolve.
    for (commit_first, dataset) in [(false, DatasetId(4)), (true, DatasetId(5))] {
        let metadata = Arc::new(UncertainCommit {
            inner: pool.metadata(),
            aborts: AtomicU64::new(0),
            commit_first,
            decision_unavailable: AtomicBool::new(false),
        });
        let storage = storage::Storage::new(metadata.clone(), pool.blob());
        let outcome = storage.put_object(
            dataset,
            "unknown",
            &mut Cursor::new(b"complete"),
            ObjectCondition::Missing,
            &[],
        );
        assert_eq!(metadata.aborts.load(Ordering::Relaxed), 0);
        let mut decisions = decisions_for(metadata.as_ref(), dataset);
        if commit_first {
            assert!(outcome.is_ok());
            assert!(matches!(decisions[0], OperationDecision::Committed(_)));
        } else {
            assert!(matches!(outcome, Err(Error::OutcomeUnknown(_))));
            let OperationDecision::Pending(request) = decisions.pop().unwrap() else {
                panic!()
            };
            assert!(
                metadata
                    .object_metadata(request.dataset_id, request.operation_id)
                    .is_err()
            );
            assert_eq!(pool.blob().stats().unwrap().prepared_operations, 1);
            storage
                .abort(request.dataset_id, request.operation_id)
                .unwrap();
        }
    }

    // 5. Cleanup without an authoritative decision returns OutcomeUnknown and never forces abort.
    let metadata = Arc::new(UncertainCommit {
        inner: pool.metadata(),
        aborts: AtomicU64::new(0),
        commit_first: false,
        decision_unavailable: AtomicBool::new(true),
    });
    let storage = storage::Storage::new(metadata.clone(), pool.blob());
    assert!(matches!(
        storage.put_object(
            DatasetId(6),
            "unknown-cleanup",
            &mut EndError(Cursor::new(b"failed input".to_vec())),
            ObjectCondition::Missing,
            &[],
        ),
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(metadata.aborts.load(Ordering::Relaxed), 0);
    assert!(matches!(
        decisions_for(pool.metadata().as_ref(), DatasetId(6))[0],
        OperationDecision::Pending(_)
    ));
}
