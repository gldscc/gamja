mod identity;
mod key_limits;
mod real_pool;

use super::{SYSTEM_DATASET, ScopedObjects};
use contracts::{
    ObjectService,
    puts::{
        BufferedPut, BufferedPutGuard, PreparingPut, PutFuture, PutPreparation, PutWork, PutWorker,
        VerifiedBufferedPut, VerifiedPut,
    },
};
use model::*;
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

struct SpyReservation(u64);

struct SpyGuard {
    checks: Arc<AtomicUsize>,
    fail: bool,
}

impl BufferedPutGuard for SpyGuard {
    fn check(&self) -> Result<()> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(Error::Conflict("guard rejected buffered put".into()));
        }
        Ok(())
    }
}

struct SpyPreparingPut {
    dataset: DatasetId,
    return_key: String,
    fed_bytes: Arc<AtomicUsize>,
    published: Arc<AtomicUsize>,
}

impl PreparingPut for SpyPreparingPut {
    fn ingest<'a>(
        &'a mut self,
        bytes: &'a [u8],
        control: &'a contracts::upload::UploadControl,
    ) -> PutFuture<'a, ()> {
        Box::pin(async move {
            control.check()?;
            self.fed_bytes.fetch_add(bytes.len(), Ordering::SeqCst);
            Ok(())
        })
    }

    fn publish<'a>(
        self: Box<Self>,
        put: VerifiedPut,
        _worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, model::PutOutcome> {
        let Self {
            dataset,
            return_key,
            fed_bytes,
            published,
        } = *self;
        Box::pin(async move {
            published.fetch_add(1, Ordering::SeqCst);
            {
                let info = object_info(
                    dataset,
                    return_key,
                    fed_bytes.load(Ordering::SeqCst) as u64,
                    put.metadata,
                );
                Ok(model::PutOutcome::Committed {
                    stored_bytes: info.size,
                    info,
                })
            }
        })
    }
}

struct NoopWorker;

impl PutWorker for NoopWorker {
    fn run(&self, work: PutWork) -> PutFuture<'_, ()> {
        work();
        Box::pin(async { Ok(()) })
    }
}

fn poll_ready<T>(mut future: PutFuture<'_, T>) -> Result<T> {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("test future unexpectedly returned Poll::Pending"),
    }
}

fn object_info(dataset_id: DatasetId, key: String, size: u64, metadata: Vec<u8>) -> ObjectInfo {
    ObjectInfo {
        dataset_id,
        key,
        generation: 1,
        size,
        version: ObjectVersion([1; 32]),
        content_hash: Some(ChunkId::from_bytes(b"spy-hash")),
        reference: ObjectReference::File(FileReference {
            export_id: [0; 16],
            inode: 1,
            generation: 1,
            change: 1,
        }),
        application_metadata: metadata,
        modified_unix_seconds: None,
        mutation: None,
    }
}

#[derive(Clone, Copy)]
enum SpyMode {
    Buffered {
        token: u64,
        guard_fail: Option<bool>,
    },
    WrongKey,
    WrongDataset,
    WrongLength,
    Ingest {
        escape_key: bool,
    },
    None,
}

struct SpyObjects {
    mode: SpyMode,
    escape_descriptor: AtomicBool,
    prepare_calls: AtomicUsize,
    put_object_calls: AtomicUsize,
    put_bytes_calls: AtomicUsize,
    put_buffered_calls: AtomicUsize,
    reservation_matched: AtomicBool,
    guard_checks: Arc<AtomicUsize>,
    ingest_fed_bytes: Arc<AtomicUsize>,
    ingest_published: Arc<AtomicUsize>,
}

impl SpyObjects {
    fn new(mode: SpyMode) -> Arc<Self> {
        Arc::new(Self {
            mode,
            escape_descriptor: AtomicBool::new(false),
            prepare_calls: AtomicUsize::new(0),
            put_object_calls: AtomicUsize::new(0),
            put_bytes_calls: AtomicUsize::new(0),
            put_buffered_calls: AtomicUsize::new(0),
            reservation_matched: AtomicBool::new(false),
            guard_checks: Arc::new(AtomicUsize::new(0)),
            ingest_fed_bytes: Arc::new(AtomicUsize::new(0)),
            ingest_published: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn result_key(&self, key: &str) -> String {
        if self.escape_descriptor.load(Ordering::SeqCst) {
            "escaped/outside".to_owned()
        } else {
            key.to_owned()
        }
    }
}

impl ObjectService for SpyObjects {
    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        self.prepare_calls.fetch_add(1, Ordering::SeqCst);
        let mk_plan = |owner, d, k: String, n, tok| {
            BufferedPut::new(owner, d, k, n, Box::new(SpyReservation(tok)))
        };
        match self.mode {
            SpyMode::Buffered { token, guard_fail } => {
                let mut plan = mk_plan(self.clone(), dataset, key.to_owned(), bytes, token);
                if let Some(fail) = guard_fail {
                    plan = plan.guarded(Box::new(SpyGuard {
                        checks: Arc::clone(&self.guard_checks),
                        fail,
                    }))?;
                }
                Ok(Some(PutPreparation::Buffered(plan)))
            }
            SpyMode::WrongKey => Ok(Some(PutPreparation::Buffered(mk_plan(
                self,
                dataset,
                "wrong-scope/key".to_owned(),
                bytes,
                1,
            )))),
            SpyMode::WrongDataset => Ok(Some(PutPreparation::Buffered(mk_plan(
                self,
                DatasetId(dataset.0.wrapping_add(1)),
                key.to_owned(),
                bytes,
                1,
            )))),
            SpyMode::WrongLength => Ok(Some(PutPreparation::Buffered(mk_plan(
                self,
                dataset,
                key.to_owned(),
                bytes + 1,
                1,
            )))),
            SpyMode::Ingest { escape_key } => {
                Ok(Some(PutPreparation::Ingest(Box::new(SpyPreparingPut {
                    dataset,
                    return_key: if escape_key {
                        "escaped/ingest".to_owned()
                    } else {
                        key.to_owned()
                    },
                    fed_bytes: Arc::clone(&self.ingest_fed_bytes),
                    published: Arc::clone(&self.ingest_published),
                }))))
            }
            SpyMode::None => Ok(None),
        }
    }

    fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
        Err(Error::NotFound)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        _: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.put_object_calls.fetch_add(1, Ordering::SeqCst);
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        {
            let info = object_info(
                dataset,
                self.result_key(key),
                buf.len() as u64,
                metadata.to_vec(),
            );
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        _: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.put_bytes_calls.fetch_add(1, Ordering::SeqCst);
        {
            let info = object_info(
                dataset,
                self.result_key(key),
                input.len() as u64,
                metadata.to_vec(),
            );
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        _: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.put_buffered_calls.fetch_add(1, Ordering::SeqCst);
        if let SpyMode::Buffered { token, .. } = self.mode
            && input
                .reservation::<SpyReservation>()
                .is_some_and(|r| r.0 == token)
        {
            self.reservation_matched.store(true, Ordering::SeqCst);
        }
        {
            let info = object_info(
                dataset,
                self.result_key(key),
                input.as_slice().len() as u64,
                metadata.to_vec(),
            );
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }

    fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
        Err(Error::NotFound)
    }

    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
        Ok(())
    }

    fn list_objects(&self, _: DatasetId, _: &str, _: Option<&str>, _: usize) -> Result<ObjectPage> {
        Ok(ObjectPage {
            objects: Vec::new(),
            next_cursor: None,
        })
    }

    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
}

#[test]
fn scoped_prepare_put_and_publish_preserve_native_buffered_path_and_logical_key() {
    let spy = SpyObjects::new(SpyMode::Buffered {
        token: 42,
        guard_fail: Some(false),
    });
    let scoped: Arc<dyn ObjectService> =
        Arc::new(ScopedObjects::new(spy.clone(), "proto-a").unwrap());

    let Some(PutPreparation::Buffered(plan)) = Arc::clone(&scoped)
        .prepare_put(SYSTEM_DATASET, "dir/item.bin", 16)
        .unwrap()
    else {
        panic!("expected native buffered preparation");
    };
    assert!(plan.matches(SYSTEM_DATASET, "dir/item.bin", 16));
    assert!(!plan.matches(SYSTEM_DATASET, "proto-a/dir/item.bin", 16));

    let obj = plan
        .publish(vec![7u8; 16], ObjectCondition::Missing, b"meta")
        .unwrap();
    assert_eq!(
        (obj.dataset_id, obj.key.as_str(), obj.size),
        (SYSTEM_DATASET, "dir/item.bin", 16)
    );
    assert_eq!(obj.application_metadata, b"meta");
    assert_eq!(spy.prepare_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.put_buffered_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.put_bytes_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.put_object_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.guard_checks.load(Ordering::SeqCst), 1);
    assert!(spy.reservation_matched.load(Ordering::SeqCst));
}

#[test]
fn scoped_put_object_bytes_and_verified_buffered_forward_natively() {
    let spy = SpyObjects::new(SpyMode::Buffered {
        token: 99,
        guard_fail: None,
    });
    let scoped = ScopedObjects::tenant(spy.clone(), "tenant-a").unwrap();

    let by_slice = scoped
        .put_object_bytes(
            DatasetId(7),
            "slice.bin",
            b"hello-bytes",
            ObjectCondition::Any,
            b"m1",
        )
        .unwrap()
        .into_info();
    assert_eq!(by_slice.key, "slice.bin");
    assert_eq!(spy.put_bytes_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.put_object_calls.load(Ordering::SeqCst), 0);

    let verified =
        VerifiedBufferedPut::new(vec![5u8; 12], 12, Box::new(SpyReservation(99))).unwrap();
    let by_buf = scoped
        .put_verified_buffered(
            DatasetId(7),
            "buf.bin",
            verified,
            ObjectCondition::Missing,
            b"m2",
        )
        .unwrap()
        .into_info();
    assert_eq!(by_buf.key, "buf.bin");
    assert_eq!(spy.put_buffered_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.put_bytes_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.put_object_calls.load(Ordering::SeqCst), 0);
    assert!(spy.reservation_matched.load(Ordering::SeqCst));
}

#[test]
fn scoped_prepare_put_ingest_translates_descriptor_and_rejects_escape() {
    let ok_spy = SpyObjects::new(SpyMode::Ingest { escape_key: false });
    let scoped: Arc<dyn ObjectService> =
        Arc::new(ScopedObjects::new(ok_spy.clone(), "proto-a").unwrap());
    let Some(PutPreparation::Ingest(mut ingest)) = Arc::clone(&scoped)
        .prepare_put(SYSTEM_DATASET, "stream.bin", 10)
        .unwrap()
    else {
        panic!("expected ingest preparation");
    };
    let control = contracts::upload::UploadControl::current();
    poll_ready(ingest.ingest(b"0123456789", &control)).unwrap();
    let obj = poll_ready(ingest.publish(
        VerifiedPut {
            condition: ObjectCondition::Any,
            metadata: b"ing".to_vec(),
            hold: Box::new(()),
        },
        &NoopWorker,
    ))
    .unwrap();
    assert_eq!(obj.info().key, "stream.bin");
    assert_eq!(ok_spy.ingest_fed_bytes.load(Ordering::SeqCst), 10);
    assert_eq!(ok_spy.ingest_published.load(Ordering::SeqCst), 1);

    let escaped_scoped: Arc<dyn ObjectService> = Arc::new(
        ScopedObjects::new(
            SpyObjects::new(SpyMode::Ingest { escape_key: true }),
            "proto-a",
        )
        .unwrap(),
    );
    let Some(PutPreparation::Ingest(ingest)) = Arc::clone(&escaped_scoped)
        .prepare_put(SYSTEM_DATASET, "stream.bin", 4)
        .unwrap()
    else {
        panic!("expected ingest preparation");
    };
    let err = poll_ready(ingest.publish(
        VerifiedPut {
            condition: ObjectCondition::Any,
            metadata: Vec::new(),
            hold: Box::new(()),
        },
        &NoopWorker,
    ))
    .unwrap_err();
    assert!(matches!(err, Error::Corruption(_)));
}

#[test]
fn scoped_native_writes_reject_invalid_dataset_key_mismatched_plan_guard_and_escape() {
    let spy = SpyObjects::new(SpyMode::None);
    let system: Arc<dyn ObjectService> =
        Arc::new(ScopedObjects::new(spy.clone(), "proto-a").unwrap());
    let tenant: Arc<dyn ObjectService> =
        Arc::new(ScopedObjects::tenant(spy.clone(), "tenant-a").unwrap());
    let mk_buf = || VerifiedBufferedPut::new(vec![1; 4], 4, Box::new(())).unwrap();

    assert!(matches!(
        Arc::clone(&system).prepare_put(DatasetId(2), "k", 8),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        system.put_object_bytes(DatasetId(2), "k", b"data", ObjectCondition::Any, &[]),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        system.put_verified_buffered(DatasetId(2), "k", mk_buf(), ObjectCondition::Any, &[]),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        Arc::clone(&tenant).prepare_put(SYSTEM_DATASET, "k", 8),
        Err(Error::NotFound)
    ));

    let too_long = "x".repeat(MAX_OBJECT_KEY_BYTES);
    for bad_key in ["", too_long.as_str()] {
        assert!(matches!(
            Arc::clone(&system).prepare_put(SYSTEM_DATASET, bad_key, 8),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            system.put_object_bytes(SYSTEM_DATASET, bad_key, b"data", ObjectCondition::Any, &[]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            system.put_verified_buffered(
                SYSTEM_DATASET,
                bad_key,
                mk_buf(),
                ObjectCondition::Any,
                &[],
            ),
            Err(Error::InvalidArgument(_))
        ));
    }
    assert_eq!(spy.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.put_bytes_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.put_buffered_calls.load(Ordering::SeqCst), 0);

    for mode in [
        SpyMode::WrongKey,
        SpyMode::WrongDataset,
        SpyMode::WrongLength,
    ] {
        let bad_scoped: Arc<dyn ObjectService> =
            Arc::new(ScopedObjects::new(SpyObjects::new(mode), "proto-a").unwrap());
        assert!(matches!(
            Arc::clone(&bad_scoped).prepare_put(SYSTEM_DATASET, "k", 8),
            Err(Error::Corruption(_))
        ));
    }

    let guarded_spy = SpyObjects::new(SpyMode::Buffered {
        token: 7,
        guard_fail: Some(true),
    });
    let guarded_scoped: Arc<dyn ObjectService> =
        Arc::new(ScopedObjects::new(guarded_spy.clone(), "proto-a").unwrap());
    let Some(PutPreparation::Buffered(plan)) = Arc::clone(&guarded_scoped)
        .prepare_put(SYSTEM_DATASET, "guarded", 8)
        .unwrap()
    else {
        panic!("expected buffered preparation");
    };
    assert!(matches!(
        plan.publish(vec![1; 8], ObjectCondition::Any, &[]),
        Err(Error::Conflict(_))
    ));
    assert_eq!(guarded_spy.guard_checks.load(Ordering::SeqCst), 1);
    assert_eq!(guarded_spy.put_buffered_calls.load(Ordering::SeqCst), 0);

    spy.escape_descriptor.store(true, Ordering::SeqCst);
    assert!(matches!(
        system.put_object_bytes(SYSTEM_DATASET, "k", b"data", ObjectCondition::Any, &[]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        system.put_verified_buffered(SYSTEM_DATASET, "k", mk_buf(), ObjectCondition::Any, &[]),
        Err(Error::Corruption(_))
    ));
}
