use contracts::{DecisionOutbox, MetadataPort, ObjectService};
use model::*;
use pool::Pool;
use std::{
    io::{Cursor, Read},
    sync::Arc,
};

fn create() -> (tempfile::TempDir, std::path::PathBuf, Pool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("small.img");
    let pool = Pool::create_image(&path, 32 << 20, volume::Limits::default()).unwrap();
    (dir, path, pool)
}

fn read(service: &dyn ObjectService, object: &ObjectInfo) -> Vec<u8> {
    let mut bytes = Vec::new();
    service
        .get_range(object, 0, object.size, &mut bytes)
        .unwrap();
    bytes
}

struct Short {
    bytes: Cursor<Vec<u8>>,
    maximum: usize,
}
impl Read for Short {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let length = out.len().min(self.maximum);
        self.bytes.read(&mut out[..length])
    }
}

struct Unreadable;
impl Read for Unreadable {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("precondition/role rejection must precede input")
    }
}

#[test]
fn small_objects_publish_payload_namespace_and_terminal_decision_in_one_root() {
    let (_dir, path, pool) = create();
    let service = pool.user_objects();
    for size in [0, 4096, 65536, 1024 * 1024] {
        let bytes = vec![size as u8; size];
        let before = pool.raw_store().generation().unwrap();
        let object = service
            .put_object(
                DatasetId(2),
                &format!("key-{size}"),
                &mut Cursor::new(&bytes),
                ObjectCondition::Missing,
                b"attributes",
            )
            .unwrap();
        assert_eq!(pool.raw_store().generation().unwrap(), before + 1);
        assert_eq!(read(service.as_ref(), &object), bytes);
        assert_eq!(object.application_metadata, b"attributes");
        let ObjectReference::Blob(receipt) = &object.reference else {
            panic!()
        };
        assert!(matches!(
            pool.metadata()
                .decision(DatasetId(2), receipt.operation_id)
                .unwrap(),
            OperationDecision::Committed(_)
        ));
        assert!(pool.metadata().scan_outbox(None, 128).unwrap().is_empty());
    }
    drop(service);
    drop(pool);
    let pool = Pool::open(&[path], volume::Limits::default()).unwrap();
    let service = pool.user_objects();
    assert_eq!(
        read(
            service.as_ref(),
            &service.head_object(DatasetId(2), "key-4096").unwrap()
        ),
        vec![0; 4096]
    );
}

#[test]
fn protocol_roles_thresholds_buffered_put_cas_races_and_callback_rollback() {
    let (_dir, path, pool) = create();
    let (_foreign_dir, _foreign_path, foreign_pool) = create();
    let pool = Arc::new(pool);

    // 1. Protocol system & tenant role isolation, short-read fallback, terminal EOF error, and
    //    receiver publication ledger replay.
    let system = pool.protocol_objects("protocol-a").unwrap();
    let other = pool.protocol_objects("protocol-b").unwrap();
    let tenant = pool.tenant_protocol_objects("protocol-a").unwrap();
    for (svc, dataset) in [(&system, pool::SYSTEM_DATASET), (&tenant, DatasetId(7))] {
        for size in [0, 65536, 65537] {
            let bytes = vec![size as u8; size];
            let before = pool.raw_store().generation().unwrap();
            let obj = svc
                .put_object(
                    dataset,
                    &format!("key-{size}"),
                    &mut Short {
                        bytes: Cursor::new(bytes.clone()),
                        maximum: 31,
                    },
                    ObjectCondition::Missing,
                    b"protocol-metadata",
                )
                .unwrap();
            assert_eq!(
                pool.raw_store().generation().unwrap() - before,
                if size <= 65536 { 1 } else { 7 }
            );
            assert_eq!(read(svc.as_ref(), &obj), bytes);
            assert!(matches!(
                pool.metadata()
                    .head(dataset, &format!("protocol-a/key-{size}")),
                Err(Error::NotFound)
            ));
        }
    }
    assert!(matches!(
        other.head_object(pool::SYSTEM_DATASET, "key-65536"),
        Err(Error::NotFound)
    ));
    assert!(
        system
            .put_object(
                DatasetId(7),
                "wrong",
                &mut Unreadable,
                ObjectCondition::Any,
                &[]
            )
            .is_err()
    );
    assert!(
        tenant
            .put_object(
                pool::SYSTEM_DATASET,
                "wrong",
                &mut Unreadable,
                ObjectCondition::Any,
                &[]
            )
            .is_err()
    );
    struct ErrorAfter(Cursor<Vec<u8>>);
    impl Read for ErrorAfter {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            if self.0.position() == self.0.get_ref().len() as u64 {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "terminal source error",
                ))
            } else {
                self.0.read(output)
            }
        }
    }
    let before = pool.raw_store().generation().unwrap();
    assert!(
        system
            .put_object(
                pool::SYSTEM_DATASET,
                "invalid",
                &mut ErrorAfter(Cursor::new(vec![3; 65536])),
                ObjectCondition::Missing,
                &[]
            )
            .is_err()
    );
    assert_eq!(pool.raw_store().generation().unwrap(), before);
    let request = PublicationRequest {
        dataset_id: pool::SYSTEM_DATASET,
        key: "published".into(),
        request_id: ChunkId::from_bytes(b"request"),
        signature: ChunkId::from_bytes(b"input"),
        condition: ObjectCondition::Missing,
        application_metadata: b"ledger".to_vec(),
    };
    let pub_obj = system
        .publication()
        .unwrap()
        .put_object_once(&request, &mut Cursor::new(b"receiver-body"))
        .unwrap();
    assert_eq!(
        system
            .publication()
            .unwrap()
            .put_object_once(&request, &mut Unreadable)
            .unwrap(),
        pub_obj
    );

    // 2. Threshold boundaries (0 streaming, 4096, MAX_SMALL_BYTES) & short-read fallback.
    assert!(
        pool.user_objects_with_threshold(pool::blob::MAX_SMALL_BYTES + 1)
            .is_err()
    );
    for (threshold, sizes) in [
        (0, vec![0, 4096]),
        (4096, vec![4095, 4096, 4097]),
        (
            pool::blob::MAX_SMALL_BYTES,
            vec![pool::blob::MAX_SMALL_BYTES, pool::blob::MAX_SMALL_BYTES + 1],
        ),
    ] {
        let svc = pool.user_objects_with_threshold(threshold).unwrap();
        for size in sizes {
            let bytes = (0..size).map(|n| (n % 251) as u8).collect::<Vec<_>>();
            let before = pool.raw_store().generation().unwrap();
            let obj = svc
                .put_object(
                    DatasetId(2),
                    &format!("t-{threshold}-{size}"),
                    &mut Short {
                        bytes: Cursor::new(bytes.clone()),
                        maximum: 31,
                    },
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            let commits = pool.raw_store().generation().unwrap() - before;
            assert_eq!(read(svc.as_ref(), &obj), bytes);
            if threshold != 0 && size <= threshold {
                assert_eq!(commits, 1);
            } else {
                assert!(commits > 1);
            }
        }
    }

    // 3. VerifiedBufferedPut with own vs foreign memory lease + CAS precondition.
    let service = pool.user_objects();
    let store = pool.raw_store();
    let foreign = foreign_pool.raw_store();
    let mut buf_bytes = vec![0; contracts::MAX_BUFFERED_PUT_BYTES];
    blake3::Hasher::new()
        .update(b"verified buffered small object")
        .finalize_xof()
        .fill(&mut buf_bytes);
    let publish_buf = |key, reserved_by: &volume::Store| {
        let lease = reserved_by.reserve_memory(buf_bytes.len()).unwrap();
        assert_eq!(
            store.owns_memory_lease(&lease),
            std::ptr::eq(store.as_ref(), reserved_by)
        );
        let input = contracts::puts::VerifiedBufferedPut::new(
            buf_bytes.clone(),
            buf_bytes.len(),
            Box::new(lease),
        )
        .unwrap();
        service.put_verified_buffered(
            DatasetId(2),
            key,
            input,
            ObjectCondition::Missing,
            b"verified",
        )
    };
    let own = publish_buf("owned-buffer", &store).unwrap();
    let borrowed = publish_buf("foreign-buffer", &foreign).unwrap();
    let before = store.generation().unwrap();
    assert!(matches!(
        publish_buf("owned-buffer", &store),
        Err(Error::Conflict(_))
    ));
    assert_eq!(store.generation().unwrap(), before);

    // 4. Tenant guard, manual op_id preservation, ABA guard, concurrent CAS race, and callback rollback.
    assert!(
        service
            .put_object(
                pool::SYSTEM_DATASET,
                "bad",
                &mut Unreadable,
                ObjectCondition::Any,
                &[]
            )
            .is_err()
    );
    let manual = UploadRequest {
        dataset_id: DatasetId(2),
        operation_id: OperationId((1u128 << 127) | 1),
        key: "manual".into(),
        expected_generation: 0,
    };
    pool.metadata().begin_upload(&manual).unwrap();
    let first = service
        .put_object(
            DatasetId(2),
            "target",
            &mut Cursor::new(b"new"),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let ObjectReference::Blob(first_receipt) = &first.reference else {
        panic!()
    };
    assert_ne!(first_receipt.operation_id, manual.operation_id);
    assert_eq!(
        pool.metadata()
            .decision(DatasetId(2), manual.operation_id)
            .unwrap(),
        OperationDecision::Pending(manual)
    );
    assert!(
        service
            .put_object(
                DatasetId(2),
                "target",
                &mut Unreadable,
                ObjectCondition::Missing,
                &[]
            )
            .is_err()
    );
    service
        .delete_object(DatasetId(2), "target", ObjectCondition::Any)
        .unwrap();
    let recreated = service
        .put_object(
            DatasetId(2),
            "target",
            &mut Cursor::new(b"different"),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    assert_ne!(first.version, recreated.version);
    assert!(
        service
            .put_object(
                DatasetId(2),
                "target",
                &mut Unreadable,
                ObjectCondition::Version(first.version),
                &[]
            )
            .is_err()
    );

    // Racing delete+recreate during input read invalidates CAS before commit.
    struct Gate {
        input: Cursor<Vec<u8>>,
        entered: Arc<std::sync::Barrier>,
        release: Arc<std::sync::Barrier>,
        first: bool,
    }
    impl Read for Gate {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            if self.first {
                self.first = false;
                self.entered.wait();
                self.release.wait();
            }
            self.input.read(output)
        }
    }
    let race_v1 = service
        .put_object(
            DatasetId(2),
            "race",
            &mut Cursor::new(b"original"),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let entered = Arc::new(std::sync::Barrier::new(2));
    let release = Arc::new(std::sync::Barrier::new(2));
    let worker_svc = service.clone();
    let mut gate = Gate {
        input: Cursor::new(b"must not replace".to_vec()),
        entered: entered.clone(),
        release: release.clone(),
        first: true,
    };
    let racer = std::thread::spawn(move || {
        worker_svc.put_object(
            DatasetId(2),
            "race",
            &mut gate,
            ObjectCondition::Version(race_v1.version),
            &[],
        )
    });
    entered.wait();
    service
        .delete_object(DatasetId(2), "race", ObjectCondition::Any)
        .unwrap();
    let race_v2 = service
        .put_object(
            DatasetId(2),
            "race",
            &mut Cursor::new(b"recreated"),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    release.wait();
    assert!(matches!(racer.join().unwrap(), Err(Error::Conflict(_))));
    assert_eq!(read(service.as_ref(), &race_v2), b"recreated");

    // Concurrent unconditional small publications serialize cleanly.
    let barrier = Arc::new(std::sync::Barrier::new(4));
    std::thread::scope(|scope| {
        for worker in 0..4u8 {
            let pool = pool.clone();
            let barrier = barrier.clone();
            scope.spawn(move || {
                let svc = pool.user_objects();
                barrier.wait();
                for n in 0..4 {
                    let bytes = vec![worker; 4096];
                    let obj = svc
                        .put_object(
                            DatasetId(2),
                            &format!("c-{worker}-{n}"),
                            &mut Cursor::new(&bytes),
                            ObjectCondition::Any,
                            &[],
                        )
                        .unwrap();
                    assert_eq!(read(svc.as_ref(), &obj), bytes);
                }
            });
        }
    });

    // Native callback failure rolls back encoded payload & cross-pool commit is rejected.
    let blob = pool.blob();
    let unique_before = blob.stats().unwrap().unique_chunks;
    let encoded = blob
        .encode_small(DatasetId(99), b"must rollback unique chunk")
        .unwrap();
    let gen_before = store.generation().unwrap();
    assert!(
        pool.metadata()
            .commit_native_object(
                pool.id(),
                DatasetId(99),
                "failed",
                ObjectCondition::Missing,
                &[],
                |tx| {
                    tx.with_native(|raw| blob.prepare_encoded_in(raw, &encoded))?;
                    Err(Error::InvalidArgument("stop after encoded payload"))
                },
            )
            .is_err()
    );
    assert_eq!(store.generation().unwrap(), gen_before);
    assert_eq!(blob.stats().unwrap().unique_chunks, unique_before);
    assert!(
        pool.metadata()
            .commit_native_object(
                [9; 16],
                DatasetId(99),
                "foreign",
                ObjectCondition::Missing,
                &[],
                |_| panic!("wrong owner must reject before callback"),
            )
            .is_err()
    );

    // Reopen verifies protocol ledger and verified buffered puts.
    drop((blob, service, store, system, other, tenant, pool));
    let reopened = Pool::open(&[path], volume::Limits::default()).unwrap();
    let proto = reopened.protocol_objects("protocol-a").unwrap();
    assert_eq!(
        proto
            .publication()
            .unwrap()
            .lookup_publication(&request)
            .unwrap(),
        Some(pub_obj)
    );
    let user = reopened.user_objects();
    for expected in [own, borrowed] {
        let obj = user.head_object(DatasetId(2), &expected.key).unwrap();
        assert_eq!(obj.version, expected.version);
        assert_eq!(obj.application_metadata, b"verified");
        assert_eq!(read(user.as_ref(), &obj), buf_bytes);
    }
}

#[test]
fn every_atomic_append_cow_flush_and_publication_failure_recovers_only_complete_graph() {
    use contracts::puts::PutPreparation;
    use std::time::Duration;
    use volume::device::{FaultAction, FaultInjection};
    let publish = |service: &Arc<dyn ObjectService>| {
        let bytes = b"new body".to_vec();
        let Some(PutPreparation::Buffered(plan)) = service
            .clone()
            .prepare_put(DatasetId(2), "candidate", bytes.len())
            .unwrap()
        else {
            panic!("expected owner-reserved candidate");
        };
        plan.publish(bytes, ObjectCondition::Missing, b"attrs")
    };
    let (_dir, _path, pool) = create();
    let service = pool.user_objects();
    service
        .put_object(
            DatasetId(2),
            "seed",
            &mut Cursor::new(b"seed"),
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
    let tx = pool.raw_store();
    {
        let mut writer = tx.begin_write().unwrap();
        writer.inject_fault(None).unwrap();
        writer.abort().unwrap();
    }
    publish(&service).unwrap();
    drop(service);
    pool.drain(Duration::from_secs(1)).unwrap();
    let events = tx
        .maintenance(|session| Ok(session.group().io_events()))
        .unwrap()
        - 5;
    drop(tx);
    drop(pool);
    for event in 1..=events {
        let (_dir, path, pool) = create();
        let service = pool.user_objects();
        let seed = service
            .put_object(
                DatasetId(2),
                "seed",
                &mut Cursor::new(b"seed"),
                ObjectCondition::Any,
                &[],
            )
            .unwrap();
        {
            let store = pool.raw_store();
            let mut writer = store.begin_write().unwrap();
            writer
                .inject_fault(Some(FaultInjection {
                    event,
                    action: if event % 2 == 0 {
                        FaultAction::Tear { bytes: 211 }
                    } else {
                        FaultAction::FailAfter
                    },
                }))
                .unwrap();
            writer.abort().unwrap();
        }
        let result = publish(&service);
        assert!(result.is_err(), "event {event} should inject failure");
        drop(service);
        drop(pool);
        let pool = Pool::open(&[path], volume::Limits::default()).unwrap();
        let service = pool.user_objects();
        assert_eq!(read(service.as_ref(), &seed), b"seed");
        match service.head_object(DatasetId(2), "candidate") {
            Err(Error::NotFound) => {}
            Ok(object) => {
                assert_eq!(read(service.as_ref(), &object), b"new body");
                assert_eq!(object.application_metadata, b"attrs");
                let ObjectReference::Blob(receipt) = object.reference else {
                    panic!()
                };
                assert!(matches!(
                    pool.metadata()
                        .decision(DatasetId(2), receipt.operation_id)
                        .unwrap(),
                    OperationDecision::Committed(_)
                ));
            }
            Err(error) => panic!("event {event}: {error}"),
        };
        assert!(pool.metadata().scan_outbox(None, 128).unwrap().is_empty());
    }
}
