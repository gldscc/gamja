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
    let pool = Pool::create_image(&path, 256 * 1024 * 1024, volume::Limits::default()).unwrap();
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
fn protocol_atomic_objects_keep_system_roles_fallback_eof_and_receiver_ledgers() {
    let (_dir, path, pool) = create();
    let system = pool.protocol_objects("protocol-a").unwrap();
    let other = pool.protocol_objects("protocol-b").unwrap();
    let tenant = pool.tenant_protocol_objects("protocol-a").unwrap();
    for (service, dataset) in [(&system, pool::SYSTEM_DATASET), (&tenant, DatasetId(7))] {
        for size in [0, 65536, 65537] {
            let bytes = vec![size as u8; size];
            let before = pool.raw_store().generation().unwrap();
            let object = service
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
            assert_eq!(read(service.as_ref(), &object), bytes);
            assert_eq!(object.application_metadata, b"protocol-metadata");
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
    assert!(matches!(
        system.head_object(pool::SYSTEM_DATASET, "invalid"),
        Err(Error::NotFound)
    ));
    let request = PublicationRequest {
        dataset_id: pool::SYSTEM_DATASET,
        key: "published".into(),
        request_id: ChunkId::from_bytes(b"request"),
        signature: ChunkId::from_bytes(b"input"),
        condition: ObjectCondition::Missing,
        application_metadata: b"ledger".to_vec(),
    };
    let publication = system.publication().unwrap();
    let object = publication
        .put_object_once(&request, &mut Cursor::new(b"receiver-body"))
        .unwrap();
    assert_eq!(
        publication
            .put_object_once(&request, &mut Unreadable)
            .unwrap(),
        object
    );
    drop(system);
    drop(other);
    drop(tenant);
    drop(pool);
    let reopened = Pool::open(&[path], volume::Limits::default()).unwrap();
    let service = reopened.protocol_objects("protocol-a").unwrap();
    assert_eq!(
        read(
            service.as_ref(),
            &service
                .head_object(pool::SYSTEM_DATASET, "key-65536")
                .unwrap()
        ),
        vec![0; 65536]
    );
    assert_eq!(
        service
            .publication()
            .unwrap()
            .lookup_publication(&request)
            .unwrap(),
        Some(object)
    );
}
#[test]
fn verified_buffered_put_checks_conditions_and_reopens_with_exact_bytes() {
    let (_dir, path, pool) = create();
    let (_foreign_dir, _foreign_path, foreign_pool) = create();
    let store = pool.raw_store();
    let foreign = foreign_pool.raw_store();
    let service = pool.user_objects();
    let dataset = DatasetId(2);
    let mut bytes = vec![0; contracts::MAX_BUFFERED_PUT_BYTES];
    blake3::Hasher::new()
        .update(b"verified buffered small object")
        .finalize_xof()
        .fill(&mut bytes);
    let publish = |key, reserved_by: &volume::Store| {
        let length = bytes.len();
        let lease = reserved_by.reserve_memory(length).unwrap();
        assert_eq!(
            store.owns_memory_lease(&lease),
            std::ptr::eq(store.as_ref(), reserved_by)
        );
        let input =
            contracts::puts::VerifiedBufferedPut::new(bytes.clone(), length, Box::new(lease))
                .unwrap();
        service.put_verified_buffered(dataset, key, input, ObjectCondition::Missing, b"verified")
    };
    let own = publish("owned-buffer", &store).unwrap();
    let borrowed = publish("foreign-buffer", &foreign).unwrap();
    let before = store.generation().unwrap();
    assert!(matches!(
        publish("owned-buffer", &store),
        Err(Error::Conflict(_))
    ));
    assert_eq!(store.generation().unwrap(), before);
    drop(service);
    drop(store);
    drop(pool);
    let reopened = Pool::open(&[path], volume::Limits::default()).unwrap();
    let service = reopened.user_objects();
    for expected in [own, borrowed] {
        let object = service.head_object(dataset, &expected.key).unwrap();
        assert_eq!(object.version, expected.version);
        assert_eq!(object.application_metadata, b"verified");
        assert_eq!(read(service.as_ref(), &object), bytes);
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
fn large_prefix_fallback_preserves_every_byte_across_short_reads() {
    let (_d, _p, pool) = create();
    let service = pool.user_objects();
    for size in [65536, 1024 * 1024, 1024 * 1024 + 1] {
        let bytes = (0..size).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        let before = pool.raw_store().generation().unwrap();
        let object = service
            .put_object(
                DatasetId(2),
                &format!("short-{size}"),
                &mut Short {
                    bytes: Cursor::new(bytes.clone()),
                    maximum: 7,
                },
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let commits = pool.raw_store().generation().unwrap() - before;
        assert_eq!(read(service.as_ref(), &object), bytes);
        if size <= 1024 * 1024 {
            assert_eq!(commits, 1)
        } else {
            assert!(commits > 1)
        }
    }
}
#[test]
fn cas_aba_tenant_guards_and_future_manual_operation_cannot_be_overwritten() {
    let (_d, _p, pool) = create();
    let service = pool.user_objects();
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
    let object = service
        .put_object(
            DatasetId(2),
            "target",
            &mut Cursor::new(b"new"),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let ObjectReference::Blob(receipt) = &object.reference else {
        panic!()
    };
    assert_ne!(receipt.operation_id, manual.operation_id);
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
    assert_ne!(object.version, recreated.version);
    assert!(
        service
            .put_object(
                DatasetId(2),
                "target",
                &mut Unreadable,
                ObjectCondition::Version(object.version),
                &[]
            )
            .is_err()
    );
    assert_eq!(read(service.as_ref(), &recreated), b"different");
}
#[test]
fn concurrent_unconditional_small_publications_serialize_without_losing_body() {
    let (_d, _p, pool) = create();
    let pool = Arc::new(pool);
    let barrier = Arc::new(std::sync::Barrier::new(4));
    let mut workers = Vec::new();
    for worker in 0..4 {
        let pool = pool.clone();
        let barrier = barrier.clone();
        workers.push(std::thread::spawn(move || {
            let service = pool.user_objects();
            barrier.wait();
            for n in 0..8 {
                let bytes = vec![worker; 4096];
                let object = service
                    .put_object(
                        DatasetId(2),
                        &format!("concurrent-{worker}-{n}"),
                        &mut Cursor::new(&bytes),
                        ObjectCondition::Any,
                        &[],
                    )
                    .unwrap();
                assert_eq!(read(service.as_ref(), &object), bytes);
            }
        }));
    }
    for worker in workers {
        worker.join().unwrap();
    }
}
#[test]
fn native_callback_failure_after_payload_rolls_back_and_cross_pool_is_rejected() {
    let (_d, _p, pool) = create();
    let blob = pool.blob();
    let encoded = blob.encode_small(DatasetId(2), b"must rollback").unwrap();
    let before = pool.raw_store().generation().unwrap();
    let failed = pool.metadata().commit_native_object(
        pool.id(),
        DatasetId(2),
        "failed",
        ObjectCondition::Missing,
        &[],
        |tx| {
            tx.with_native(|raw| blob.prepare_encoded_in(raw, &encoded))?;
            Err(Error::InvalidArgument("stop after encoded payload"))
        },
    );
    assert!(failed.is_err());
    assert_eq!(pool.raw_store().generation().unwrap(), before);
    assert!(
        pool.user_objects()
            .head_object(DatasetId(2), "failed")
            .is_err()
    );
    assert_eq!(blob.stats().unwrap().unique_chunks, 0);
    assert!(
        pool.metadata()
            .commit_native_object(
                [9; 16],
                DatasetId(2),
                "foreign",
                ObjectCondition::Missing,
                &[],
                |_| panic!("wrong owner must reject before callback")
            )
            .is_err()
    );
}

#[test]
fn compare_and_swap_rechecks_after_input_when_delete_recreate_races() {
    let (_d, _p, pool) = create();
    let service = pool.user_objects();
    let first = service
        .put_object(
            DatasetId(2),
            "race",
            &mut Cursor::new(b"original"),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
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
    let entered = Arc::new(std::sync::Barrier::new(2));
    let release = Arc::new(std::sync::Barrier::new(2));
    let worker_service = service.clone();
    let mut reader = Gate {
        input: Cursor::new(b"must not replace".to_vec()),
        entered: entered.clone(),
        release: release.clone(),
        first: true,
    };
    let worker = std::thread::spawn(move || {
        worker_service.put_object(
            DatasetId(2),
            "race",
            &mut reader,
            ObjectCondition::Version(first.version),
            &[],
        )
    });
    entered.wait();
    service
        .delete_object(DatasetId(2), "race", ObjectCondition::Any)
        .unwrap();
    let new = service
        .put_object(
            DatasetId(2),
            "race",
            &mut Cursor::new(b"recreated"),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    release.wait();
    assert!(matches!(worker.join().unwrap(), Err(Error::Conflict(_))));
    assert_eq!(read(service.as_ref(), &new), b"recreated");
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

#[test]
fn configured_threshold_boundaries_and_zero_streaming_path_preserve_short_reads() {
    let (_dir, _path, pool) = create();
    assert!(
        pool.user_objects_with_threshold(pool::blob::MAX_SMALL_BYTES + 1)
            .is_err()
    );
    for threshold in [0, 4096, 65536, pool::blob::MAX_SMALL_BYTES] {
        let service = pool.user_objects_with_threshold(threshold).unwrap();
        let sizes = if threshold == 0 {
            vec![0, 1, 4096, 65537]
        } else {
            vec![threshold - 1, threshold, threshold + 1]
        };
        for size in sizes {
            let bytes = (0..size).map(|n| (n % 251) as u8).collect::<Vec<_>>();
            let before = pool.raw_store().generation().unwrap();
            let object = service
                .put_object(
                    DatasetId(2),
                    &format!("threshold-{threshold}-{size}"),
                    &mut Short {
                        bytes: Cursor::new(bytes.clone()),
                        maximum: 31,
                    },
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            let commits = pool.raw_store().generation().unwrap() - before;
            assert_eq!(read(service.as_ref(), &object), bytes);
            if threshold != 0 && size <= threshold {
                assert_eq!(commits, 1, "threshold={threshold},size={size}");
            } else {
                assert!(commits > 1, "threshold={threshold},size={size}");
            }
        }
    }
}
