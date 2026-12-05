use crate::support::{Unreadable, create_pool as create, read_object as read};
use contracts::{DecisionOutbox, MetadataPort, ObjectService, puts::PutPreparation};
use model::*;
use pool::Pool;
use std::{
    io::{Cursor, Read},
    sync::Arc,
    time::Duration,
};
use volume::device::{FaultAction, FaultInjection};

struct Short {
    bytes: Cursor<Vec<u8>>,
    maximum: usize,
}
impl Read for Short {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let len = out.len().min(self.maximum);
        self.bytes.read(&mut out[..len])
    }
}

#[test]
fn small_objects_publish_payload_namespace_and_terminal_decision_in_one_root() {
    let (_dir, path, pool) = create("small.img", 32 << 20);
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
        assert_eq!(
            (
                pool.raw_store().generation().unwrap(),
                read(service.as_ref(), &object),
                object.application_metadata.as_slice()
            ),
            (before + 1, bytes, b"attributes".as_slice())
        );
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
    drop((service, pool));
    let reopened = Pool::open(&[path], volume::Limits::default()).unwrap();
    let svc = reopened.user_objects();
    assert_eq!(
        read(
            svc.as_ref(),
            &svc.head_object(DatasetId(2), "key-4096").unwrap()
        ),
        vec![0; 4096]
    );
}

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

#[test]
fn protocol_system_and_tenant_scopes_isolate_namespaces_and_enforce_64k_boundary() {
    let (_dir, _path, pool) = create("small.img", 32 << 20);
    let (system, other, tenant) = (
        pool.protocol_objects("protocol-a").unwrap(),
        pool.protocol_objects("protocol-b").unwrap(),
        pool.tenant_protocol_objects("protocol-a").unwrap(),
    );
    for (svc, dataset) in [(&system, pool::SYSTEM_DATASET), (&tenant, DatasetId(7))] {
        for size in [0, 65536, 65537] {
            let bytes = vec![size as u8; size];
            pool.raw_store().flush_delta_overlay().unwrap();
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
                (
                    pool.raw_store().generation().unwrap() - before,
                    read(svc.as_ref(), &obj)
                ),
                (if size <= 65536 { 1 } else { 3 }, bytes)
            );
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
}

#[test]
fn protocol_put_terminal_source_error_leaves_store_generation_unchanged() {
    let (_dir, _path, pool) = create("small.img", 32 << 20);
    let system = pool.protocol_objects("protocol-a").unwrap();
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
}

#[test]
fn protocol_publication_put_object_once_is_idempotent_and_durable_across_reopen() {
    let (_dir, path, pool) = create("small.img", 32 << 20);
    let system = pool.protocol_objects("protocol-a").unwrap();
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
    drop((system, pool));

    let reopened = Pool::open(&[path], volume::Limits::default()).unwrap();
    assert_eq!(
        reopened
            .protocol_objects("protocol-a")
            .unwrap()
            .publication()
            .unwrap()
            .lookup_publication(&request)
            .unwrap(),
        Some(pub_obj)
    );
}

#[test]
fn user_objects_configurable_thresholds_enforce_commit_boundaries() {
    let (_dir, _path, pool) = create("small.img", 32 << 20);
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
            let bytes: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
            pool.raw_store().flush_delta_overlay().unwrap();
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
            assert!(if threshold != 0 && size <= threshold {
                commits == 1
            } else {
                commits > 1
            });
        }
    }
}

#[test]
fn verified_buffered_put_accepts_owned_or_foreign_lease_rejects_conflict_and_persists() {
    let (_dir, path, pool) = create("small.img", 32 << 20);
    let (_fdir, _fpath, foreign_pool) = create("small.img", 32 << 20);
    let (service, store, foreign) = (
        pool.user_objects(),
        pool.raw_store(),
        foreign_pool.raw_store(),
    );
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
    let (own, borrowed) = (
        publish_buf("owned-buffer", &store).unwrap(),
        publish_buf("foreign-buffer", &foreign).unwrap(),
    );
    let before = store.generation().unwrap();
    assert!(
        matches!(publish_buf("owned-buffer", &store), Err(Error::Conflict(_)))
            && store.generation().unwrap() == before
    );
    drop((service, store, pool));

    let reopened = Pool::open(&[path], volume::Limits::default()).unwrap();
    let user = reopened.user_objects();
    for expected in [own, borrowed] {
        let obj = user.head_object(DatasetId(2), &expected.key).unwrap();
        assert_eq!(
            (
                obj.version,
                obj.application_metadata.as_slice(),
                read(user.as_ref(), &obj)
            ),
            (expected.version, b"verified".as_slice(), buf_bytes.clone())
        );
    }
}

#[test]
fn user_objects_reject_system_dataset_preserve_manual_pending_upload_and_enforce_cas_versions() {
    let (_dir, _path, pool) = create("small.img", 32 << 20);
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
    assert!(
        first_receipt.operation_id != manual.operation_id
            && pool
                .metadata()
                .decision(DatasetId(2), manual.operation_id)
                .unwrap()
                == OperationDecision::Pending(manual)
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
    assert!(
        first.version != recreated.version
            && service
                .put_object(
                    DatasetId(2),
                    "target",
                    &mut Unreadable,
                    ObjectCondition::Version(first.version),
                    &[]
                )
                .is_err()
    );
}

#[test]
fn concurrent_version_cas_put_conflicts_when_key_is_recreated_mid_stream() {
    let (_dir, _path, pool) = create("small.img", 32 << 20);
    let service = pool.user_objects();
    let race_v1 = service
        .put_object(
            DatasetId(2),
            "race",
            &mut Cursor::new(b"original"),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let (entered, release) = (
        Arc::new(std::sync::Barrier::new(2)),
        Arc::new(std::sync::Barrier::new(2)),
    );
    let racer = std::thread::spawn({
        let (ws, mut gate) = (
            service.clone(),
            Gate {
                input: Cursor::new(b"must not replace".to_vec()),
                entered: entered.clone(),
                release: release.clone(),
                first: true,
            },
        );
        move || {
            ws.put_object(
                DatasetId(2),
                "race",
                &mut gate,
                ObjectCondition::Version(race_v1.version),
                &[],
            )
        }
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
    assert!(
        matches!(racer.join().unwrap(), Err(Error::Conflict(_)))
            && read(service.as_ref(), &race_v2) == b"recreated"
    );
}

#[test]
fn concurrent_four_workers_publish_small_objects_without_interference() {
    let (_dir, _path, pool) = create("small.img", 32 << 20);
    let pool = Arc::new(pool);
    let barrier = Arc::new(std::sync::Barrier::new(4));
    std::thread::scope(|scope| {
        for worker in 0..4u8 {
            let (p, b) = (pool.clone(), barrier.clone());
            scope.spawn(move || {
                let svc = p.user_objects();
                b.wait();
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
}

#[test]
fn commit_native_object_rolls_back_on_callback_error_and_rejects_foreign_owner() {
    let (_dir, _path, pool) = create("small.img", 32 << 20);
    let (store, blob) = (pool.raw_store(), pool.blob());
    let (unique_before, encoded, gen_before) = (
        blob.stats().unwrap().unique_chunks,
        blob.encode_small(DatasetId(99), b"must rollback unique chunk")
            .unwrap(),
        store.generation().unwrap(),
    );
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
                    Err(Error::InvalidArgument("stop".into()))
                }
            )
            .is_err()
    );
    assert_eq!(
        (
            store.generation().unwrap(),
            blob.stats().unwrap().unique_chunks
        ),
        (gen_before, unique_before)
    );
    assert!(
        pool.metadata()
            .commit_native_object(
                [9; 16],
                DatasetId(99),
                "foreign",
                ObjectCondition::Missing,
                &[],
                |_| panic!("wrong owner")
            )
            .is_err()
    );
}

#[test]
fn every_atomic_append_cow_flush_and_publication_failure_recovers_only_complete_graph() {
    let publish = |service: &Arc<dyn ObjectService>| {
        let bytes = b"new body".to_vec();
        let Some(PutPreparation::Buffered(plan)) = service
            .clone()
            .prepare_put(DatasetId(2), "candidate", bytes.len())
            .unwrap()
        else {
            panic!()
        };
        plan.publish(bytes, ObjectCondition::Missing, b"attrs")
    };
    let (_dir, _path, pool) = create("small.img", 32 << 20);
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
        let mut w = tx.begin_write().unwrap();
        w.inject_fault(None).unwrap();
        w.abort().unwrap();
    }
    publish(&service).unwrap();
    drop(service);
    pool.drain(Duration::from_secs(1)).unwrap();
    let events = tx.maintenance(|s| Ok(s.group().io_events())).unwrap() - 5;
    drop((tx, pool));

    for event in 1..=events {
        let (_dir, path, pool) = create("small.img", 32 << 20);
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
            let mut w = store.begin_write().unwrap();
            w.inject_fault(Some(FaultInjection {
                event,
                action: if event % 2 == 0 {
                    FaultAction::Tear { bytes: 211 }
                } else {
                    FaultAction::FailAfter
                },
            }))
            .unwrap();
            w.abort().unwrap();
        }
        assert!(
            publish(&service).is_err(),
            "event {event} should inject failure"
        );
        drop((service, pool));

        let pool = Pool::open(&[path], volume::Limits::default()).unwrap();
        let service = pool.user_objects();
        assert_eq!(read(service.as_ref(), &seed), b"seed");
        match service.head_object(DatasetId(2), "candidate") {
            Err(Error::NotFound) => {}
            Ok(object) => {
                assert_eq!(
                    (
                        read(service.as_ref(), &object),
                        object.application_metadata.as_slice()
                    ),
                    (b"new body".to_vec(), b"attrs".as_slice())
                );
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
        }
        assert!(pool.metadata().scan_outbox(None, 128).unwrap().is_empty());
    }
}
