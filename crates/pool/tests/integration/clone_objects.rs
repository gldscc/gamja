use contracts::{BlobPort, ObjectService};
use model::*;
use pool::Pool;
use std::io::Cursor;

fn bytes(size: usize) -> Vec<u8> {
    let mut seed = 17u64;
    (0..size)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}

fn key(kind: u8, dataset: DatasetId, operation: OperationId) -> Vec<u8> {
    let mut key = pool::blob::PREFIX.to_vec();
    key.push(kind);
    key.extend(dataset.0.to_be_bytes());
    key.extend(operation.0.to_be_bytes());
    key
}

fn receipt(object: &ObjectInfo) -> &PreparedReceipt {
    let ObjectReference::Blob(receipt) = &object.reference else {
        panic!("native Blob expected")
    };
    receipt
}

fn chunk_count(blob: &pool::blob::NativeBlob, receipt: &PreparedReceipt) -> usize {
    let mut cursor = blob.manifest(receipt).unwrap();
    let mut n = 0;
    while cursor.next_chunk().unwrap().is_some() {
        n += 1;
    }
    n
}

fn put(service: &dyn ObjectService, key: &str, body: &[u8]) -> ObjectInfo {
    service
        .put_object(
            DatasetId(7),
            key,
            &mut Cursor::new(body),
            ObjectCondition::Any,
            b"source-meta",
        )
        .unwrap()
}

fn read(service: &dyn ObjectService, object: &ObjectInfo) -> Vec<u8> {
    let mut body = Vec::new();
    service
        .get_range(object, 0, object.size, &mut body)
        .unwrap();
    body
}

#[test]
fn clone_and_shared_manifest_publish_one_root_check_guards_and_survive_gc_aborts_and_io_faults() {
    use volume::device::{FaultAction, FaultInjection};
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let dataset = DatasetId(7);
    let large_body = bytes(1024 * 1024);
    let four_chunk_body = vec![42; 1024 * 1024];
    let second_clone;
    {
        let pool = Pool::create_image(&image, 256 << 20, volume::Limits::default()).unwrap();
        let service = pool.tenant_protocol_objects("clone-role").unwrap();
        let other = pool.tenant_protocol_objects("other-role").unwrap();
        let blob = pool.blob();
        let store = pool.raw_store();
        let cap = service.cloning().unwrap();
        assert_eq!(cap.max_bytes(), pool::blob::MAX_SMALL_BYTES as u64);

        // 1. Exactly 4 chunks stay direct NBS1 (no shared manifest header).
        let four_src = put(service.as_ref(), "four-src", &four_chunk_body);
        assert_eq!(chunk_count(&blob, receipt(&four_src)), 4);
        let four_clone = cap
            .clone_object(
                cap.domain_id(),
                &four_src,
                "four-clone",
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let raw_four = store
            .get(&key(b's', dataset, receipt(&four_clone).operation_id))
            .unwrap()
            .unwrap();
        assert_eq!(&raw_four[..4], b"NBS1");
        assert!(
            store
                .get(&key(b'n', dataset, receipt(&four_src).operation_id))
                .unwrap()
                .is_none()
        );
        assert_eq!(read(service.as_ref(), &four_clone), four_chunk_body);

        // 2. Large (>=5 chunks) clone publishes 1 root without payload read, writes NBS2 shared
        //    manifest header, supports clone-of-clone, and operation retry reads shared body.
        let source = put(service.as_ref(), "source", &large_body);
        assert!(chunk_count(&blob, receipt(&source)) >= 5);
        let generation = store.generation().unwrap();
        let counters = store.telemetry();
        let first_clone = cap
            .clone_object(
                cap.domain_id(),
                &source,
                "first",
                ObjectCondition::Missing,
                b"target-meta",
            )
            .unwrap();
        let read_bytes = store.telemetry().read_bytes - counters.read_bytes;
        assert_eq!(store.generation().unwrap(), generation + 1);
        assert!(read_bytes < 65536);
        assert_eq!(source.content_hash, first_clone.content_hash);
        assert_ne!(source.reference, first_clone.reference);
        let raw_shared = store
            .get(&key(b's', dataset, receipt(&first_clone).operation_id))
            .unwrap()
            .unwrap();
        assert_eq!(
            (raw_shared.len(), &raw_shared[..4]),
            (77, b"NBS2".as_slice())
        );
        assert_eq!(
            &raw_shared[61..],
            &receipt(&source).operation_id.0.to_be_bytes()
        );
        assert_eq!(
            store
                .get(&key(b'n', dataset, receipt(&source).operation_id))
                .unwrap()
                .unwrap()
                .len(),
            49
        );
        second_clone = cap
            .clone_object(
                cap.domain_id(),
                &first_clone,
                "second",
                ObjectCondition::Missing,
                b"second-meta",
            )
            .unwrap();
        assert_eq!(
            blob.prepare(
                dataset,
                receipt(&second_clone).operation_id,
                &mut &large_body[..]
            )
            .unwrap(),
            *receipt(&second_clone)
        );

        // 3. Domain, scope, fabricated size, target CAS, and source ABA guards fail before commit.
        let before = store.generation().unwrap();
        assert!(
            cap.clone_object([9; 16], &source, "bad-dom", ObjectCondition::Missing, &[])
                .is_err()
        );
        assert!(
            other
                .cloning()
                .unwrap()
                .clone_object(
                    cap.domain_id(),
                    &source,
                    "bad-scope",
                    ObjectCondition::Missing,
                    &[]
                )
                .is_err()
        );
        let mut fabricated = source.clone();
        fabricated.size += 1;
        assert!(
            cap.clone_object(
                cap.domain_id(),
                &fabricated,
                "bad-size",
                ObjectCondition::Missing,
                &[]
            )
            .is_err()
        );
        assert_eq!(store.generation().unwrap(), before);
        assert!(
            cap.clone_object(
                cap.domain_id(),
                &source,
                "first",
                ObjectCondition::Missing,
                &[]
            )
            .is_err()
        );
        put(service.as_ref(), "first", b"replacement");
        assert!(
            cap.clone_object(
                cap.domain_id(),
                &source,
                "first",
                ObjectCondition::Version(first_clone.version),
                &[]
            )
            .is_err()
        );
        service
            .delete_object(dataset, "source", ObjectCondition::Version(source.version))
            .unwrap();
        let recreated = put(service.as_ref(), "source", b"recreated");
        assert_ne!(source.version, recreated.version);
        assert!(matches!(
            cap.clone_object(
                cap.domain_id(),
                &source,
                "stale",
                ObjectCondition::Missing,
                &[]
            ),
            Err(Error::Conflict(_))
        ));
        service
            .delete_object(dataset, "source", ObjectCondition::Any)
            .unwrap();

        drop((other, service, blob, store));
        pool.drain(std::time::Duration::from_secs(1)).unwrap();
        pool::gc::collect(&pool, pool::gc::Options::default()).unwrap();
    }
    let reopened = Pool::open(&[image], volume::Limits::default()).unwrap();
    let service = reopened.tenant_protocol_objects("clone-role").unwrap();
    assert!(service.head_object(dataset, "source").is_err());
    assert_eq!(
        service.head_object(dataset, "second").unwrap(),
        second_clone
    );
    assert_eq!(read(service.as_ref(), &second_clone), large_body);
    drop((service, reopened));

    // 4. Aborted original cannot remove shared canonical body or allow OperationId reuse.
    let abort_path = dir.path().join("abort.img");
    let alias_receipt;
    {
        let group = volume::device::Group::create_image(&abort_path, 32 << 20).unwrap();
        let store =
            std::sync::Arc::new(volume::Store::new(group, volume::Limits::default()).unwrap());
        let blob = pool::blob::NativeBlob::initialize(store.clone()).unwrap();
        let orig = blob
            .prepare(dataset, OperationId(55), &mut &large_body[..])
            .unwrap();
        let mut tx = store.begin_write().unwrap();
        alias_receipt = blob.clone_receipt_in(&mut tx, &orig).unwrap();
        tx.commit().unwrap();
        blob.apply_decision(&OperationDecision::Aborted(UploadRequest {
            dataset_id: dataset,
            operation_id: OperationId(55),
            key: "source".into(),
            expected_generation: 0,
        }))
        .unwrap();
        let mut pending = [0u8; 61];
        pending[..4].copy_from_slice(b"NBS1");
        pending[5..13].copy_from_slice(&1u64.to_be_bytes());
        store
            .transaction(|tx| tx.put(&key(b's', dataset, OperationId(55)), &pending))
            .unwrap();
        assert!(matches!(
            blob.prepare(dataset, OperationId(55), &mut &b"different"[..]),
            Err(Error::Conflict(_))
        ));
        store
            .transaction(|tx| tx.delete(&key(b's', dataset, OperationId(55))))
            .unwrap();
        assert!(matches!(
            blob.prepare(dataset, OperationId(55), &mut &b"different"[..]),
            Err(Error::Conflict(_))
        ));
    }
    let store = std::sync::Arc::new(
        volume::Store::new(
            volume::device::Group::open(&[abort_path]).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let blob = pool::blob::NativeBlob::open(store).unwrap();
    let mut out = Vec::new();
    blob.read_range(&alias_receipt, 0, alias_receipt.logical_bytes, &mut out)
        .unwrap();
    assert_eq!(out, large_body);

    // 5. Clone publication I/O failure leaves source intact and target absent on reopen.
    let fault_img = dir.path().join("fault.img");
    let source;
    {
        let pool = Pool::create_image(&fault_img, 32 << 20, volume::Limits::default()).unwrap();
        let svc = pool.tenant_protocol_objects("failure").unwrap();
        source = put(svc.as_ref(), "source", b"durable source");
        let store = pool.raw_store();
        let mut writer = store.begin_write().unwrap();
        writer
            .inject_fault(Some(FaultInjection {
                event: 1,
                action: FaultAction::FailAfter,
            }))
            .unwrap();
        writer.abort().unwrap();
        let cap = svc.cloning().unwrap();
        assert!(
            cap.clone_object(
                cap.domain_id(),
                &source,
                "target",
                ObjectCondition::Missing,
                &[]
            )
            .is_err()
        );
    }
    let pool = Pool::open(&[fault_img], volume::Limits::default()).unwrap();
    let svc = pool.tenant_protocol_objects("failure").unwrap();
    assert_eq!(svc.head_object(dataset, "source").unwrap(), source);
    assert_eq!(read(svc.as_ref(), &source), b"durable source");
    assert!(svc.head_object(dataset, "target").is_err());
}
