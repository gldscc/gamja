use contracts::{BlobPort, ObjectService};
use model::*;
use pool::Pool;
fn bytes(size: usize) -> Vec<u8> {
    let mut out = vec![0; size];
    let mut seed = 19u64;
    for byte in &mut out {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *byte = seed as u8;
    }
    out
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
fn count(blob: &pool::blob::NativeBlob, receipt: &PreparedReceipt) -> usize {
    let mut cursor = blob.manifest(receipt).unwrap();
    let mut n = 0;
    while cursor.next_chunk().unwrap().is_some() {
        n += 1;
    }
    n
}
fn read(service: &dyn ObjectService, object: &ObjectInfo) -> Vec<u8> {
    let mut out = Vec::new();
    service.get_range(object, 0, object.size, &mut out).unwrap();
    out
}
#[test]
fn lazy_large_clone_and_clone_of_clone_share_one_body_while_small_clones_stay_direct() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pool"),
        256 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let service = pool.tenant_protocol_objects("shared").unwrap();
    let blob = pool.blob();
    let store = pool.raw_store();
    let dataset = DatasetId(7);
    for size in [65536, 1024 * 1024] {
        let body = bytes(size);
        let source = service
            .put_object(
                dataset,
                &format!("source-{size}"),
                &mut &body[..],
                ObjectCondition::Missing,
                b"source",
            )
            .unwrap();
        let n = count(&blob, receipt(&source));
        let large = n >= 5;
        assert_eq!(large, size > 65536);
        let before = blob.stats().unwrap();
        let generation = store.generation().unwrap();
        let clone = service.cloning().unwrap();
        let first = clone
            .clone_object(
                clone.domain_id(),
                &source,
                &format!("first-{size}"),
                ObjectCondition::Missing,
                b"first",
            )
            .unwrap();
        assert_eq!(store.generation().unwrap(), generation + 1);
        let raw = store
            .get(&key(b's', dataset, receipt(&first).operation_id))
            .unwrap()
            .unwrap();
        let after = blob.stats().unwrap();
        let header = store
            .get(&key(b'n', dataset, receipt(&source).operation_id))
            .unwrap();
        if large {
            assert_eq!(&raw[..4], b"NBS2");
            assert_eq!(raw.len(), 77);
            assert_eq!(&raw[61..], &receipt(&source).operation_id.0.to_be_bytes());
            assert_eq!(header.unwrap().len(), 49);
            assert_eq!(after.manifest_blocks, before.manifest_blocks);
            assert_eq!(after.manifest_references, before.manifest_references);
            assert_eq!(
                after.metadata_record_bytes - before.metadata_record_bytes,
                39 + 77 + 39 + 49
            );
        } else {
            assert_eq!(&raw[..4], b"NBS1");
            assert_eq!(raw.len(), 61);
            assert!(header.is_none());
            assert_eq!(
                after.manifest_references - before.manifest_references,
                n as u64
            );
        }
        drop(raw);
        assert_eq!(read(service.as_ref(), &first), body);
        let before_second = blob.stats().unwrap();
        let second = clone
            .clone_object(
                clone.domain_id(),
                &first,
                &format!("second-{size}"),
                ObjectCondition::Missing,
                b"second",
            )
            .unwrap();
        let after_second = blob.stats().unwrap();
        if large {
            let raw = store
                .get(&key(b's', dataset, receipt(&second).operation_id))
                .unwrap()
                .unwrap();
            assert_eq!(&raw[61..], &receipt(&source).operation_id.0.to_be_bytes());
            assert_eq!(
                after_second.metadata_record_bytes - before_second.metadata_record_bytes,
                39 + 77
            );
        }
        let mut range = Vec::new();
        service.get_range(&second, 65530, 6, &mut range).unwrap();
        assert_eq!(range, &body[65530..65536]);
        assert_eq!(read(service.as_ref(), &second), body);
        // Explicit operation retries must read the shared canonical body, not a nonexistent alias prefix.
        let retried = blob
            .prepare(dataset, receipt(&second).operation_id, &mut &body[..])
            .unwrap();
        assert_eq!(&retried, receipt(&second));
    }
}
#[test]
fn aborted_original_cannot_remove_shared_canonical_body_or_reuse_its_operation_id() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool");
    let blob_receipt;
    let alias_receipt;
    let body = bytes(1024 * 1024);
    {
        let group = volume::device::Group::create_image(&path, 128 << 20).unwrap();
        let store =
            std::sync::Arc::new(volume::Store::new(group, volume::Limits::default()).unwrap());
        let blob = pool::blob::NativeBlob::initialize(store.clone()).unwrap();
        blob_receipt = blob
            .prepare(DatasetId(7), OperationId(55), &mut &body[..])
            .unwrap();
        assert!(count(&blob, &blob_receipt) >= 5);
        let mut tx = store.begin_write().unwrap();
        alias_receipt = blob.clone_receipt_in(&mut tx, &blob_receipt).unwrap();
        tx.commit().unwrap();
        blob.apply_decision(&OperationDecision::Aborted(UploadRequest {
            dataset_id: DatasetId(7),
            operation_id: OperationId(55),
            key: "source".into(),
            expected_generation: 0,
        }))
        .unwrap();
        let mut out = Vec::new();
        blob.read_range(&alias_receipt, 0, alias_receipt.logical_bytes, &mut out)
            .unwrap();
        assert_eq!(out, body);
        // Even a semantically corrupt direct Pending stage cannot reclaim a header-owned ID.
        let mut pending = [0u8; 61];
        pending[..4].copy_from_slice(b"NBS1");
        pending[5..13].copy_from_slice(&1u64.to_be_bytes());
        store
            .transaction(|tx| tx.put(&key(b's', DatasetId(7), OperationId(55)), &pending))
            .unwrap();
        assert!(matches!(
            blob.prepare(DatasetId(7), OperationId(55), &mut &b"different"[..]),
            Err(Error::Conflict(_))
        ));
        let mut still = Vec::new();
        blob.read_range(&alias_receipt, 0, alias_receipt.logical_bytes, &mut still)
            .unwrap();
        assert_eq!(still, body);
        store
            .transaction(|tx| {
                tx.delete(&key(b's', DatasetId(7), OperationId(55)))?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            blob.prepare(DatasetId(7), OperationId(55), &mut &b"different"[..]),
            Err(Error::Conflict(_))
        ));
    }
    let store = std::sync::Arc::new(
        volume::Store::new(
            volume::device::Group::open(std::slice::from_ref(&path)).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let blob = pool::blob::NativeBlob::open(store).unwrap();
    let mut out = Vec::new();
    blob.read_range(&alias_receipt, 0, alias_receipt.logical_bytes, &mut out)
        .unwrap();
    assert_eq!(out, body);
}

#[test]
fn exactly_four_chunks_keep_the_smaller_direct_clone_record() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("four"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let service = pool.tenant_protocol_objects("four").unwrap();
    let body = vec![42; 1024 * 1024];
    let source = service
        .put_object(
            DatasetId(7),
            "source",
            &mut &body[..],
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let blob = pool.blob();
    assert_eq!(count(&blob, receipt(&source)), 4);
    let before = blob.stats().unwrap();
    let cap = service.cloning().unwrap();
    let target = cap
        .clone_object(
            cap.domain_id(),
            &source,
            "clone",
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let after = blob.stats().unwrap();
    let raw = pool
        .raw_store()
        .get(&key(b's', DatasetId(7), receipt(&target).operation_id))
        .unwrap()
        .unwrap();
    assert_eq!(&raw[..4], b"NBS1");
    assert_eq!(
        after.metadata_record_bytes - before.metadata_record_bytes,
        39 + 61 + 49 + 12 * 4
    );
    assert!(
        pool.raw_store()
            .get(&key(b'n', DatasetId(7), receipt(&source).operation_id))
            .unwrap()
            .is_none()
    );
    assert_eq!(read(service.as_ref(), &target), body);
}
