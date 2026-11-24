use contracts::{BlobPort, DecisionOutbox, MetadataPort, NamespacePort};
use metadata::MetadataStore;
use model::{DatasetId, OperationId, UploadRequest};
use pool::{OfflinePool, Pool, SYSTEM_DATASET, blob::StageKind};
use std::io::Cursor;

#[test]
fn emergency_owner_is_drained_and_preserves_queued_work_until_normal_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let receipt;
    {
        let pool =
            Pool::create_image(&image, 256 * 1024 * 1024, volume::Limits::default()).unwrap();
        let metadata = pool.metadata();
        let request = UploadRequest {
            dataset_id: DatasetId(1),
            operation_id: metadata.allocate_operation(DatasetId(1)).unwrap(),
            key: "queued".into(),
            expected_generation: 0,
        };
        metadata.begin_upload(&request).unwrap();
        receipt = pool
            .blob()
            .prepare(
                request.dataset_id,
                request.operation_id,
                &mut Cursor::new(b"keep this body"),
            )
            .unwrap();
        metadata.commit_upload(&request, &receipt).unwrap();
    }
    {
        let pool = OfflinePool::open_for_maintenance(
            std::slice::from_ref(&image),
            None,
            volume::Limits::default(),
        )
        .unwrap();
        assert!(
            pool.raw_store().snapshot().is_err(),
            "maintenance open must never admit requests"
        );
        let mut queued = false;
        pool.raw_store()
            .maintenance(|session| {
                let source = session.snapshot()?;
                pool::roots::visit_live_receipts(&source, &mut |root| {
                    if root.receipt == receipt
                        && root.reason == pool::roots::RootReason::DecisionReplay
                    {
                        queued = true;
                    }
                    Ok(())
                })
            })
            .unwrap();
        assert!(
            queued,
            "emergency open must preserve, not replay, the outbox"
        );
        pool::gc::sweep_indexed(&pool).unwrap();
    }
    let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
    assert!(pool.metadata().scan_outbox(None, 128).unwrap().is_empty());
    let mut bytes = Vec::new();
    pool.blob()
        .read_range(&receipt, 0, receipt.logical_bytes, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"keep this body");
}

#[test]
fn owner_open_recovers_user_and_system_outboxes_without_scanning_retained_history() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let mut operations = Vec::new();
    let pending;
    {
        let pool =
            Pool::create_image(&image, 128 * 1024 * 1024, volume::Limits::default()).unwrap();
        let blob = pool.blob();
        let user = pool.metadata();
        let system = MetadataStore::open_database(
            kv::Database::raw(pool.raw_store(), b"system_metadata").unwrap(),
        )
        .unwrap()
        .with_operation_allocator(blob.clone());
        for (metadata, dataset) in [(user.as_ref(), DatasetId(1)), (&system, SYSTEM_DATASET)] {
            let committed = UploadRequest {
                dataset_id: dataset,
                operation_id: metadata.allocate_operation(dataset).unwrap(),
                key: "queued".into(),
                expected_generation: 0,
            };
            metadata.begin_upload(&committed).unwrap();
            let receipt = blob
                .prepare(
                    dataset,
                    committed.operation_id,
                    &mut Cursor::new(b"queued body"),
                )
                .unwrap();
            metadata.commit_upload(&committed, &receipt).unwrap();
            operations.push((dataset, committed.operation_id, StageKind::Committed));
            let aborted = UploadRequest {
                dataset_id: dataset,
                operation_id: metadata.allocate_operation(dataset).unwrap(),
                key: "aborted".into(),
                expected_generation: 0,
            };
            metadata.begin_upload(&aborted).unwrap();
            blob.prepare(
                dataset,
                aborted.operation_id,
                &mut Cursor::new(b"aborted body"),
            )
            .unwrap();
            metadata
                .abort_upload(dataset, aborted.operation_id)
                .unwrap();
            operations.push((dataset, aborted.operation_id, StageKind::Aborted));
            assert_eq!(metadata.scan_outbox(None, 128).unwrap().len(), 2);
        }
        pending = blob
            .prepare(
                DatasetId(3),
                OperationId(555),
                &mut Cursor::new(b"unpublished prepared body"),
            )
            .unwrap();
        // A retained, unqueued history-row tripwire: startup must never try to decode it.
        for namespace in [b"metadata".as_slice(), b"system_metadata".as_slice()] {
            let db = kv::Database::raw(pool.raw_store(), namespace).unwrap();
            let tx = db.begin_write().unwrap();
            let key = [0; 24];
            tx.open_table(kv::TableDefinition::<&[u8], &[u8]>::new("operations"))
                .unwrap()
                .insert(key.as_slice(), &[255][..])
                .unwrap();
            tx.commit().unwrap();
        }
    }
    let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
    let user = pool.metadata();
    let system = MetadataStore::open_database(
        kv::Database::raw(pool.raw_store(), b"system_metadata").unwrap(),
    )
    .unwrap();
    assert!(user.scan_outbox(None, 128).unwrap().is_empty());
    assert!(system.scan_outbox(None, 128).unwrap().is_empty());
    let stages = pool.blob().scan_stages(None, 128).unwrap();
    for (dataset, operation, expected) in operations {
        assert_eq!(
            stages
                .stages
                .iter()
                .find(|stage| stage.dataset_id == dataset && stage.operation_id == operation)
                .unwrap()
                .kind,
            expected
        );
    }
    assert_eq!(
        stages
            .stages
            .iter()
            .find(|stage| stage.dataset_id == pending.dataset_id
                && stage.operation_id == pending.operation_id)
            .unwrap()
            .kind,
        StageKind::Prepared
    );
}
