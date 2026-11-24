use super::*;
use crate::Pool;
use contracts::BlobPort;
use model::{ChunkId, ObjectCondition, ObjectReference, OperationId, PublicationRequest};
use std::{io::Cursor, time::Duration};

fn collect(source: &volume::Snapshot) -> Vec<RootReference> {
    let mut roots = Vec::new();
    visit_live_receipts(source, &mut |root| {
        roots.push(root);
        Ok(())
    })
    .unwrap();
    roots
}

fn filesystem_database(pool: &Pool, dataset: DatasetId) -> kv::Database {
    let mut namespace = b"filesystem/".to_vec();
    namespace.extend(dataset.0.to_be_bytes());
    kv::Database::raw(pool.raw_store(), &namespace).unwrap()
}

#[test]
fn fixed_roots_cover_namespaces_state_pointers_orphans_stages_decisions_and_paged_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pool.img"),
        256 * 1024 * 1024,
        volume::Limits::default(),
    )
    .unwrap();
    let objects = pool.user_objects();
    let original = objects
        .publication()
        .unwrap()
        .put_object_once(
            &PublicationRequest {
                dataset_id: DatasetId(1),
                key: "object".into(),
                request_id: ChunkId::from_bytes(b"request"),
                signature: ChunkId::from_bytes(b"old input"),
                condition: ObjectCondition::Missing,
                application_metadata: b"original replay attrs".to_vec(),
            },
            &mut Cursor::new(b"historical body"),
        )
        .unwrap();
    let old = pool.raw_store().snapshot().unwrap();
    let current = objects
        .put_object(
            DatasetId(1),
            "object",
            &mut Cursor::new(b"current body"),
            ObjectCondition::Any,
            &[],
        )
        .unwrap();

    // Direct StateStore pointer remains a Live root even after its private head object is deleted.
    let records = pool.protocol_records("snapshots").unwrap();
    let system_bytes = vec![7; 80_000];
    records.save("nfs", &system_bytes).unwrap();
    let backing = pool.protocol_objects("records-snapshots").unwrap();
    let state_obj = backing
        .list_objects(crate::SYSTEM_DATASET, "records/", None, 128)
        .unwrap()
        .objects
        .pop()
        .unwrap();
    let ObjectReference::Blob(state_receipt) = state_obj.reference else {
        panic!("native state body must be Blob");
    };
    backing
        .delete_object(
            crate::SYSTEM_DATASET,
            &state_obj.key,
            ObjectCondition::Version(state_obj.version),
        )
        .unwrap();

    // Filesystem orphan, private unlinked stage, overlay block, and DecisionReplay row.
    let fs = pool.filesystem(DatasetId(2), true).unwrap();
    let body = vec![b'b'; 180_000];
    let (attributes, base_hash) = fs
        .replace_object(
            1,
            "file",
            &mut Cursor::new(&body),
            filesystem::model::EntryCondition::Missing,
            &[],
        )
        .unwrap();
    fs.write(attributes.inode, 120, b"dirty").unwrap();
    fs.open_inode(attributes.inode).unwrap();
    fs.remove(1, "file").unwrap();
    let database = filesystem_database(&pool, DatasetId(2));
    let nodes = kv::TableDefinition::<u64, &[u8]>::new("nodes");
    let stages = kv::TableDefinition::<u64, &[u8]>::new("stages");
    let decisions = kv::TableDefinition::<&[u8], &[u8]>::new("decisions");
    let mut detached = database
        .begin_read()
        .unwrap()
        .open_table(nodes)
        .unwrap()
        .get(attributes.inode)
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    assert_eq!(detached[0], 3);
    detached[1..9].copy_from_slice(&999u64.to_be_bytes());
    let replay = PreparedReceipt {
        dataset_id: DatasetId(2),
        operation_id: OperationId(8_888_888),
        content_hash: ChunkId::from_bytes(b"already terminal"),
        logical_bytes: 1,
    };
    let mut decision_key = [0; 24];
    decision_key[..8].copy_from_slice(&replay.dataset_id.0.to_be_bytes());
    decision_key[8..].copy_from_slice(&replay.operation_id.0.to_be_bytes());
    let mut decision_value = [0; 64];
    decision_value[..24].copy_from_slice(&decision_key);
    decision_value[24..56].copy_from_slice(&replay.content_hash.0);
    decision_value[56..].copy_from_slice(&replay.logical_bytes.to_be_bytes());
    {
        let tx = database.begin_write().unwrap();
        tx.open_table(nodes)
            .unwrap()
            .insert(999, detached.as_slice())
            .unwrap();
        tx.open_table(stages)
            .unwrap()
            .insert(999, &[1][..])
            .unwrap();
        tx.open_table(decisions)
            .unwrap()
            .insert(decision_key.as_slice(), decision_value.as_slice())
            .unwrap();
        tx.commit().unwrap();
    }
    let prepared = pool
        .blob()
        .prepare(
            DatasetId(3),
            OperationId(9_999_999),
            &mut Cursor::new(b"prepared separate collector root"),
        )
        .unwrap();

    // Catalogue paging across >128 datasets finds receipts in the last page.
    for dataset in 10..139 {
        let paged_fs = pool.filesystem(DatasetId(dataset), true).unwrap();
        if dataset == 138 {
            let inode = paged_fs
                .create_node(
                    1,
                    "last",
                    filesystem::model::Kind::File,
                    &Default::default(),
                    None,
                )
                .unwrap();
            paged_fs.write(inode, 0, b"last dataset").unwrap();
        }
    }

    assert_eq!(records.load("nfs").unwrap().unwrap(), system_bytes);
    let source = pool.raw_store().snapshot().unwrap();
    assert!(pool.drain(Duration::from_millis(1)).is_err());
    let roots = collect(&source);
    assert!(
        roots.iter().any(|r| r.reason == RootReason::Live
            && r.receipt.content_hash == current.content_hash.unwrap())
    );
    assert!(
        roots
            .iter()
            .any(|r| r.reason == RootReason::Live && r.receipt == state_receipt)
    );
    assert_eq!(
        roots
            .iter()
            .filter(|r| r.reason == RootReason::Live && r.receipt.content_hash == base_hash)
            .count(),
        2
    );
    assert!(roots.iter().any(|r| r.reason == RootReason::Live
        && r.receipt.dataset_id == DatasetId(2)
        && r.receipt.logical_bytes == 65536
        && r.receipt.content_hash != base_hash));
    assert!(
        roots
            .iter()
            .any(|r| r.reason == RootReason::DecisionReplay && r.receipt == replay)
    );
    assert!(
        roots
            .iter()
            .any(|r| r.reason == RootReason::Live && r.receipt.dataset_id == DatasetId(138))
    );
    assert!(
        !roots
            .iter()
            .any(|r| r.receipt.content_hash == original.content_hash.unwrap())
    );
    assert!(!roots.iter().any(|r| r.receipt == prepared));

    let old_roots = collect(&old);
    assert_eq!(old_roots.len(), 1);
    let ObjectReference::Blob(original_receipt) = original.reference else {
        panic!()
    };
    assert_eq!(old_roots[0].receipt, original_receipt);
}

#[test]
fn root_visitor_stops_on_callback_error_and_fails_closed_on_corrupt_nodes_or_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pool.img"),
        128 * 1024 * 1024,
        volume::Limits::default(),
    )
    .unwrap();
    pool.user_objects()
        .put_object(
            DatasetId(1),
            "object",
            &mut Cursor::new(b"body"),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let fs = pool.filesystem(DatasetId(2), true).unwrap();
    let attributes = fs
        .create_node(
            1,
            "file",
            filesystem::model::Kind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    let valid = pool.raw_store().snapshot().unwrap();
    let mut calls = 0;
    let error = visit_live_receipts(&valid, &mut |_| {
        calls += 1;
        Err(Error::Conflict("stop".into()))
    })
    .unwrap_err();
    assert!(matches!(error, Error::Conflict(_)));
    assert_eq!(calls, 1);
    drop(valid);

    // Malformed catalogue rows & uninitialized dataset fail closed.
    let mut short = CATALOGUE.to_vec();
    short.push(1);
    let mut complete = CATALOGUE.to_vec();
    complete.extend(999u64.to_be_bytes());
    for (key, value) in [
        (CATALOGUE.to_vec(), b"v1".as_slice()),
        (short, b"v1".as_slice()),
        (complete.clone(), b"unknown".as_slice()),
        (complete, b"v1".as_slice()),
    ] {
        pool.raw_store()
            .transaction(|tx| tx.put(&key, value))
            .unwrap();
        {
            let source = pool.raw_store().snapshot().unwrap();
            assert!(matches!(
                visit_live_receipts(&source, &mut |_| Ok(())),
                Err(Error::Corruption(_))
            ));
        }
        pool.raw_store().transaction(|tx| tx.delete(&key)).unwrap();
    }

    // Missing export_lo on initialized dataset fails closed (checked before corrupting dataset 2).
    let dataset = DatasetId(999);
    pool.filesystem(dataset, true).unwrap();
    let db999 = filesystem_database(&pool, dataset);
    let tx = db999.begin_write().unwrap();
    tx.open_table(kv::TableDefinition::<&str, u64>::new("system"))
        .unwrap()
        .remove("export_lo")
        .unwrap();
    tx.commit().unwrap();
    {
        let source = pool.raw_store().snapshot().unwrap();
        assert!(matches!(
            visit_live_receipts(&source, &mut |_| Ok(())),
            Err(Error::Corruption(message)) if message == "missing export ID"
        ));
    }

    // Corrupt filesystem node row on dataset 2 fails closed.
    let database = filesystem_database(&pool, DatasetId(2));
    {
        let tx = database.begin_write().unwrap();
        tx.open_table(kv::TableDefinition::<u64, &[u8]>::new("nodes"))
            .unwrap()
            .insert(attributes, &vec![0; 4301][..])
            .unwrap();
        tx.commit().unwrap();
    }
    let bad = pool.raw_store().snapshot().unwrap();
    assert!(matches!(
        visit_live_receipts(&bad, &mut |_| Ok(())),
        Err(Error::Corruption(_))
    ));
}
