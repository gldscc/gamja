use super::*;
use crate::Pool;
use contracts::BlobPort;
use model::{ChunkId, ObjectCondition, ObjectReference, OperationId, PublicationRequest};
use std::{io::Cursor, time::Duration};

fn collect(source: &volume::Snapshot) -> Vec<RootReference> {
    let mut roots = Vec::new();
    visit_live_receipts(source, &mut |r| {
        roots.push(r);
        Ok(())
    })
    .unwrap();
    roots
}

fn fs_db(pool: &Pool, dataset: DatasetId) -> kv::Database {
    let mut ns = b"filesystem/".to_vec();
    ns.extend(dataset.0.to_be_bytes());
    kv::Database::raw(pool.raw_store(), &ns).unwrap()
}

#[test]
fn fixed_roots_cover_namespaces_state_pointers_orphans_stages_decisions_and_paged_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pool.img"),
        256 << 20,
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
        panic!()
    };
    backing
        .delete_object(
            crate::SYSTEM_DATASET,
            &state_obj.key,
            ObjectCondition::Version(state_obj.version),
        )
        .unwrap();

    let fs = pool.filesystem(DatasetId(2), true).unwrap();
    let body = vec![b'b'; 180_000];
    let (attrs, base_hash) = fs
        .replace_object(
            1,
            "file",
            &mut Cursor::new(&body),
            contracts::files::EntryCondition::Missing,
            &[],
        )
        .unwrap();
    fs.write(attrs.inode, 120, b"dirty").unwrap();
    fs.open_inode(attrs.inode).unwrap();
    fs.remove(1, "file").unwrap();
    let db = fs_db(&pool, DatasetId(2));
    let (nodes, stages, decisions) = (
        kv::TableDefinition::<u64, &[u8]>::new("nodes"),
        kv::TableDefinition::<u64, &[u8]>::new("stages"),
        kv::TableDefinition::<&[u8], &[u8]>::new("decisions"),
    );
    let mut detached = db
        .begin_read()
        .unwrap()
        .open_table(nodes)
        .unwrap()
        .get(attrs.inode)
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
    let mut dkey = [0; 24];
    dkey[..8].copy_from_slice(&replay.dataset_id.0.to_be_bytes());
    dkey[8..].copy_from_slice(&replay.operation_id.0.to_be_bytes());
    let mut dval = [0; 64];
    dval[..24].copy_from_slice(&dkey);
    dval[24..56].copy_from_slice(&replay.content_hash.0);
    dval[56..].copy_from_slice(&replay.logical_bytes.to_be_bytes());
    {
        let tx = db.begin_write().unwrap();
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
            .insert(dkey.as_slice(), dval.as_slice())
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

    for ds in 10..139 {
        let pfs = pool.filesystem(DatasetId(ds), true).unwrap();
        if ds == 138 {
            let inode = pfs
                .create_node(
                    1,
                    "last",
                    contracts::files::FileKind::File,
                    &Default::default(),
                    None,
                )
                .unwrap();
            pfs.write(inode, 0, b"last dataset").unwrap();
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
            && !roots.iter().any(|r| r.receipt == prepared)
    );

    let old_roots = collect(&old);
    let ObjectReference::Blob(orig_rcpt) = original.reference else {
        panic!()
    };
    assert_eq!(old_roots.len(), 1);
    assert_eq!(old_roots[0].receipt, orig_rcpt);
}

#[test]
fn root_visitor_stops_on_callback_error_and_fails_closed_on_corrupt_nodes_or_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pool.img"),
        128 << 20,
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
    let attrs = fs
        .create_node(
            1,
            "file",
            contracts::files::FileKind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    let valid = pool.raw_store().snapshot().unwrap();
    let mut calls = 0;
    assert!(matches!(
        visit_live_receipts(&valid, &mut |_| {
            calls += 1;
            Err(Error::Conflict("stop".into()))
        }),
        Err(Error::Conflict(_))
    ));
    assert_eq!(calls, 1);
    drop(valid);

    let (mut short, mut complete) = (CATALOGUE.to_vec(), CATALOGUE.to_vec());
    short.push(1);
    complete.extend(999u64.to_be_bytes());
    for (k, v) in [
        (CATALOGUE.to_vec(), b"v1".as_slice()),
        (short, b"v1"),
        (complete.clone(), b"unknown"),
        (complete, b"v1"),
    ] {
        pool.raw_store().transaction(|tx| tx.put(&k, v)).unwrap();
        assert!(matches!(
            visit_live_receipts(&pool.raw_store().snapshot().unwrap(), &mut |_| Ok(())),
            Err(Error::Corruption(_))
        ));
        pool.raw_store().transaction(|tx| tx.delete(&k)).unwrap();
    }

    let dataset = DatasetId(999);
    pool.filesystem(dataset, true).unwrap();
    let db999 = fs_db(&pool, dataset);
    let tx = db999.begin_write().unwrap();
    tx.open_table(kv::TableDefinition::<&str, u64>::new("system"))
        .unwrap()
        .remove("export_lo")
        .unwrap();
    tx.commit().unwrap();
    assert!(
        matches!(visit_live_receipts(&pool.raw_store().snapshot().unwrap(), &mut |_| Ok(())), Err(Error::Corruption(m)) if m == "missing export ID")
    );

    let db2 = fs_db(&pool, DatasetId(2));
    let tx = db2.begin_write().unwrap();
    tx.open_table(kv::TableDefinition::<u64, &[u8]>::new("nodes"))
        .unwrap()
        .insert(attrs, &vec![0; 4301][..])
        .unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        visit_live_receipts(&pool.raw_store().snapshot().unwrap(), &mut |_| Ok(())),
        Err(Error::Corruption(_))
    ));
}
