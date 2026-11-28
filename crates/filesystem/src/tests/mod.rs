use crate::{FileSystem, model::*};
use ::model::DatasetId;
use contracts::NamespacePort;
use metadata::MetadataStore;
use std::sync::Arc;

pub(crate) mod blob;

type Fs = FileSystem<MetadataStore, blob::TestBlob>;

fn setup(path: &std::path::Path) -> Fs {
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(path.join("pool.img"), 64 << 20).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let metadata = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap()).unwrap(),
    );
    let blob = Arc::new(blob::TestBlob::new(store.clone()));
    FileSystem::initialize(
        kv::Database::raw(store, b"filesystem").unwrap(),
        DatasetId(2),
        metadata,
        blob,
    )
    .unwrap()
}

fn reopen(path: &std::path::Path) -> Fs {
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::open(&[path.join("pool.img")]).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let metadata = Arc::new(
        MetadataStore::open_database(kv::Database::raw(store.clone(), b"metadata").unwrap())
            .unwrap(),
    );
    let blob = Arc::new(blob::TestBlob::new(store.clone()));
    FileSystem::open_database(
        kv::Database::raw(store, b"filesystem").unwrap(),
        DatasetId(2),
        metadata,
        blob,
    )
    .unwrap()
}

#[test]
fn sparse_ranges_truncate_reextension_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let inode = fs
        .create_node(1, "file", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    fs.write(inode, 65530, b"abcdefghijklmnop").unwrap();
    let mut read = vec![9; 65560];
    let n = fs.read(inode, 0, &mut read).unwrap();
    assert_eq!(n, 65546);
    assert!(read[..65530].iter().all(|v| *v == 0));
    assert_eq!(&read[65530..65546], b"abcdefghijklmnop");
    fs.setattr(
        inode,
        &SetAttributes {
            size: Some(65533),
            ..Default::default()
        },
    )
    .unwrap();
    fs.setattr(
        inode,
        &SetAttributes {
            size: Some(65560),
            ..Default::default()
        },
    )
    .unwrap();
    let mut tail = [9; 30];
    fs.read(inode, 65530, &mut tail).unwrap();
    assert_eq!(&tail[..3], b"abc");
    assert!(tail[3..].iter().all(|v| *v == 0));
    let export = fs.export_id().unwrap();
    drop(fs);
    let fs = reopen(dir.path());
    assert_eq!(fs.export_id().unwrap(), export);
    assert_eq!(fs.lookup(1, "file").unwrap(), inode);
    fs.read(inode, 65530, &mut tail).unwrap();
    assert_eq!(&tail[..3], b"abc");
    assert!(tail[3..].iter().all(|v| *v == 0));
}

#[test]
fn stable_inode_rename_hardlink_and_unlink_while_open() {
    use crate::format::{BLOCK_BYTES, BLOCKS, block_key};

    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let a = fs
        .create_node(1, "dir", Kind::Directory, &Default::default(), None)
        .unwrap();
    let b = fs
        .create_node(1, "dest", Kind::Directory, &Default::default(), None)
        .unwrap();
    let child = fs
        .create_node(a, "child", Kind::Directory, &Default::default(), None)
        .unwrap();
    let replaced = fs
        .create_node(b, "empty", Kind::Directory, &Default::default(), None)
        .unwrap();
    let inode = fs
        .create_node(child, "file", Kind::File, &Default::default(), None)
        .unwrap();
    fs.write(inode, 0, b"payload").unwrap();
    let generation = fs.getattr(inode).unwrap().generation;

    // Directory replacement updates parent/nlink, retires replaced empty dir, rejects cycles.
    assert_eq!(fs.getattr(1).unwrap().nlink, 4);
    assert_eq!(fs.getattr(a).unwrap().nlink, 3);
    assert_eq!(fs.getattr(b).unwrap().nlink, 3);
    fs.rename(a, "child", b, "empty").unwrap();
    assert_eq!(fs.parent(child).unwrap(), b);
    assert_eq!(fs.getattr(a).unwrap().nlink, 2);
    assert_eq!(fs.getattr(b).unwrap().nlink, 3);
    assert!(matches!(fs.getattr(replaced), Err(Error::Stale)));
    assert!(fs.rename(1, "dest", child, "cycle").is_err());

    // Hardlink + same-inode rename no-op + open-unlinked read until close.
    fs.link(inode, a, "alias").unwrap();
    fs.rename(child, "file", a, "alias").unwrap();
    assert_eq!(fs.lookup(child, "file").unwrap(), inode);
    assert_eq!(fs.lookup(a, "alias").unwrap(), inode);
    assert_eq!(fs.getattr(inode).unwrap().nlink, 2);

    // Persisted stable inode survives reopen before unlinking while open.
    drop(fs);
    let fs = reopen(dir.path());
    fs.resume_reclamation();
    assert_eq!(fs.parent(child).unwrap(), b);
    assert_eq!(fs.lookup(b, "empty").unwrap(), child);
    assert_eq!(fs.lookup(child, "file").unwrap(), inode);
    assert_eq!(fs.getattr(inode).unwrap().generation, generation);

    fs.open_inode(inode).unwrap();
    fs.remove(child, "file").unwrap();
    fs.remove(a, "alias").unwrap();
    assert_eq!(fs.getattr(inode).unwrap().nlink, 0);
    let mut bytes = [0; 7];
    assert_eq!(fs.read(inode, 0, &mut bytes).unwrap(), 7);
    assert_eq!(&bytes, b"payload");
    fs.close_inode(inode).unwrap();
    assert!(matches!(fs.getattr(inode), Err(Error::Stale)));

    // Receipt scan checks owner after each inode run and rejects dirty block for missing inode.
    let scanned = fs
        .create_node(1, "scanned", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    fs.write(scanned, 0, b"first").unwrap();
    fs.write(scanned, BLOCK_BYTES as u64, b"second").unwrap();
    let tx = fs.database.begin_write().unwrap();
    {
        let mut blocks = tx.open_table(BLOCKS).unwrap();
        let receipt = blocks
            .get(block_key(scanned, 0).as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        blocks
            .insert(block_key(scanned + 1, 0).as_slice(), receipt.as_slice())
            .unwrap();
    }
    tx.commit().unwrap();
    let tx = fs.database.begin_read().unwrap();
    let mut emitted = Vec::new();
    let result = crate::roots::visit_snapshot_receipts(&tx, DatasetId(2), &mut |root| {
        emitted.push(root.receipt.content_hash);
        Ok(())
    });
    assert!(
        matches!(result, Err(::model::Error::Corruption(message)) if message == "dirty block points to missing inode")
    );
    assert_eq!(emitted.len(), 2);
    assert_ne!(emitted[0], emitted[1]);
}

#[test]
fn directory_symlinks_export_identity_and_recovery_backlog_validation() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(dir.path().join("identity.img"), 64 << 20).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let metadata = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap()).unwrap(),
    );
    let blob = Arc::new(blob::TestBlob::new(store.clone()));
    let database = || kv::Database::raw(store.clone(), b"identity-test").unwrap();
    let fs = Fs::initialize_with_commit(
        database(),
        DatasetId(2),
        metadata.clone(),
        blob.clone(),
        |tx| {
            let mut table = tx.open_table(crate::format::SYSTEM)?;
            table.insert("export_hi", 11)?;
            table.insert("export_lo", 22)?;
            Ok(())
        },
    )
    .unwrap();

    // 1. Native export identity is cached once and validates dataset ID without extra I/O.
    let mut expected = [0; 16];
    expected[..8].copy_from_slice(&11u64.to_be_bytes());
    expected[8..].copy_from_slice(&22u64.to_be_bytes());
    let writes = store.telemetry().writes;
    let generation = store.generation().unwrap();
    assert_eq!(
        crate::read_export_identity(&database(), DatasetId(2)).unwrap(),
        expected
    );
    assert!(matches!(
        crate::read_export_identity(&database(), DatasetId(3)),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert_eq!(store.telemetry().writes, writes);
    assert_eq!(store.generation().unwrap(), generation);
    let reopened =
        Fs::open_database(database(), DatasetId(2), metadata.clone(), blob.clone()).unwrap();
    for instance in [&fs, &reopened] {
        let reads = store.telemetry().reads;
        let writes = store.telemetry().writes;
        let generation = store.generation().unwrap();
        for _ in 0..64 {
            assert_eq!(instance.export_id().unwrap(), expected);
        }
        assert_eq!(store.telemetry().reads, reads);
        assert_eq!(store.telemetry().writes, writes);
        assert_eq!(store.generation().unwrap(), generation);
        assert_eq!(store.activity().read_views, 0);
    }
    drop(reopened);

    // 2. Symlinks, exclusive creation, paginated readdir cookies, path escape, monotonic op IDs.
    let sym = fs
        .create_node(
            1,
            "sym",
            Kind::Symlink,
            &SetAttributes {
                symlink_target: Some("../target".into()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(fs.readlink(sym).unwrap(), "../target");
    let exclusive = fs
        .create_node(
            1,
            "exclusive",
            Kind::File,
            &Default::default(),
            Some([7; 8]),
        )
        .unwrap();
    assert_eq!(
        fs.create_node(
            1,
            "exclusive",
            Kind::File,
            &Default::default(),
            Some([7; 8])
        )
        .unwrap(),
        exclusive
    );
    assert!(
        fs.create_node(
            1,
            "exclusive",
            Kind::File,
            &Default::default(),
            Some([8; 8])
        )
        .is_err()
    );
    assert!(
        fs.create_node(1, "../escape", Kind::File, &Default::default(), None)
            .is_err()
    );
    for i in 0..35 {
        fs.create_node(
            1,
            &format!("entry-{i:02}"),
            Kind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    }
    let mut cursor = 0;
    let mut ids = Vec::new();
    loop {
        let page = fs.readdir(1, cursor, 11).unwrap();
        assert!(page.entries.len() <= 11);
        for entry in page.entries {
            assert!(entry.cookie > cursor);
            cursor = entry.cookie;
            ids.push(entry.inode);
        }
        if page.eof {
            break;
        }
    }
    assert_eq!(ids.len(), 37);
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 37);
    let op_a = fs.allocator.allocate_operation(DatasetId(2)).unwrap();
    let op_b = fs.allocator.allocate_operation(DatasetId(2)).unwrap();
    assert!(op_b > op_a);

    // 3. Full recovery backlog rejects new work before blob preparation or stage creation.
    let node_count_before = fs
        .database
        .begin_read()
        .unwrap()
        .open_table(crate::format::NODES)
        .unwrap()
        .len()
        .unwrap();
    let operations: Vec<u128> = (1..=4096).collect();
    for chunk in operations.chunks(128) {
        let tx = fs.database.begin_write().unwrap();
        {
            let mut pending = tx.open_table(crate::format::PREPARING).unwrap();
            for &operation in chunk {
                pending
                    .insert(
                        crate::format::operation_key(DatasetId(2), ::model::OperationId(operation))
                            .as_slice(),
                        crate::format::block_key(1, operation as u64).as_slice(),
                    )
                    .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    assert!(matches!(
        fs.prepare_block(1, 0, b"must not prepare"),
        Err(Error::Resource)
    ));
    assert!(matches!(
        fs.replace_object(
            1,
            "blocked",
            &mut std::io::Cursor::new(b"must not publish"),
            EntryCondition::Any,
            &[]
        ),
        Err(Error::Resource)
    ));
    let read_tx = fs.database.begin_read().unwrap();
    assert_eq!(
        read_tx
            .open_table(crate::format::STAGES)
            .unwrap()
            .len()
            .unwrap(),
        0
    );
    assert_eq!(
        read_tx
            .open_table(crate::format::NODES)
            .unwrap()
            .len()
            .unwrap(),
        node_count_before
    );
    drop(read_tx);
    drop(fs);

    // 4. Reopen rejects missing or malformed export identity values fail-closed.
    for name in ["export_hi", "export_lo"] {
        let db = database();
        let tx = db.begin_write().unwrap();
        let old = tx
            .open_table(crate::format::SYSTEM)
            .unwrap()
            .remove(name)
            .unwrap()
            .unwrap()
            .value();
        tx.commit().unwrap();
        let generation = store.generation().unwrap();
        assert!(matches!(
            crate::read_export_identity(&database(), DatasetId(2)),
            Err(Error::Storage(::model::Error::Corruption(_)))
        ));
        assert!(matches!(
            Fs::open_database(database(), DatasetId(2), metadata.clone(), blob.clone()),
            Err(Error::Storage(::model::Error::Corruption(_)))
        ));
        assert_eq!(store.generation().unwrap(), generation);
        let tx = db.begin_write().unwrap();
        tx.open_table(crate::format::SYSTEM)
            .unwrap()
            .insert(name, old)
            .unwrap();
        tx.commit().unwrap();
    }
    let mut export_cursor = store.export(None).unwrap();
    let key = loop {
        let row = export_cursor.next_row().unwrap().unwrap();
        if row.key().ends_with(b"export_hi") {
            break row.key().to_vec();
        }
    };
    drop(export_cursor);
    store.transaction(|tx| tx.put(&key, &[0; 7])).unwrap();
    let generation = store.generation().unwrap();
    assert!(matches!(
        Fs::open_database(database(), DatasetId(2), metadata, blob),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert_eq!(store.generation().unwrap(), generation);
}

mod approval;
mod projection;
mod properties_trees;
mod retirement;
