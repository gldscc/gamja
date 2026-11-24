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
fn full_recovery_backlog_rejects_new_work_before_blob_preparation() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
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
    let tx = fs.database.begin_read().unwrap();
    assert_eq!(
        tx.open_table(crate::format::STAGES).unwrap().len().unwrap(),
        0
    );
    assert_eq!(
        tx.open_table(crate::format::NODES).unwrap().len().unwrap(),
        1
    );
    assert_eq!(
        tx.open_table(crate::format::PREPARING)
            .unwrap()
            .len()
            .unwrap(),
        4096
    );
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
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let directory = fs
        .create_node(1, "dir", Kind::Directory, &Default::default(), None)
        .unwrap();
    let inode = fs
        .create_node(1, "file", Kind::File, &Default::default(), None)
        .unwrap();
    fs.write(inode, 0, b"payload").unwrap();
    fs.rename(1, "file", directory, "renamed").unwrap();
    assert_eq!(fs.lookup(directory, "renamed").unwrap(), inode);
    assert!(fs.lookup(1, "file").is_err());
    fs.link(inode, 1, "linked").unwrap();
    assert_eq!(fs.getattr(inode).unwrap().nlink, 2);
    fs.open_inode(inode).unwrap();
    fs.remove(directory, "renamed").unwrap();
    fs.remove(1, "linked").unwrap();
    assert_eq!(fs.getattr(inode).unwrap().nlink, 0);
    let mut bytes = [0; 7];
    assert_eq!(fs.read(inode, 0, &mut bytes).unwrap(), 7);
    assert_eq!(&bytes, b"payload");
    fs.close_inode(inode).unwrap();
    assert!(matches!(fs.getattr(inode), Err(Error::Stale)));
    assert!(fs.rename(1, "dir", directory, "cycle").is_err());
}

#[test]
fn directory_pages_symlinks_and_exclusive_creation() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let attrs = SetAttributes {
        symlink_target: Some("../target".into()),
        ..Default::default()
    };
    let sym = fs
        .create_node(1, "sym", Kind::Symlink, &attrs, None)
        .unwrap();
    assert_eq!(fs.readlink(sym).unwrap(), "../target");
    let inode = fs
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
        inode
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
    let first = fs.readdir(1, 0, 1).unwrap();
    assert_eq!(first.entries.len(), 1);
    assert!(!first.eof);
    let second = fs.readdir(1, first.entries[0].cookie, 1).unwrap();
    assert_eq!(second.entries.len(), 1);
    assert!(second.eof);
    assert_ne!(first.entries[0].inode, second.entries[0].inode);
    assert!(
        fs.create_node(1, "../escape", Kind::File, &Default::default(), None)
            .is_err()
    );
    let a = fs.allocator.allocate_operation(DatasetId(2)).unwrap();
    let b = fs.allocator.allocate_operation(DatasetId(2)).unwrap();
    assert!(b > a);
}

#[test]
fn native_export_identity_is_loaded_once_and_reopen_rejects_missing_or_malformed_values() {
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
            // The cache must reflect the actual initialization transaction, not its random seed.
            let mut table = tx.open_table(crate::format::SYSTEM)?;
            table.insert("export_hi", 11)?;
            table.insert("export_lo", 22)?;
            Ok(())
        },
    )
    .unwrap();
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
    for fs in [
        fs,
        Fs::open_database(database(), DatasetId(2), metadata.clone(), blob.clone()).unwrap(),
    ] {
        let reads = store.telemetry().reads;
        let writes = store.telemetry().writes;
        let generation = store.generation().unwrap();
        for _ in 0..1024 {
            assert_eq!(fs.export_id().unwrap(), expected);
        }
        assert_eq!(store.telemetry().reads, reads);
        assert_eq!(store.telemetry().writes, writes);
        assert_eq!(store.generation().unwrap(), generation);
        assert_eq!(store.activity().read_views, 0);
    }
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
    let mut cursor = store.export(None).unwrap();
    let key = loop {
        let row = cursor.next_row().unwrap().unwrap();
        if row.key().ends_with(b"export_hi") {
            break row.key().to_vec();
        }
    };
    drop(cursor);
    store.transaction(|tx| tx.put(&key, &[0; 7])).unwrap();
    let generation = store.generation().unwrap();
    assert!(matches!(
        Fs::open_database(database(), DatasetId(2), metadata, blob),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert_eq!(store.generation().unwrap(), generation);
}

#[test]
fn receipt_scan_checks_the_owner_after_each_inode_run() {
    use crate::format::{BLOCK_BYTES, BLOCKS, block_key};

    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let inode = fs
        .create_node(1, "file", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    fs.write(inode, 0, b"first").unwrap();
    fs.write(inode, BLOCK_BYTES as u64, b"second").unwrap();

    let tx = fs.database.begin_write().unwrap();
    {
        let mut blocks = tx.open_table(BLOCKS).unwrap();
        let receipt = blocks
            .get(block_key(inode, 0).as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        blocks
            .insert(block_key(inode + 1, 0).as_slice(), receipt.as_slice())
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

mod approval;
mod properties_trees;
mod retirement;
