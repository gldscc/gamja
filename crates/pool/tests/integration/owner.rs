use contracts::{StateCondition, StateMutation};
use filesystem::model::{Kind, SetAttributes};
use model::{ChunkId, DatasetId, ObjectCondition};
use pool::{Pool, SYSTEM_DATASET};
use std::{io::Cursor, path::PathBuf, time::Duration};

#[test]
fn one_raw_image_owns_objects_inode_blocks_and_protocol_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("volume.img");
    {
        let pool = Pool::create_image(&path, 32 << 20, volume::Limits::default()).unwrap();
        let objects = pool.user_objects();
        let body = vec![b'a'; 200_000];
        let object = objects
            .put_object(
                DatasetId(1),
                "object",
                &mut Cursor::new(&body),
                ObjectCondition::Missing,
                b"attributes",
            )
            .unwrap();
        assert_eq!(object.application_metadata, b"attributes");
        let mut range = Vec::new();
        objects.get_range(&object, 65530, 40, &mut range).unwrap();
        assert_eq!(range, body[65530..65570]);
        assert!(objects.head_object(SYSTEM_DATASET, "private").is_err());
        let fs = pool.filesystem(DatasetId(2), true).unwrap();
        let inode = fs
            .create_node(1, "file", Kind::File, &Default::default(), None)
            .unwrap();
        fs.write(inode, 65530, b"abcdefghijklmnop").unwrap();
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
        let records = pool.protocol_records("nfs").unwrap();
        records.save("owner", b"old").unwrap();
        records
            .apply(&[
                StateMutation {
                    key: "owner".into(),
                    condition: StateCondition::Revision(ChunkId::from_bytes(b"old")),
                    value: Some(b"new".to_vec()),
                },
                StateMutation {
                    key: "marker".into(),
                    condition: StateCondition::Missing,
                    value: Some(b"ready".to_vec()),
                },
            ])
            .unwrap();
        assert!(
            records
                .apply(&[
                    StateMutation {
                        key: "owner".into(),
                        condition: StateCondition::Revision(ChunkId::from_bytes(b"old")),
                        value: Some(b"wrong".to_vec())
                    },
                    StateMutation {
                        key: "marker".into(),
                        condition: StateCondition::Any,
                        value: None
                    }
                ])
                .is_err()
        );
        assert_eq!(
            records.load("marker").unwrap().as_deref(),
            Some(b"ready".as_slice())
        );
        records.save("snapshot", &vec![7; 80_000]).unwrap();
        let mut entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        assert_eq!(
            entries,
            vec![
                std::ffi::OsString::from("volume.img"),
                std::ffi::OsString::from("volume.img.store-approval"),
            ],
            "native user/protocol state must not create separate OS files beyond the image and approval anchor"
        );
    }
    let pool = Pool::open(&[path], volume::Limits::default()).unwrap();
    let fs = pool.filesystem(DatasetId(2), false).unwrap();
    let inode = fs.lookup(1, "file").unwrap();
    let mut bytes = [9; 30];
    fs.read(inode, 65530, &mut bytes).unwrap();
    assert_eq!(&bytes[..3], b"abc");
    assert!(bytes[3..].iter().all(|v| *v == 0));
    let records = pool.protocol_records("nfs").unwrap();
    assert_eq!(
        records.load("owner").unwrap().as_deref(),
        Some(b"new".as_slice())
    );
    assert_eq!(records.load("snapshot").unwrap().unwrap(), vec![7; 80_000]);
}

#[test]
fn drained_local_expansion_retains_identity_without_rehashing_existing_objects() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.img");
    let second = dir.path().join("second.img");
    let id;
    {
        let pool = Pool::create_image(&first, 16 << 20, volume::Limits::default()).unwrap();
        id = pool.id();
        let objects = pool.user_objects();
        objects
            .put_object(
                DatasetId(1),
                "before",
                &mut Cursor::new(b"payload"),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let snapshot = pool.raw_store().snapshot().unwrap();
        assert!(pool.drain(Duration::from_millis(1)).is_err());
        assert!(objects.head_object(DatasetId(1), "before").is_err());
        drop(snapshot);
        pool.drain(Duration::from_secs(2)).unwrap();
        let added = pool.join_image(&second, 16 << 20).unwrap();
        assert_eq!(added, 1);
        assert_eq!(pool.id(), id);
    }
    let pool = Pool::open(&[second.clone(), first.clone()], volume::Limits::default()).unwrap();
    assert_eq!(pool.id(), id);
    let objects = pool.user_objects();
    let object = objects.head_object(DatasetId(1), "before").unwrap();
    let mut bytes = Vec::new();
    objects
        .get_range(&object, 0, object.size, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"payload");
    drop(objects);
    pool.drain(Duration::from_secs(2)).unwrap();
    pool.grow_image(1, 192 * 1024 * 1024).unwrap();
    drop(pool);
    let paths: Vec<PathBuf> = vec![first, second];
    let pool = Pool::open(&paths, volume::Limits::default()).unwrap();
    assert_eq!(pool.stats().unwrap().devices[1].capacity, 192 * 1024 * 1024);

    // Filesystem bootstrap catalogue commit is atomic and existing dataset cannot be reset.
    let dataset = DatasetId(3);
    let mut namespace = b"filesystem/".to_vec();
    namespace.extend(dataset.0.to_be_bytes());
    let mut catalogue = b"\x80pool/filesystem/".to_vec();
    catalogue.extend(dataset.0.to_be_bytes());
    let database = kv::Database::raw(pool.raw_store(), &namespace).unwrap();
    let result = pool::Files::initialize_with_commit(
        database,
        dataset,
        pool.metadata(),
        pool.blob(),
        |tx| {
            tx.with_native(|raw| raw.put(&catalogue, b"v1"))?;
            Err(filesystem::model::Error::Resource)
        },
    );
    assert!(matches!(result, Err(filesystem::model::Error::Resource)));
    assert!(pool.raw_store().get(&catalogue).unwrap().is_none());
    assert!(matches!(
        pool.filesystem(dataset, false),
        Err(model::Error::NotFound)
    ));
    let files = pool.filesystem(dataset, true).unwrap();
    let inode = files
        .create_node(files.root(), "kept", Kind::File, &Default::default(), None)
        .unwrap();
    files.write(inode, 0, b"do not reset").unwrap();
    let export = files.export_id().unwrap();
    let database = kv::Database::raw(pool.raw_store(), &namespace).unwrap();
    assert!(matches!(
        pool::Files::initialize(database, dataset, pool.metadata(), pool.blob()),
        Err(filesystem::model::Error::Exists)
    ));
    assert_eq!(files.export_id().unwrap(), export);
    assert_eq!(files.lookup(files.root(), "kept").unwrap(), inode);
    let mut readback = [0; 12];
    assert_eq!(files.read(inode, 0, &mut readback).unwrap(), 12);
    assert_eq!(&readback, b"do not reset");
}
