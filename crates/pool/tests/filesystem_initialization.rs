use model::{DatasetId, Error};

#[test]
fn filesystem_bootstrap_catalogue_is_atomic_and_existing_data_cannot_be_reset() {
    let directory = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        directory.path().join("pool.img"),
        256 * 1024 * 1024,
        volume::Limits::default(),
    )
    .unwrap();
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
        Err(Error::NotFound)
    ));
    let files = pool.filesystem(dataset, true).unwrap();
    let inode = files
        .create_node(
            files.root(),
            "kept",
            filesystem::model::Kind::File,
            &Default::default(),
            None,
        )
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
    let mut bytes = [0; 12];
    assert_eq!(files.read(inode, 0, &mut bytes).unwrap(), 12);
    assert_eq!(&bytes, b"do not reset");
}
