use super::*;
use crate::format::RETIRED_TREES;
use std::{sync::mpsc, thread, time::Duration};

#[test]
fn empty_retirement_does_not_wait_for_a_reference_writer_or_hide_namespace_poison() {
    let directory = tempfile::tempdir().unwrap();
    let files = Arc::new(setup(directory.path()));
    let writer = files.database.begin_write().unwrap();
    let (send, receive) = mpsc::channel();
    let worker = {
        let files = files.clone();
        thread::spawn(move || send.send(files.reap_trees(32)).unwrap())
    };
    let result = receive.recv_timeout(Duration::from_secs(1));
    // Release before joining even when the old implementation blocks on its second writer.
    drop(writer);
    worker.join().unwrap();
    result.unwrap().unwrap();
    let worker = {
        let files = files.clone();
        thread::spawn(move || {
            let _guard = files.namespace.lock().unwrap();
            panic!("poison namespace for error propagation");
        })
    };
    assert!(worker.join().is_err());
    assert!(matches!(files.reap_trees(32), Err(Error::Resource)));
}

#[test]
fn native_empty_retirement_does_not_enter_writer_admission_or_publish_a_root() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(
                directory.path().join("volume.img"),
                64 * 1024 * 1024,
            )
            .unwrap(),
            volume::Limits {
                max_write_waiters: 0,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let files = Arc::new(
        FileSystem::initialize(
            kv::Database::raw(store.clone(), b"retirement-test").unwrap(),
            DatasetId(2),
            Arc::new(
                MetadataStore::create(directory.path().join("metadata"), 1024 * 1024).unwrap(),
            ),
            Arc::new(BlobStore::create(directory.path().join("blob")).unwrap()),
        )
        .unwrap(),
    );
    let generation = store.generation().unwrap();
    let writes = store.telemetry().writes;
    let writer = store.begin_write().unwrap();
    let (send, receive) = mpsc::channel();
    let worker = {
        let files = files.clone();
        thread::spawn(move || send.send(files.reap_trees(32)).unwrap())
    };
    // Snapshot acquisition still needs the Group mutex. It must not fail writer admission.
    let initial = receive.recv_timeout(Duration::from_millis(50));
    let activity = store.activity();
    drop(writer);
    worker.join().unwrap();
    assert!(matches!(initial, Err(mpsc::RecvTimeoutError::Timeout)));
    assert_eq!(activity.transactions, 1);
    assert_eq!(activity.write_waiters, 0);
    receive
        .recv_timeout(Duration::from_secs(1))
        .unwrap()
        .unwrap();
    assert_eq!(store.generation().unwrap(), generation);
    assert_eq!(store.telemetry().writes, writes);
    assert_eq!(store.activity().transactions, 0);
    assert_eq!(store.activity().write_waiters, 0);
    store.drain(Duration::from_secs(1)).unwrap();
    assert!(matches!(
        files.reap_trees(32),
        Err(Error::Storage(::model::Error::ResourceExhausted(_)))
    ));
}

#[test]
fn nonempty_retirement_survives_reopen_and_keeps_the_replacement_tree() {
    let directory = tempfile::tempdir().unwrap();
    let files = setup(directory.path());
    let source = files
        .create_node(1, "source", Kind::Directory, &Default::default(), None)
        .unwrap();
    let target = files
        .create_node(1, "target", Kind::Directory, &Default::default(), None)
        .unwrap();
    let child = files
        .create_node(target, "retired", Kind::File, &Default::default(), None)
        .unwrap();
    files.write(child, 0, b"old").unwrap();
    let condition = |attributes: Attributes| EntryCondition::Version {
        inode: attributes.inode,
        generation: attributes.generation,
        change: attributes.change,
    };
    files
        .rename_tree_condition(TreeEdit {
            source: TreeEntry {
                parent: 1,
                name: "source",
                condition: condition(files.getattr(source).unwrap()),
            },
            target: TreeEntry {
                parent: 1,
                name: "target",
                condition: condition(files.getattr(target).unwrap()),
            },
            epoch: files.live_epoch().unwrap(),
            recursive: true,
        })
        .unwrap();
    assert_eq!(
        files
            .database
            .begin_read()
            .unwrap()
            .open_table(RETIRED_TREES)
            .unwrap()
            .len()
            .unwrap(),
        1
    );
    drop(files);
    let files = FileSystem::open(
        directory.path().join("filesystem"),
        DatasetId(2),
        Arc::new(MetadataStore::open(directory.path().join("metadata"), 1024 * 1024).unwrap()),
        Arc::new(BlobStore::open(directory.path().join("blob")).unwrap()),
        1024 * 1024,
    )
    .unwrap();
    files.resume_reclamation();
    files.reap_trees(32).unwrap();
    assert_eq!(files.lookup(1, "target").unwrap(), source);
    assert!(matches!(files.getattr(target), Err(Error::Stale)));
    assert!(matches!(files.getattr(child), Err(Error::Stale)));
    assert_eq!(
        files
            .database
            .begin_read()
            .unwrap()
            .open_table(RETIRED_TREES)
            .unwrap()
            .len()
            .unwrap(),
        0
    );
}
