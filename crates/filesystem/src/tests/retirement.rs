use super::*;
use crate::format::RETIRED_TREES;
use std::{sync::mpsc, thread, time::Duration};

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
    let files = Arc::new(reopen(directory.path()));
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

    // Once RETIRED_TREES is empty, reap_trees exits via a read view without waiting on writers.
    let writer = files.database.begin_write().unwrap();
    let (send, receive) = mpsc::channel();
    let worker = {
        let files = files.clone();
        thread::spawn(move || send.send(files.reap_trees(32)).unwrap())
    };
    let result = receive.recv_timeout(Duration::from_secs(1));
    drop(writer);
    worker.join().unwrap();
    result.unwrap().unwrap();
}
