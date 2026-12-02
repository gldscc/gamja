use super::*;
use crate::format::RETIRED_TREES;
use contracts::FileProperty;
use contracts::files::{EntryCondition, FileAttributes, FileKind};
use std::{
    sync::{atomic::AtomicBool, mpsc},
    thread,
    time::Duration,
};

fn prop(namespace: &str, name: &str, value: &str) -> FileProperty {
    FileProperty {
        namespace: namespace.into(),
        name: name.into(),
        value: value.into(),
    }
}
fn vc(a: &FileAttributes) -> EntryCondition {
    EntryCondition::Version {
        inode: a.inode,
        generation: a.generation,
        change: a.change,
    }
}
fn retired_len(fs: &Fs) -> u64 {
    fs.database
        .begin_read()
        .unwrap()
        .open_table(RETIRED_TREES)
        .unwrap()
        .len()
        .unwrap()
}

#[test]
fn properties_collection_tree_copy_move_cancel_and_retirement_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    fs.resume_reclamation();
    let file = fs
        .create_node(1, "doc.txt", FileKind::File, &Default::default(), None)
        .unwrap();
    let a0 = fs.getattr(file).unwrap();

    let p = prop("urn:example", "tag", "v1");
    let a1 = fs
        .patch_file_properties(1, "doc.txt", vc(&a0), &[(true, p.clone())])
        .unwrap();
    assert!(a1.change > a0.change && fs.file_properties(file).unwrap() == vec![p]);
    assert!(matches!(
        fs.patch_file_properties(
            1,
            "doc.txt",
            vc(&a0),
            &[(false, prop("urn:example", "tag", ""))]
        ),
        Err(Error::Conflict)
    ));
    fs.patch_file_properties(
        1,
        "doc.txt",
        vc(&a1),
        &[(false, prop("urn:example", "tag", ""))],
    )
    .unwrap();
    assert!(fs.file_properties(file).unwrap().is_empty());

    let folder = fs
        .create_node(1, "folder", FileKind::Directory, &Default::default(), None)
        .unwrap();
    let fa = fs.getattr(folder).unwrap();
    let cp = prop("urn:example", "owner", "team");
    let fa1 = fs
        .patch_file_properties(1, "folder", vc(&fa), &[(true, cp.clone())])
        .unwrap();
    assert!(fa1.change > fa.change && fs.file_properties(folder).unwrap() == vec![cp]);
    let old = fs
        .create_node(1, "target", FileKind::Directory, &Default::default(), None)
        .unwrap();
    let (prior, _) = fs
        .replace_object_properties(
            old,
            "old",
            &mut &b"old tree"[..],
            EntryCondition::Missing,
            &[],
            &[prop("urn:example", "k", "old")],
        )
        .unwrap();
    fs.open_inode(prior.inode).unwrap();
    let source = fs
        .create_node(1, "source", FileKind::Directory, &Default::default(), None)
        .unwrap();
    let nested = fs
        .create_node(
            source,
            "nested",
            FileKind::Directory,
            &Default::default(),
            None,
        )
        .unwrap();
    let new_prop = prop("urn:example", "k", "new");
    fs.replace_object_properties(
        nested,
        "new",
        &mut &b"new tree"[..],
        EntryCondition::Missing,
        &[],
        std::slice::from_ref(&new_prop),
    )
    .unwrap();

    let edit = |sa: &FileAttributes, ta: &FileAttributes, epoch| TreeEdit {
        source: TreeEntry {
            parent: 1,
            name: "source",
            condition: vc(sa),
        },
        target: TreeEntry {
            parent: 1,
            name: "target",
            condition: vc(ta),
        },
        epoch,
        recursive: true,
    };
    let (sa, ta, ep) = (
        fs.getattr(source).unwrap(),
        fs.getattr(old).unwrap(),
        fs.live_epoch().unwrap(),
    );
    assert!(
        fs.copy_tree(edit(&sa, &ta, ep), &AtomicBool::new(true))
            .is_err()
            && fs
                .copy_tree(
                    edit(&sa, &ta, ep.saturating_sub(1)),
                    &AtomicBool::new(false)
                )
                .is_err()
    );
    assert!(fs.lookup(old, "old").is_ok());

    let copied = fs
        .copy_tree(
            edit(&sa, &ta, fs.live_epoch().unwrap()),
            &AtomicBool::new(false),
        )
        .unwrap();
    let cn = fs.lookup(copied.inode, "nested").unwrap();
    let cf = fs.lookup(cn, "new").unwrap();
    assert!(
        copied.inode != old
            && fs.lookup(copied.inode, "old").is_err()
            && fs.file_properties(cf).unwrap() == vec![new_prop]
    );
    assert!(fs.lookup(source, "nested").is_ok());
    for _ in 0..16 {
        fs.reap_orphans(None, 32).unwrap();
    }
    let mut buf = [0; 8];
    assert_eq!(
        (fs.read(prior.inode, 0, &mut buf).unwrap(), &buf),
        (8, b"old tree")
    );
    fs.close_inode(prior.inode).unwrap();
    assert!(fs.getattr(prior.inode).is_err());
    fs.reap_trees(32).unwrap();

    // rename_tree_condition retires nonempty target across reopen and reap_trees exits via read view when empty.
    let (sa, ta) = (
        fs.getattr(source).unwrap(),
        fs.getattr(copied.inode).unwrap(),
    );
    fs.rename_tree_condition(edit(&sa, &ta, fs.live_epoch().unwrap()))
        .unwrap();
    assert_eq!(
        (fs.lookup(1, "target").unwrap(), retired_len(&fs)),
        (source, 1)
    );
    assert!(fs.lookup(1, "source").is_err());
    drop(fs);

    let fs = Arc::new(reopen(dir.path()));
    fs.resume_reclamation();
    for _ in 0..4 {
        fs.reap_trees(32).unwrap();
    }
    assert_eq!(
        (fs.lookup(1, "target").unwrap(), retired_len(&fs)),
        (source, 0)
    );
    assert!(matches!(fs.getattr(copied.inode), Err(Error::Stale)));
    assert!(matches!(fs.getattr(cn), Err(Error::Stale)));

    let writer = fs.database.begin_write().unwrap();
    let (tx, rx) = mpsc::channel();
    let f2 = fs.clone();
    let worker = thread::spawn(move || tx.send(f2.reap_trees(32)).unwrap());
    let res = rx.recv_timeout(Duration::from_secs(1));
    drop(writer);
    worker.join().unwrap();
    res.unwrap().unwrap();
}
