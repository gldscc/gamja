use super::*;
use crate::format::{NODES, RETIRED_TREES, TREE_OWNERS, TREE_STAGES};
use crate::trees::ABORTED;
use contracts::FileProperty;
use contracts::files::{EntryCondition, FileAttributes, FileKind, PropertyChange};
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
fn tree_owners_len(fs: &Fs) -> u64 {
    fs.database
        .begin_read()
        .unwrap()
        .open_table(TREE_OWNERS)
        .unwrap()
        .len()
        .unwrap()
}
fn tree_stages_len(fs: &Fs) -> u64 {
    fs.database
        .begin_read()
        .unwrap()
        .open_table(TREE_STAGES)
        .unwrap()
        .len()
        .unwrap()
}
fn tree_owners_for(fs: &Fs, root: u64) -> Vec<u64> {
    let tx = fs.database.begin_read().unwrap();
    let table = tx.open_table(TREE_OWNERS).unwrap();
    table
        .iter()
        .unwrap()
        .map(|row| row.unwrap())
        .filter_map(|(inode, owner)| (owner.value() == root).then_some(inode.value()))
        .collect()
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
        .patch_file_properties(
            1,
            "doc.txt",
            vc(&a0),
            &[PropertyChange {
                set: true,
                property: p.clone(),
            }],
        )
        .unwrap();
    assert!(a1.change > a0.change && fs.file_properties(file).unwrap() == vec![p]);
    assert!(matches!(
        fs.patch_file_properties(
            1,
            "doc.txt",
            vc(&a0),
            &[PropertyChange {
                set: false,
                property: prop("urn:example", "tag", ""),
            }]
        ),
        Err(Error::Conflict)
    ));
    fs.patch_file_properties(
        1,
        "doc.txt",
        vc(&a1),
        &[PropertyChange {
            set: false,
            property: prop("urn:example", "tag", ""),
        }],
    )
    .unwrap();
    assert!(fs.file_properties(file).unwrap().is_empty());

    let folder = fs
        .create_node(1, "folder", FileKind::Directory, &Default::default(), None)
        .unwrap();
    let fa = fs.getattr(folder).unwrap();
    let cp = prop("urn:example", "owner", "team");
    let fa1 = fs
        .patch_file_properties(
            1,
            "folder",
            vc(&fa),
            &[PropertyChange {
                set: true,
                property: cp.clone(),
            }],
        )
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

#[test]
fn published_tree_copy_removes_tree_owners_and_retires_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    fs.resume_reclamation();

    let source = fs
        .create_node(1, "src", FileKind::Directory, &Default::default(), None)
        .unwrap();
    // Create > OWNER_CLEANUP_BATCH (64) directories so clear_tree_owners_in paginates across batches.
    for i in 0..70 {
        let sub = fs
            .create_node(
                source,
                &format!("dir-{i:02}"),
                FileKind::Directory,
                &Default::default(),
                None,
            )
            .unwrap();
        if i == 0 || i == 69 {
            fs.replace_object_properties(
                sub,
                "leaf.txt",
                &mut &b"payload"[..],
                EntryCondition::Missing,
                &[],
                &[],
            )
            .unwrap();
        }
    }

    // Stage a separate concurrent tree copy to ensure publication only removes its own owner rows.
    let other_source = fs
        .create_node(
            1,
            "other_src",
            FileKind::Directory,
            &Default::default(),
            None,
        )
        .unwrap();
    fs.create_node(
        other_source,
        "other_sub",
        FileKind::Directory,
        &Default::default(),
        None,
    )
    .unwrap();
    let other_sa = fs.getattr(other_source).unwrap();
    let other_staged_root = fs
        .stage_and_populate_for_test(&TreeEdit {
            source: TreeEntry {
                parent: 1,
                name: "other_src",
                condition: vc(&other_sa),
            },
            target: TreeEntry {
                parent: 1,
                name: "other_dst",
                condition: EntryCondition::Missing,
            },
            epoch: fs.live_epoch().unwrap(),
            recursive: true,
        })
        .unwrap();
    assert_eq!(tree_owners_for(&fs, other_staged_root).len(), 2);

    let sa = fs.getattr(source).unwrap();
    let copied = fs
        .copy_tree(
            TreeEdit {
                source: TreeEntry {
                    parent: 1,
                    name: "src",
                    condition: vc(&sa),
                },
                target: TreeEntry {
                    parent: 1,
                    name: "dst",
                    condition: EntryCondition::Missing,
                },
                epoch: fs.live_epoch().unwrap(),
                recursive: true,
            },
            &AtomicBool::new(false),
        )
        .unwrap();

    // Published tree has no stage row and no remaining TREE_OWNERS rows.
    assert!(tree_owners_for(&fs, copied.inode).is_empty());
    assert!(
        fs.database
            .begin_read()
            .unwrap()
            .open_table(TREE_STAGES)
            .unwrap()
            .get(copied.inode)
            .unwrap()
            .is_none()
    );
    // Unrelated staged tree's ownership and stage rows are preserved.
    assert_eq!(tree_owners_for(&fs, other_staged_root).len(), 2);
    assert_eq!(tree_stages_len(&fs), 1);

    // Published directories and files are visible and readable, and unlink/rmdir works cleanly.
    let d0 = fs.lookup(copied.inode, "dir-00").unwrap();
    let f0 = fs.lookup(d0, "leaf.txt").unwrap();
    let mut buf = [0u8; 7];
    assert_eq!(fs.read(f0, 0, &mut buf).unwrap(), 7);
    assert_eq!(&buf, b"payload");
    fs.remove(d0, "leaf.txt").unwrap();
    fs.remove(copied.inode, "dir-00").unwrap();
    assert!(matches!(fs.getattr(d0), Err(Error::Stale)));

    // Retiring the rest of the published tree via replacement reclaims everything cleanly.
    let (sa, ta) = (
        fs.getattr(source).unwrap(),
        fs.getattr(copied.inode).unwrap(),
    );
    fs.rename_tree_condition(TreeEdit {
        source: TreeEntry {
            parent: 1,
            name: "src",
            condition: vc(&sa),
        },
        target: TreeEntry {
            parent: 1,
            name: "dst",
            condition: vc(&ta),
        },
        epoch: fs.live_epoch().unwrap(),
        recursive: true,
    })
    .unwrap();
    for _ in 0..128 {
        if retired_len(&fs) == 0 {
            break;
        }
        fs.reap_trees(32).unwrap();
    }
    assert_eq!(retired_len(&fs), 0);
    assert!(matches!(fs.getattr(copied.inode), Err(Error::Stale)));
    // Concurrent staged tree is still untouched.
    assert_eq!(tree_owners_for(&fs, other_staged_root).len(), 2);
    assert_eq!(tree_stages_len(&fs), 1);
}

#[test]
fn interrupted_tree_copy_stays_hidden_and_reclaims_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    fs.resume_reclamation();

    let source = fs
        .create_node(1, "src", FileKind::Directory, &Default::default(), None)
        .unwrap();
    let sub = fs
        .create_node(
            source,
            "sub",
            FileKind::Directory,
            &Default::default(),
            None,
        )
        .unwrap();
    let deep = fs
        .create_node(sub, "deep", FileKind::Directory, &Default::default(), None)
        .unwrap();
    fs.replace_object_properties(
        deep,
        "data.bin",
        &mut &b"staged-bytes"[..],
        EntryCondition::Missing,
        &[],
        &[],
    )
    .unwrap();

    let sa = fs.getattr(source).unwrap();
    let staged_root = fs
        .stage_and_populate_for_test(&TreeEdit {
            source: TreeEntry {
                parent: 1,
                name: "src",
                condition: vc(&sa),
            },
            target: TreeEntry {
                parent: 1,
                name: "dst",
                condition: EntryCondition::Missing,
            },
            epoch: fs.live_epoch().unwrap(),
            recursive: true,
        })
        .unwrap();

    // While staged (before crash/restart): owner rows and stage row exist, nodes are hidden.
    let staged_dirs = tree_owners_for(&fs, staged_root);
    assert_eq!(staged_dirs.len(), 3);
    assert_eq!(tree_stages_len(&fs), 1);
    for &inode in &staged_dirs {
        assert!(matches!(fs.getattr(inode), Err(Error::Stale)));
    }
    assert!(fs.lookup(1, "dst").is_err());

    // Simulate process restart before commit_staged_tree.
    drop(fs);
    let fs = reopen(dir.path());

    // Immediately after restart (before reclamation resumes): stage is ABORTED, retired, and still hidden.
    let stage_val = fs
        .database
        .begin_read()
        .unwrap()
        .open_table(TREE_STAGES)
        .unwrap()
        .get(staged_root)
        .unwrap()
        .unwrap()
        .value();
    assert_ne!(stage_val & ABORTED, 0);
    assert_eq!(stage_val & !ABORTED, 3);
    assert_eq!(retired_len(&fs), 1);
    assert_eq!(tree_owners_for(&fs, staged_root).len(), 3);
    for &inode in &staged_dirs {
        assert!(matches!(fs.getattr(inode), Err(Error::Stale)));
    }

    // Resume reclamation and reap the aborted staged tree completely.
    fs.resume_reclamation();
    for _ in 0..8 {
        fs.reap_trees(32).unwrap();
    }
    assert_eq!(retired_len(&fs), 0);
    assert_eq!(tree_stages_len(&fs), 0);
    assert_eq!(tree_owners_len(&fs), 0);
    let tx = fs.database.begin_read().unwrap();
    let nodes = tx.open_table(NODES).unwrap();
    for &inode in &staged_dirs {
        assert!(nodes.get(inode).unwrap().is_none());
    }
    drop(tx);

    // Original source tree remains intact.
    let src_sub = fs.lookup(source, "sub").unwrap();
    let src_deep = fs.lookup(src_sub, "deep").unwrap();
    let src_file = fs.lookup(src_deep, "data.bin").unwrap();
    let mut buf = [0u8; 12];
    assert_eq!(fs.read(src_file, 0, &mut buf).unwrap(), 12);
    assert_eq!(&buf, b"staged-bytes");
}
