use super::*;
use contracts::FileProperty;
fn condition(a: &Attributes) -> EntryCondition {
    EntryCondition::Version {
        inode: a.inode,
        generation: a.generation,
        change: a.change,
    }
}
fn mkdir(fs: &Fs, parent: u64, name: &str) -> u64 {
    fs.create_node(parent, name, Kind::Directory, &Default::default(), None)
        .unwrap()
}
fn put(fs: &Fs, parent: u64, name: &str, bytes: &[u8]) -> Attributes {
    fs.replace_object(parent, name, &mut &bytes[..], EntryCondition::Missing, &[])
        .unwrap()
        .0
}
#[test]
fn properties_follow_inode_rename_put_copy_and_reclamation() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let a = put(&fs, 1, "a", b"data");
    let prop = FileProperty {
        namespace: "urn:test".into(),
        name: "color".into(),
        value: b"<color xmlns=\"urn:test\">blue</color>".to_vec(),
    };
    let a = fs
        .patch_file_properties(1, "a", condition(&a), &[(true, prop.clone())])
        .unwrap();
    assert_eq!(fs.file_properties(a.inode).unwrap(), vec![prop.clone()]);
    assert!(
        fs.patch_file_properties(1, "a", EntryCondition::Missing, &[(false, prop.clone())])
            .is_err()
    );
    fs.rename(1, "a", 1, "renamed").unwrap();
    let before = fs.getattr(a.inode).unwrap();
    let new = fs
        .replace_object(1, "renamed", &mut &b"changed"[..], condition(&before), &[])
        .unwrap()
        .0;
    assert_eq!(fs.file_properties(new.inode).unwrap(), vec![prop.clone()]);
    let b = fs
        .replace_object_properties(
            1,
            "b",
            &mut &b"copied"[..],
            EntryCondition::Missing,
            &[],
            std::slice::from_ref(&prop),
        )
        .unwrap()
        .0;
    assert_eq!(fs.file_properties(b.inode).unwrap(), vec![prop]);
    fs.remove_object(1, "b", condition(&b)).unwrap();
    assert!(fs.file_properties(b.inode).is_err());
}
#[test]
fn collection_copy_and_move_replace_nonempty_targets_atomically_and_preserve_open_data() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let source = mkdir(&fs, 1, "source");
    let nested = mkdir(&fs, source, "nested");
    put(&fs, nested, "new", b"new tree");
    let old = mkdir(&fs, 1, "target");
    let prior = put(&fs, old, "old", b"old tree");
    fs.open_inode(prior.inode).unwrap();
    let sa = fs.getattr(source).unwrap();
    let ta = fs.getattr(old).unwrap();
    let epoch = fs.live_epoch().unwrap();
    let a = fs
        .copy_tree(
            edit(&sa, &ta, epoch),
            &std::sync::atomic::AtomicBool::new(false),
        )
        .unwrap();
    assert_ne!(a.inode, old);
    assert!(fs.lookup(a.inode, "old").is_err());
    let child = fs.lookup(a.inode, "nested").unwrap();
    assert!(fs.lookup(child, "new").is_ok());
    assert!(fs.lookup(source, "nested").is_ok());
    for _ in 0..16 {
        fs.reap_orphans(None, 32).unwrap();
    }
    let mut buf = [0; 8];
    assert_eq!(fs.read(prior.inode, 0, &mut buf).unwrap(), 8);
    assert_eq!(&buf, b"old tree");
    fs.close_inode(prior.inode).unwrap();
    assert!(fs.getattr(prior.inode).is_err());
    let target = fs.getattr(a.inode).unwrap();
    let source_a = fs.getattr(source).unwrap();
    fs.rename_tree_condition(edit(&source_a, &target, fs.live_epoch().unwrap()))
        .unwrap();
    assert_eq!(fs.lookup(1, "target").unwrap(), source);
    assert!(fs.lookup(1, "source").is_err());
}
#[test]
fn cancelled_or_stale_collection_copy_keeps_original_target_and_queues_private_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let source = mkdir(&fs, 1, "source");
    put(&fs, source, "new", b"new");
    let target = mkdir(&fs, 1, "target");
    put(&fs, target, "old", b"old");
    let sa = fs.getattr(source).unwrap();
    let ta = fs.getattr(target).unwrap();
    let epoch = fs.live_epoch().unwrap();
    assert!(
        fs.copy_tree(
            edit(&sa, &ta, epoch),
            &std::sync::atomic::AtomicBool::new(true)
        )
        .is_err()
    );
    assert_eq!(fs.lookup(1, "target").unwrap(), target);
    assert!(fs.lookup(target, "old").is_ok());
    assert!(
        fs.copy_tree(
            edit(&sa, &ta, epoch.saturating_sub(1)),
            &std::sync::atomic::AtomicBool::new(false)
        )
        .is_err()
    );
    for _ in 0..16 {
        fs.reap_orphans(None, 32).unwrap();
    }
    assert!(fs.lookup(target, "old").is_ok());
}

fn edit(source: &Attributes, target: &Attributes, epoch: u64) -> TreeEdit<'static> {
    TreeEdit {
        source: TreeEntry {
            parent: 1,
            name: "source",
            condition: condition(source),
        },
        target: TreeEntry {
            parent: 1,
            name: "target",
            condition: condition(target),
        },
        epoch,
        recursive: true,
    }
}
