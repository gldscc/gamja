use super::*;
use contracts::FileProperty;
use std::sync::atomic::AtomicBool;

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

#[test]
fn properties_and_collection_tree_copy_move_cancellation_and_reclamation() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());

    // Properties follow inode rename, conditional replace_object, copy, and reclamation.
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

    // Cancelled or stale-epoch copy_tree leaves target intact and cleans up private trees.
    let source = mkdir(&fs, 1, "source");
    let nested = mkdir(&fs, source, "nested");
    put(&fs, nested, "new", b"new tree");
    let old = mkdir(&fs, 1, "target");
    let prior = put(&fs, old, "old", b"old tree");
    fs.open_inode(prior.inode).unwrap();
    let sa = fs.getattr(source).unwrap();
    let ta = fs.getattr(old).unwrap();
    let epoch = fs.live_epoch().unwrap();
    assert!(
        fs.copy_tree(edit(&sa, &ta, epoch), &AtomicBool::new(true))
            .is_err()
    );
    assert!(
        fs.copy_tree(
            edit(&sa, &ta, epoch.saturating_sub(1)),
            &AtomicBool::new(false)
        )
        .is_err()
    );
    assert_eq!(fs.lookup(1, "target").unwrap(), old);
    assert!(fs.lookup(old, "old").is_ok());

    // Valid copy_tree atomically replaces nonempty target while preserving open inode data.
    let copied = fs
        .copy_tree(
            edit(&sa, &ta, fs.live_epoch().unwrap()),
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_ne!(copied.inode, old);
    assert!(fs.lookup(copied.inode, "old").is_err());
    let child = fs.lookup(copied.inode, "nested").unwrap();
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

    // rename_tree_condition atomically replaces target with source.
    let target_a = fs.getattr(copied.inode).unwrap();
    let source_a = fs.getattr(source).unwrap();
    fs.rename_tree_condition(edit(&source_a, &target_a, fs.live_epoch().unwrap()))
        .unwrap();
    assert_eq!(fs.lookup(1, "target").unwrap(), source);
    assert!(fs.lookup(1, "source").is_err());
}

fn read_all_names(fs: &Fs, dir: u64) -> Vec<DirectoryEntry> {
    let mut all = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = fs.readdir_names(dir, after.as_deref(), 32).unwrap();
        after = page.entries.last().map(|entry| entry.name.clone());
        all.extend(page.entries);
        if page.eof {
            break;
        }
    }
    all
}

fn assert_trees_identical(fs: &Fs, src_dir: u64, dst_dir: u64) -> (usize, usize) {
    let src_attrs = fs.getattr(src_dir).unwrap();
    let dst_attrs = fs.getattr(dst_dir).unwrap();
    assert_eq!(src_attrs.kind, Kind::Directory);
    assert_eq!(dst_attrs.kind, Kind::Directory);
    assert_eq!(dst_attrs.mode & 0o777, src_attrs.mode & 0o777);
    assert_eq!(
        fs.file_properties(dst_dir).unwrap(),
        fs.file_properties(src_dir).unwrap()
    );

    let src_entries = read_all_names(fs, src_dir);
    let dst_entries = read_all_names(fs, dst_dir);
    let src_names: Vec<&str> = src_entries.iter().map(|e| e.name.as_str()).collect();
    let dst_names: Vec<&str> = dst_entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(dst_names, src_names);

    let mut dirs = 1usize;
    let mut files = 0usize;
    for (src_entry, dst_entry) in src_entries.iter().zip(dst_entries.iter()) {
        let sa = fs.getattr(src_entry.inode).unwrap();
        let da = fs.getattr(dst_entry.inode).unwrap();
        assert_eq!(da.kind, sa.kind);
        assert_eq!(da.mode & 0o777, sa.mode & 0o777);
        assert_eq!(da.size, sa.size);
        assert_eq!(
            fs.file_properties(da.inode).unwrap(),
            fs.file_properties(sa.inode).unwrap()
        );
        match sa.kind {
            Kind::Directory => {
                let (sub_dirs, sub_files) =
                    assert_trees_identical(fs, src_entry.inode, dst_entry.inode);
                dirs += sub_dirs;
                files += sub_files;
            }
            Kind::File => {
                let mut src_buf = vec![0u8; sa.size as usize];
                let mut dst_buf = vec![0u8; da.size as usize];
                let sn = fs.read(sa.inode, 0, &mut src_buf).unwrap();
                let dn = fs.read(da.inode, 0, &mut dst_buf).unwrap();
                assert_eq!(sn, src_buf.len());
                assert_eq!(dn, dst_buf.len());
                assert_eq!(dst_buf, src_buf);
                files += 1;
            }
            Kind::Symlink => panic!("unexpected symlink in test tree"),
        }
    }
    (dirs, files)
}

fn setup_large(path: &std::path::Path) -> Fs {
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(path.join("pool.img"), 384 << 20).unwrap(),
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

#[test]
fn copy_tree_reproduces_large_nested_directory_tree_identically() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup_large(dir.path());

    let source = mkdir(&fs, 1, "source");
    // 75 top-level files cross the 64-entry readdir_names prefetch page boundary.
    for i in 0..75usize {
        let name = format!("top_{i:03}.txt");
        let payload = format!("top-payload-{i:03}");
        let attrs = put(&fs, source, &name, payload.as_bytes());
        if i == 65 {
            let prop = FileProperty {
                namespace: "urn:test".into(),
                name: "tag".into(),
                value: b"page-2-file".to_vec(),
            };
            fs.patch_file_properties(source, &name, condition(&attrs), &[(true, prop)])
                .unwrap();
        }
    }

    // Subdirectory with 70 files also crosses the 64-entry prefetch page boundary.
    let dir_many = mkdir(&fs, source, "dir_many");
    for i in 0..70usize {
        let name = format!("sub_{i:03}.bin");
        let payload = format!("sub-payload-{i:03}");
        put(&fs, dir_many, &name, payload.as_bytes());
    }

    // Multi-level nested subdirectories and an empty directory.
    let l1 = mkdir(&fs, source, "dir_nested");
    put(&fs, l1, "l1.txt", b"level-1");
    let l2 = mkdir(&fs, l1, "level2");
    put(&fs, l2, "l2.txt", b"level-2");
    let l3 = mkdir(&fs, l2, "level3");
    for i in 0..10usize {
        let name = format!("deep_{i:02}.dat");
        put(&fs, l3, &name, format!("deep-{i}").as_bytes());
    }
    let _empty = mkdir(&fs, source, "dir_empty");

    let dir_prop = FileProperty {
        namespace: "urn:test".into(),
        name: "dir_tag".into(),
        value: b"source-root".to_vec(),
    };
    let sa_before_prop = fs.getattr(source).unwrap();
    let sa = fs
        .patch_file_properties(1, "source", condition(&sa_before_prop), &[(true, dir_prop)])
        .unwrap();

    let target = mkdir(&fs, 1, "target");
    put(&fs, target, "stale", b"should-be-replaced");
    let ta = fs.getattr(target).unwrap();

    let copied = fs
        .copy_tree(
            edit(&sa, &ta, fs.live_epoch().unwrap()),
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_ne!(copied.inode, target);
    assert!(fs.lookup(copied.inode, "stale").is_err());

    let (dir_count, file_count) = assert_trees_identical(&fs, source, copied.inode);
    assert_eq!(dir_count, 6);
    assert_eq!(file_count, 75 + 70 + 1 + 1 + 10);
    assert!(file_count > 100);
}
