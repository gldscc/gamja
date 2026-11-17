use super::*;
fn setup() -> (tempfile::TempDir, pool::Pool, Native) {
    let dir = tempfile::tempdir().unwrap();
    let pool =
        pool::Pool::create_image(dir.path().join("pool"), 64 << 20, volume::Limits::default())
            .unwrap();
    let files = pool.filesystem(model::DatasetId(7), true).unwrap();
    let port = Native {
        files,
        share: Share {
            id: "dataset-7".into(),
            name: "files".into(),
            host: "localhost".into(),
            port: 2049,
            read_only: false,
            export_path: "/".into(),
        },
        port: Arc::new(std::sync::atomic::AtomicU16::new(2049)),
    };
    (dir, pool, port)
}
#[test]
fn native_share_upload_copy_atomic_rename_and_versioned_delete_use_the_nfs_tree() {
    let (_dir, _pool, port) = setup();
    let share = "dataset-7";
    port.mkdir(share, "docs").unwrap();
    port.mkdir(share, "docs/empty").unwrap();
    let bytes = vec![42u8; 200_000];
    let source = port
        .upload(share, "docs/a", &mut std::io::Cursor::new(&bytes))
        .unwrap();
    assert!(
        port.upload(share, "docs/a", &mut std::io::Cursor::new(b"overwrite"))
            .is_err()
    );
    let cancel = AtomicBool::new(false);
    port.copy(share, "docs/a", &source.version, share, "docs/b", &cancel)
        .unwrap();
    let copied = port.stat(share, "docs/b").unwrap();
    let mut actual = Vec::new();
    port.download(share, "docs/b", &copied.version, &mut actual)
        .unwrap();
    assert_eq!(actual, bytes);
    let page = port.list(share, "docs", None, 2).unwrap();
    assert_eq!(
        page.entries
            .iter()
            .map(|n| n.name.as_str())
            .collect::<Vec<_>>(),
        vec!["a", "b"]
    );
    assert_eq!(page.next_cursor.as_deref(), Some("b"));
    let rest = port
        .list(share, "docs", page.next_cursor.as_deref(), 2)
        .unwrap();
    assert_eq!(rest.entries[0].name, "empty");
    assert!(rest.next_cursor.is_none());
    port.move_item(
        share,
        "docs/a",
        &source.version,
        share,
        "docs/renamed",
        &cancel,
    )
    .unwrap();
    assert!(port.stat(share, "docs/a").is_err());
    assert!(port.delete(share, "docs/renamed", &source.version).is_err());
    let current = port.stat(share, "docs/renamed").unwrap();
    port.delete(share, "docs/renamed", &current.version)
        .unwrap();
    let directory = port.stat(share, "docs").unwrap();
    assert!(port.delete(share, "docs", &directory.version).is_err());
    let empty = port.stat(share, "docs/empty").unwrap();
    port.delete(share, "docs/empty", &empty.version).unwrap();
}
#[test]
fn share_paths_never_follow_symlinks_and_cancelled_copies_never_publish() {
    let (_dir, _pool, mut port) = setup();
    let share = "dataset-7";
    port.files
        .create_node(
            port.files.root(),
            "link",
            Kind::Symlink,
            &SetAttributes {
                symlink_target: Some("/etc/passwd".into()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert!(port.stat(share, "../etc/passwd").is_err());
    assert!(port.stat(share, "link/child").is_err());
    let link = port.stat(share, "link").unwrap();
    assert!(
        port.download(share, "link", &link.version, &mut Vec::new())
            .is_err()
    );
    let source = port
        .upload(share, "source", &mut std::io::Cursor::new(vec![7; 200_000]))
        .unwrap();
    assert!(
        port.copy(
            share,
            "source",
            &source.version,
            share,
            "cancelled",
            &AtomicBool::new(true)
        )
        .is_err()
    );
    assert!(port.stat(share, "cancelled").is_err());
    port.share.read_only = true;
    assert!(port.upload(share, "new", &mut std::io::empty()).is_err());
    assert!(port.mkdir(share, "directory").is_err());
    assert!(port.delete(share, "source", &source.version).is_err());
    let mut bytes = Vec::new();
    port.download(share, "source", &source.version, &mut bytes)
        .unwrap();
    assert_eq!(bytes.len(), 200_000);
}

#[test]
fn replacement_is_conditional_and_preserves_ownership_without_special_mode_bits() {
    let (_dir, _pool, port) = setup();
    let share = "dataset-7";
    port.upload(share, "file", &mut std::io::Cursor::new(b"old"))
        .unwrap();
    let inode = port.files.lookup(port.files.root(), "file").unwrap();
    port.files
        .setattr(
            inode,
            &SetAttributes {
                uid: Some(1001),
                gid: Some(1002),
                mode: Some(0o4750),
                ..Default::default()
            },
        )
        .unwrap();
    let old = port.stat(share, "file").unwrap();
    let next = port
        .replace(
            share,
            "file",
            &old.version,
            &mut std::io::Cursor::new(b"new"),
            "text/plain",
        )
        .unwrap();
    assert_eq!((next.uid, next.gid, next.mode), (1001, 1002, 0o750));
    assert!(
        port.replace(
            share,
            "file",
            &old.version,
            &mut std::io::Cursor::new(b"stale"),
            "text/plain"
        )
        .is_err()
    );
    let mut bytes = Vec::new();
    port.download(share, "file", &next.version, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"new");
}
