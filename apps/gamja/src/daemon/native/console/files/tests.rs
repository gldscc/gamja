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
fn share_paths_never_follow_symlinks_and_enforce_versioned_mode_safety() {
    let (_dir, _pool, mut port) = setup();
    let share = "dataset-7";

    // Symlink confinement & traversal rejection.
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

    // Conditional replace preserves ownership and strips special mode bits.
    let source = port
        .upload(share, "file", &mut std::io::Cursor::new(b"old"))
        .unwrap();
    assert!(
        port.upload(share, "file", &mut std::io::Cursor::new(b"dup"))
            .is_err()
    );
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

    // Cancelled copies never publish; atomic move & versioned delete enforce version checks.
    assert!(
        port.copy(
            share,
            "file",
            &next.version,
            share,
            "cancelled",
            &AtomicBool::new(true)
        )
        .is_err()
    );
    assert!(port.stat(share, "cancelled").is_err());
    let cancel = AtomicBool::new(false);
    port.move_item(share, "file", &next.version, share, "renamed", &cancel)
        .unwrap();
    assert!(port.stat(share, "file").is_err());
    assert!(port.delete(share, "renamed", &source.version).is_err());

    // Read-only share rejects mutations while allowing downloads.
    let current = port.stat(share, "renamed").unwrap();
    port.share.read_only = true;
    assert!(port.upload(share, "new", &mut std::io::empty()).is_err());
    assert!(port.delete(share, "renamed", &current.version).is_err());
    let mut bytes = Vec::new();
    port.download(share, "renamed", &current.version, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"new");
}
