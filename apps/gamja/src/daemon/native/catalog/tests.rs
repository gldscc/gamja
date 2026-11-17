use super::*;
use contracts::containers::Create;
use nfs::FileSystem;
fn settings(path: &std::path::Path) -> super::super::Settings {
    let entries=[("DEVICES",serde_json::json!([path.to_str().unwrap()]).to_string()),("CONTROL_SOCKET",path.with_extension("sock").display().to_string()),("AUTH__BIND","127.0.0.1:0".into()),("AUTH__PUBLIC_ORIGIN","https://storage.example.test".into()),("S3",r#"{"bind":"127.0.0.1:0","buckets":{"seed":1},"work_directory":"/tmp/gamja-catalog-test-spool"}"#.into()),("NFS",r#"{"bind":"127.0.0.1:0","dataset":2,"create":true}"#.into())];
    super::super::Settings::check_env_with(
        entries
            .into_iter()
            .map(|(k, v)| (format!("GAMJA_CONFIG__{k}").into(), v.into())),
    )
    .unwrap()
}
fn create(kind: Kind, name: &str) -> Create {
    Create {
        kind,
        name: name.into(),
        read_only: false,
        uid: (kind == Kind::Share).then_some(1000),
        gid: None,
        mode: None,
    }
}
#[test]
fn tombstones_incarnations_and_independent_nfs_handles_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool");
    let s = settings(&path);
    let p = Arc::new(pool::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap());
    let legacy = p.filesystem(DatasetId(2), true).unwrap();
    let catalog = Catalog::open(p.clone(), &s, Some(legacy.clone())).unwrap();
    let a = catalog.create(create(Kind::Share, "team-one")).unwrap();
    let b = catalog.create(create(Kind::Share, "team-two")).unwrap();
    assert_ne!(a.dataset, b.dataset);
    let exports = super::super::nfs_exports::Exports::new(catalog.clone(), legacy.clone()).unwrap();
    let ar = exports.lookup(1, "team-one").unwrap();
    let br = exports.lookup(1, "team-two").unwrap();
    assert_ne!(ar, br);
    assert_ne!(exports.fsid(ar).unwrap(), exports.fsid(br).unwrap());
    let inode = exports
        .create(ar, "file", nfs::Kind::File, &Default::default(), None)
        .unwrap();
    assert_eq!(
        exports.rename(ar, "file", br, "file").unwrap_err().0,
        nfs::wire::XDEV
    );
    assert!(exports.lookup(br, "file").is_err());
    assert!(catalog.delete(Kind::Share, &a.name, a.revision).is_err());
    exports.open(inode).unwrap();
    exports.remove(ar, "file").unwrap();
    assert!(catalog.delete(Kind::Share, &a.name, a.revision).is_err());
    exports.close(inode).unwrap();
    catalog.delete(Kind::Share, &a.name, a.revision).unwrap();
    assert_eq!(exports.getattr(ar).unwrap_err().0, nfs::wire::STALE);
    let newer = catalog.create(create(Kind::Share, "team-one")).unwrap();
    assert!(newer.slot > a.slot);
    assert_ne!(newer.dataset, a.dataset);
    let seed = catalog.containers(Kind::Bucket).unwrap().remove(0);
    catalog
        .delete(Kind::Bucket, &seed.name, seed.revision)
        .unwrap();
    drop(exports);
    drop(catalog);
    drop(legacy);
    drop(p);
    let p = Arc::new(pool::Pool::open(&[path], volume::Limits::default()).unwrap());
    let legacy = p.filesystem(DatasetId(2), false).unwrap();
    let catalog = Catalog::open(p, &s, Some(legacy.clone())).unwrap();
    assert!(catalog.bucket("seed").is_err());
    assert_eq!(catalog.share("team-one").unwrap().dataset, newer.dataset);
    let exports = super::super::nfs_exports::Exports::new(catalog, legacy).unwrap();
    assert_eq!(exports.getattr(ar).unwrap_err().0, nfs::wire::STALE);
    assert!(exports.getattr(br).is_ok());
}
#[test]
fn admission_nonempty_buckets_and_mountpoint_collisions_prevent_deletion_or_aliasing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool");
    let s = settings(&path);
    let p = Arc::new(pool::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap());
    let legacy = p.filesystem(DatasetId(2), true).unwrap();
    let catalog = Catalog::open(p.clone(), &s, Some(legacy.clone())).unwrap();
    let b = catalog.create(create(Kind::Bucket, "test-data")).unwrap();
    let lease = catalog.enter(DatasetId(b.dataset)).unwrap();
    assert!(catalog.delete(b.kind, &b.name, b.revision).is_err());
    drop(lease);
    let o = p.user_objects();
    let object = o
        .put_object(
            DatasetId(b.dataset),
            "key",
            &mut &b"body"[..],
            model::ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    assert!(catalog.delete(b.kind, &b.name, b.revision).is_err());
    o.delete_object(
        DatasetId(b.dataset),
        "key",
        model::ObjectCondition::Version(object.version),
    )
    .unwrap();
    assert!(catalog.delete(b.kind, &b.name, b.revision + 1).is_err());
    catalog.delete(b.kind, &b.name, b.revision).unwrap();
    legacy
        .create_node(
            1,
            "existing",
            filesystem::model::Kind::Directory,
            &Default::default(),
            None,
        )
        .unwrap();
    assert!(catalog.create(create(Kind::Share, "existing")).is_err());
    let shared = catalog.create(create(Kind::Share, "mounted")).unwrap();
    let exports = super::super::nfs_exports::Exports::new(catalog.clone(), legacy).unwrap();
    assert!(
        exports
            .create(1, &shared.name, nfs::Kind::File, &Default::default(), None)
            .is_err()
    );
    assert!(
        exports
            .readdir(1, 0, 128)
            .unwrap()
            .entries
            .iter()
            .any(|e| e.name == "mounted")
    );
}

#[test]
fn drain_preserves_unlinked_managed_inodes_until_successor_restores_open_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool");
    let s = settings(&path);
    let p = Arc::new(pool::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap());
    let legacy = p.filesystem(DatasetId(2), true).unwrap();
    let catalog = Catalog::open(p.clone(), &s, Some(legacy.clone())).unwrap();
    let share = catalog.create(create(Kind::Share, "managed")).unwrap();
    let fs = catalog.filesystem(&share).unwrap();
    fs.resume_reclamation();
    let exports = super::super::nfs_exports::Exports::new(catalog.clone(), legacy.clone()).unwrap();
    let root = exports.lookup(1, "managed").unwrap();
    let inode = exports
        .create(root, "opened", nfs::Kind::File, &Default::default(), None)
        .unwrap();
    exports.write(inode, 0, b"retained bytes").unwrap();
    exports.open(inode).unwrap();
    exports.remove(root, "opened").unwrap();
    catalog.suspend_reclamation();
    exports.close(inode).unwrap();
    assert!(exports.getattr(inode).is_ok());
    drop(fs);
    drop(exports);
    drop(catalog);
    drop(legacy);
    drop(p);
    let p = Arc::new(pool::Pool::open(&[path], volume::Limits::default()).unwrap());
    let legacy = p.filesystem(DatasetId(2), false).unwrap();
    let catalog = Catalog::open(p, &s, Some(legacy.clone())).unwrap();
    let exports = super::super::nfs_exports::Exports::new(catalog.clone(), legacy).unwrap();
    exports.open(inode).unwrap();
    catalog.filesystem(&share).unwrap().resume_reclamation();
    let mut bytes = [0; 14];
    assert_eq!(exports.read(inode, 0, &mut bytes).unwrap(), 14);
    assert_eq!(&bytes, b"retained bytes");
    exports.close(inode).unwrap();
    assert!(exports.getattr(inode).is_err());
}
