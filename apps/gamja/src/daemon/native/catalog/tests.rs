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

#[test]
fn dataset_alias_indexes_survive_individual_delete_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("aliases");
    let mut settings = settings(&path);
    let buckets = &mut settings.s3.as_mut().unwrap().buckets;
    buckets.clear();
    buckets.insert("alias-one".into(), 2);
    buckets.insert("alias-two".into(), 2);
    buckets.insert("ordinary".into(), 3);
    {
        let pool =
            Arc::new(pool::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap());
        let legacy = pool.filesystem(DatasetId(2), true).unwrap();
        let catalog = Catalog::open(pool, &settings, Some(legacy)).unwrap();
        let aliases = catalog.containers(Kind::Bucket).unwrap();
        let first = aliases.iter().find(|c| c.name == "alias-one").unwrap();
        let ordinary = aliases.iter().find(|c| c.name == "ordinary").unwrap();
        let root = catalog.share("dataset-2").unwrap();
        assert!(
            catalog.enter_route(DatasetId(2)).unwrap().route.is_none(),
            "legacy stays on the caller's existing route"
        );
        assert!(
            catalog
                .delete(root.kind, &root.name, root.revision)
                .is_err(),
            "bucket aliases protect the share binding"
        );
        catalog
            .delete(first.kind, &first.name, first.revision)
            .unwrap();
        assert_eq!(catalog.bucket("alias-two").unwrap(), DatasetId(2));
        drop(catalog.enter(DatasetId(2)).unwrap());
        catalog
            .delete(ordinary.kind, &ordinary.name, ordinary.revision)
            .unwrap();
        assert!(matches!(catalog.enter(DatasetId(3)), Err(Error::NotFound)));
        let active = catalog.active.read().unwrap();
        assert_eq!(active.datasets[&2].buckets, 1);
        assert!(active.datasets[&2].share.is_some());
    }
    let pool =
        Arc::new(pool::Pool::open(std::slice::from_ref(&path), volume::Limits::default()).unwrap());
    let legacy = pool.filesystem(DatasetId(2), false).unwrap();
    let catalog = Catalog::open(pool, &settings, Some(legacy)).unwrap();
    assert!(catalog.bucket("alias-one").is_err());
    assert_eq!(catalog.bucket("alias-two").unwrap(), DatasetId(2));
    assert!(catalog.bucket("ordinary").is_err());
    let alias = catalog.containers(Kind::Bucket).unwrap().remove(0);
    catalog
        .delete(alias.kind, &alias.name, alias.revision)
        .unwrap();
    drop(catalog.enter(DatasetId(2)).unwrap());
    let root = catalog.share("dataset-2").unwrap();
    catalog
        .delete(root.kind, &root.name, root.revision)
        .unwrap();
    assert!(matches!(catalog.enter(DatasetId(2)), Err(Error::NotFound)));
}

#[test]
fn dynamic_route_reuses_cached_arc_and_admission_serializes_retire() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reuse");
    let settings = settings(&path);
    let pool =
        Arc::new(pool::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap());
    let legacy = pool.filesystem(DatasetId(2), true).unwrap();
    let catalog = Catalog::open(pool, &settings, Some(legacy)).unwrap();
    let share = catalog.create(create(Kind::Share, "route-cache")).unwrap();
    let AdmittedRoute { lease, route } = catalog.enter_route(DatasetId(share.dataset)).unwrap();
    let route = route.unwrap();
    for _ in 0..64 {
        let AdmittedRoute {
            lease: _lease,
            route: again,
        } = catalog.enter_route(DatasetId(share.dataset)).unwrap();
        assert!(Arc::ptr_eq(&route, &again.unwrap()));
    }
    let peer = catalog.clone();
    let target = share.clone();
    let attempt =
        std::thread::spawn(move || peer.delete(target.kind, &target.name, target.revision))
            .join()
            .unwrap();
    assert!(matches!(attempt, Err(Error::Conflict(_))));
    assert!(catalog.reserved(&share.name));
    drop(lease);
    catalog
        .delete(share.kind, &share.name, share.revision)
        .unwrap();
    assert!(matches!(
        catalog.enter_route(DatasetId(share.dataset)),
        Err(Error::NotFound)
    ));
    assert!(catalog.slot(share.slot).is_err());
    assert!(!catalog.reserved(&share.name));
    assert!(!catalog.files.lock().unwrap().contains_key(&share.dataset));
    let newer = catalog.create(create(Kind::Share, "route-cache")).unwrap();
    let AdmittedRoute {
        lease: _lease,
        route: newroute,
    } = catalog.enter_route(DatasetId(newer.dataset)).unwrap();
    assert_ne!(newer.dataset, share.dataset);
    assert_ne!(newer.slot, share.slot);
    assert!(!Arc::ptr_eq(&route, &newroute.unwrap()));
}

#[test]
fn unsupported_identity_and_duplicate_share_slots_fail_closed_without_partial_indexes() {
    let mut active = Active::default();
    let root = Container {
        kind: Kind::Share,
        name: "dataset-42".into(),
        id: "dataset-42".into(),
        dataset: 42,
        revision: 1,
        slot: 0,
        read_only: false,
    };
    let mut bad = root.clone();
    bad.id = "old-alias".into();
    assert!(active.insert(bad, None).is_err());
    assert_eq!(active.len(), 0);
    active.insert(root.clone(), None).unwrap();
    let mut duplicate = root.clone();
    duplicate.name = "another-root".into();
    duplicate.id = duplicate.name.clone();
    duplicate.dataset = 43;
    assert!(active.insert(duplicate, None).is_err());
    let mut duplicate_dataset = root.clone();
    duplicate_dataset.name = "another-share".into();
    duplicate_dataset.id = duplicate_dataset.name.clone();
    duplicate_dataset.slot = 1;
    assert!(active.insert(duplicate_dataset, None).is_err());
    assert_eq!(active.len(), 1);
    assert!(!active.datasets.contains_key(&43));
    assert!(Arc::ptr_eq(
        active.share(&root.name).unwrap(),
        active.slot(0).unwrap()
    ));
}

#[test]
fn indexed_active_limit_stops_creation_before_persistent_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("limits");
    let settings = settings(&path);
    let pool =
        Arc::new(pool::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap());
    let legacy = pool.filesystem(DatasetId(2), true).unwrap();
    let catalog = Catalog::open(pool.clone(), &settings, Some(legacy)).unwrap();
    let mut active = catalog.active.write().unwrap();
    for n in 1..MAX_ACTIVE {
        let c = Container {
            kind: Kind::Bucket,
            name: format!("synthetic-{n:03}"),
            id: format!("synthetic-{n:03}"),
            dataset: 500 + n as u64,
            revision: 1,
            slot: 0,
            read_only: false,
        };
        active.insert(c, None).unwrap();
    }
    assert_eq!(active.count(Kind::Bucket), MAX_ACTIVE);
    drop(active);
    let generation = pool.raw_store().generation().unwrap();
    assert!(matches!(
        catalog.create(create(Kind::Bucket, "over-limit")),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(pool.raw_store().generation().unwrap(), generation);
}

#[test]
fn reopen_rejects_inconsistent_active_primary_and_unsupported_share_identity() {
    for malformed in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("malformed");
        let settings = settings(&path);
        {
            let pool = Arc::new(
                pool::Pool::create_image(&path, 64 << 20, volume::Limits::default()).unwrap(),
            );
            let legacy = pool.filesystem(DatasetId(2), true).unwrap();
            let catalog = Catalog::open(pool.clone(), &settings, Some(legacy)).unwrap();
            let primary = key(Kind::Share, "dataset-2");
            let bytes = catalog.records.load(&primary).unwrap().unwrap();
            let mut record: Record = decode(&bytes).unwrap();
            if malformed == 2 {
                catalog
                    .records
                    .save(&format!("active/{primary}"), &vec![b'x'; 4097])
                    .unwrap();
            } else {
                if malformed == 1 {
                    record.container.name = "different-name".into();
                    record.container.id = record.container.name.clone();
                } else {
                    record.container.id = "unsupported-old-id".into();
                }
                catalog
                    .records
                    .save(&primary, &encode(&record).unwrap())
                    .unwrap();
            }
        }
        let pool = Arc::new(
            pool::Pool::open(std::slice::from_ref(&path), volume::Limits::default()).unwrap(),
        );
        let legacy = pool.filesystem(DatasetId(2), false).unwrap();
        assert!(matches!(
            Catalog::open(pool, &settings, Some(legacy)),
            Err(Error::Corruption(_))
        ));
    }
}
