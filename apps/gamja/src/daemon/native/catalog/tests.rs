use super::*;
use contracts::containers::Create;
use nfs::FileSystem;

fn settings(path: &std::path::Path) -> super::super::Settings {
    let entries = [
        ("DEVICES", serde_json::json!([path.to_str().unwrap()]).to_string()),
        ("CONTROL_SOCKET", path.with_extension("sock").display().to_string()),
        ("AUTH__BIND", "127.0.0.1:0".into()),
        ("AUTH__PUBLIC_ORIGIN", "https://storage.example.test".into()),
        (
            "S3",
            r#"{"bind":"127.0.0.1:0","buckets":{"seed":1},"work_directory":"/tmp/gamja-catalog-test-spool"}"#
                .into(),
        ),
        ("NFS", r#"{"bind":"127.0.0.1:0","dataset":2,"create":true}"#.into()),
    ];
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

struct TestOwner {
    workers: super::super::ApprovalWorkers,
    owner: Arc<pool::approval::Owner>,
}

impl TestOwner {
    fn create(path: &std::path::Path, limits: volume::Limits) -> Self {
        drop(pool::Pool::create_image(path, 64 << 20, limits.clone()).unwrap());
        Self::open(path, limits)
    }

    fn open(path: &std::path::Path, limits: volume::Limits) -> Self {
        let owner = Arc::new(
            pool::approval::Owner::open_for_serving(
                std::slice::from_ref(&path.to_path_buf()),
                None,
                limits,
            )
            .unwrap(),
        );
        let workers = super::super::ApprovalWorkers::start(&[(&owner, 1)]).unwrap();
        Self { workers, owner }
    }
}

impl std::ops::Deref for TestOwner {
    type Target = Arc<pool::approval::Owner>;

    fn deref(&self) -> &Self::Target {
        &self.owner
    }
}

impl Drop for TestOwner {
    fn drop(&mut self) {
        let _ = self.workers.shutdown();
    }
}

fn test_range(
    dataset: DatasetId,
    epoch: u64,
    service: Arc<dyn ObjectService>,
) -> Arc<node::RangeObjects> {
    Arc::new(
        node::RangeObjects::scoped_owner(epoch, dataset, String::new(), None, service).unwrap(),
    )
}

#[test]
fn tombstones_incarnations_and_independent_nfs_handles_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool");
    let s = settings(&path);
    let p = TestOwner::create(&path, volume::Limits::default());
    let legacy = p.filesystem(DatasetId(2), true).unwrap();
    let catalog = Catalog::open(p.owner.clone(), &s, Some(legacy.clone())).unwrap();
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
    drop((exports, catalog, legacy, p));

    let p = TestOwner::open(&path, volume::Limits::default());
    let legacy = p.filesystem(DatasetId(2), false).unwrap();
    let catalog = Catalog::open(p.owner.clone(), &s, Some(legacy.clone())).unwrap();
    assert!(catalog.bucket("seed").is_err());
    assert_eq!(catalog.share("team-one").unwrap().dataset, newer.dataset);
    let exports = super::super::nfs_exports::Exports::new(catalog.clone(), legacy.clone()).unwrap();
    assert_eq!(exports.getattr(ar).unwrap_err().0, nfs::wire::STALE);
    assert!(exports.getattr(br).is_ok());

    // Corrupting the primary share record must fail closed on reopen.
    let primary = key(Kind::Share, "dataset-2");
    let mut record: Record = decode(&catalog.records.load(&primary).unwrap().unwrap()).unwrap();
    record.container.id = "unsupported-old-id".into();
    catalog
        .records
        .save(&primary, &encode(&record).unwrap())
        .unwrap();
    drop((exports, catalog, legacy, p));
    let p = TestOwner::open(&path, volume::Limits::default());
    let legacy = p.filesystem(DatasetId(2), false).unwrap();
    assert!(matches!(
        Catalog::open(p.owner.clone(), &s, Some(legacy)),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn admission_nonempty_buckets_and_mountpoint_collisions_prevent_deletion_or_aliasing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pool");
    let s = settings(&path);
    let p = TestOwner::create(&path, volume::Limits::default());
    let legacy = p.filesystem(DatasetId(2), true).unwrap();
    let catalog = Catalog::open(p.owner.clone(), &s, Some(legacy.clone())).unwrap();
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
fn uncertain_gateway_publication_fences_only_the_selected_dataset() {
    // Active index rejects unsupported identities and duplicate slots/datasets without partial mutation.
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
    let mut dup_slot = root.clone();
    dup_slot.name = "another-root".into();
    dup_slot.id = dup_slot.name.clone();
    dup_slot.dataset = 43;
    assert!(active.insert(dup_slot, None).is_err());
    assert_eq!(active.len(), 1);
    assert!(!active.datasets.contains_key(&43));

    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("gateway");
    let mut settings = settings(&image);
    settings
        .s3
        .as_mut()
        .unwrap()
        .buckets
        .insert("ordinary".into(), 3);
    let pool = TestOwner::create(&image, volume::Limits::default());
    let catalog = Catalog::open(pool.owner.clone(), &settings, None).unwrap();
    let old = test_range(DatasetId(1), 1, pool.user_objects());
    let next = test_range(DatasetId(1), 2, pool.user_objects());
    catalog.install_object_ranges(BTreeMap::from([(DatasetId(1), old.clone())]));
    let pinned = catalog.enter_route(DatasetId(1)).unwrap();
    assert!(matches!(
        catalog.publish_object_range(DatasetId(1), next.clone(), || Err(Error::Conflict(
            "CAS lost".into()
        ))),
        Err(Error::Conflict(_))
    ));
    assert!(Arc::ptr_eq(
        &catalog.object_range_snapshot(DatasetId(1)).unwrap(),
        &old
    ));
    catalog
        .publish_object_range(DatasetId(1), next.clone(), || Ok(true))
        .unwrap();
    assert!(Arc::ptr_eq(
        &catalog.object_range_snapshot(DatasetId(1)).unwrap(),
        &next
    ));
    let old_service: Arc<dyn ObjectService> = old.clone();
    assert!(Arc::ptr_eq(pinned.route.as_ref().unwrap(), &old_service));
    assert!(matches!(
        catalog.publish_object_range(DatasetId(1), old, || Err(Error::OutcomeUnknown(
            "ambiguous cut".into()
        ))),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        catalog.enter_route(DatasetId(1)),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        catalog.object_range_snapshot(DatasetId(1)),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(catalog.enter_route(DatasetId(3)).unwrap().route.is_none());
}
