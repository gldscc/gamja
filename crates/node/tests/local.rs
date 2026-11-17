use contracts::{
    ObjectService,
    shard::{Command, ReadRequest, Reply, ShardService},
};
use model::{DatasetId, Error, ObjectCondition, ObjectVersion};
use node::{LocalObjects, Owner};
use std::sync::Arc;
fn fixture() -> (tempfile::TempDir, pool::Pool, Arc<Owner>, LocalObjects) {
    let directory = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        directory.path().join("pool"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let owner = Arc::new(Owner::new(pool.user_objects()));
    let local = LocalObjects::new(owner.clone());
    (directory, pool, owner, local)
}
#[test]
fn coarse_commands_keep_conditions_and_old_receipt_reads_after_namespace_changes() {
    let (_directory, _pool, owner, local) = fixture();
    let dataset = DatasetId(7);
    let first = local
        .put_object(
            dataset,
            "key",
            &mut &b"first"[..],
            ObjectCondition::Missing,
            b"attributes",
        )
        .unwrap();
    assert!(matches!(
        local.put_object(
            dataset,
            "key",
            &mut &b"bad"[..],
            ObjectCondition::Missing,
            &[]
        ),
        Err(Error::Conflict(_))
    ));
    let read = owner
        .read(ReadRequest {
            dataset,
            key: "key",
            expected_version: Some(first.version),
        })
        .unwrap();
    local
        .put_object(
            dataset,
            "key",
            &mut &b"second"[..],
            ObjectCondition::Version(first.version),
            &[],
        )
        .unwrap();
    let mut bytes = Vec::new();
    read.body.copy(0, 5, &mut bytes).unwrap();
    assert_eq!(bytes, b"first");
    let mut old = Vec::new();
    local.get_range(&first, 0, first.size, &mut old).unwrap();
    assert_eq!(
        old, b"first",
        "immutable get_range must not re-resolve namespace HEAD"
    );
    assert!(matches!(
        local.delete_object(dataset, "key", ObjectCondition::Version(first.version)),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        owner.execute(Command::List {
            dataset,
            prefix: "",
            after: None,
            limit: 129
        }),
        Err(Error::InvalidArgument(_))
    ));
    local.rename_object(dataset, "key", "renamed").unwrap();
    let Reply::Page(page) = owner
        .execute(Command::List {
            dataset,
            prefix: "",
            after: None,
            limit: 128,
        })
        .unwrap()
    else {
        panic!("page expected")
    };
    assert_eq!(page.objects.len(), 1);
    assert_eq!(page.objects[0].key, "renamed");
    local
        .delete_object(
            dataset,
            "renamed",
            ObjectCondition::Version(page.objects[0].version),
        )
        .unwrap();
    assert!(matches!(
        local.head_object(dataset, "renamed"),
        Err(Error::NotFound)
    ));
}
#[test]
fn unopened_read_drop_wrong_version_and_invalid_range_release_snapshot_budget() {
    let (_directory, pool, owner, local) = fixture();
    let dataset = DatasetId(7);
    local
        .put_object(
            dataset,
            "key",
            &mut &b"snapshot"[..],
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let store = pool.raw_store();
    let before = store.budget_stats();
    let requested = before.used_bytes - before.cache_bytes;
    let read = owner
        .read(ReadRequest {
            dataset,
            key: "key",
            expected_version: None,
        })
        .unwrap();
    assert_eq!(store.activity().read_views, 1);
    drop(read);
    assert_eq!(store.activity().read_views, 0);
    assert!(matches!(
        owner.read(ReadRequest {
            dataset,
            key: "key",
            expected_version: Some(ObjectVersion([0; 32]))
        }),
        Err(Error::Conflict(_))
    ));
    assert_eq!(store.activity().read_views, 0);
    let read = owner
        .read(ReadRequest {
            dataset,
            key: "key",
            expected_version: None,
        })
        .unwrap();
    assert!(read.body.copy(u64::MAX, 1, &mut Vec::new()).is_err());
    assert_eq!(store.activity().read_views, 0);
    let after = store.budget_stats();
    assert_eq!(after.used_bytes - after.cache_bytes, requested);
}
#[test]
fn native_scope_open_uses_selected_version_and_preserves_capabilities() {
    let directory = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        directory.path().join("pool"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let service = pool.tenant_protocol_objects("scope").unwrap();
    let owner = Arc::new(Owner::new(service));
    let local = LocalObjects::new(owner);
    let object = local
        .put_object(
            DatasetId(7),
            "key",
            &mut &b"data"[..],
            ObjectCondition::Missing,
            b"meta",
        )
        .unwrap();
    assert!(local.cloning().is_some());
    assert!(local.publication().is_some());
    assert!(local.verified_frames(&object).is_some());
    assert!(local.shard().is_some());
    let read = local.open_read(DatasetId(7), "key").unwrap().unwrap();
    assert_eq!(read.object.key, "key");
    assert_eq!(read.object.application_metadata, b"meta");
    let mut bytes = Vec::new();
    read.body.copy(1, 2, &mut bytes).unwrap();
    assert_eq!(bytes, b"at");
}
