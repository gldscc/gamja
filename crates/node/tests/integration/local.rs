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
fn coarse_commands_snapshots_and_native_scope_preserve_conditions_and_budget() {
    let (_directory, pool, owner, local) = fixture();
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
    assert_eq!(old, b"first");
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

    // Unopened read drop, wrong version, and invalid range release snapshot budget.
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

    // Rename, list, delete, and native tenant protocol scope capabilities.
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

    let scope_local = LocalObjects::new(Arc::new(Owner::new(
        pool.tenant_protocol_objects("scope").unwrap(),
    )));
    let object = scope_local
        .put_object(
            dataset,
            "k",
            &mut &b"data"[..],
            ObjectCondition::Missing,
            b"meta",
        )
        .unwrap();
    assert!(scope_local.cloning().is_some());
    assert!(scope_local.publication().is_some());
    assert!(scope_local.verified_frames(&object).is_some());
    assert!(scope_local.shard().is_some());
    let read = scope_local.open_read(dataset, "k").unwrap().unwrap();
    let mut out = Vec::new();
    read.body.copy(1, 2, &mut out).unwrap();
    assert_eq!(out, b"at");
}
