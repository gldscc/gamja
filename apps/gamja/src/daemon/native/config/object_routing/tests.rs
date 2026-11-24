use super::*;
use model::ObjectCondition;
use serde_json::{Value, json};

fn settings(path: &Path, s3: Value, routes: Value, nfs: Value) -> Result<Native> {
    let storage = if routes.get("pools").is_some() {
        json!({"coordinated_io": true})
    } else {
        json!({})
    };
    let values = [
        ("DEVICES", json!([path.join("gateway.img")])),
        ("CONTROL_SOCKET", json!(path.join("control.sock"))),
        (
            "AUTH",
            json!({
                "bind": "127.0.0.1:0",
                "public_origin": "http://127.0.0.1:9400",
                "allow_insecure_loopback": true,
            }),
        ),
        ("S3", s3),
        ("STORAGE", storage),
        ("OBJECT_ROUTING", routes),
        ("NFS", nfs),
    ];
    Native::check_env_with(values.into_iter().map(|(key, value)| {
        (
            format!("GAMJA_CONFIG__{key}").into(),
            value.to_string().into(),
        )
    }))
}

fn native(path: &Path, routes: Value, nfs: Value) -> Result<Native> {
    settings(
        path,
        json!({
            "bind": "127.0.0.1:0",
            "buckets": {"shared": 7},
            "work_directory": path.join("spool"),
        }),
        routes,
        nfs,
    )
}

fn embedded_layout(path: &Path) -> Value {
    json!({
        "epoch": 1,
        "pools": [
            {"shard": 1, "devices": [path.join("embedded-1.img")], "memory_bytes": 8388608},
            {"shard": 2, "devices": [path.join("embedded-2.img")], "memory_bytes": 8388608},
        ],
        "datasets": [{
            "dataset": 7,
            "ranges": [
                {"start": "", "shard": 0},
                {"start": "m", "shard": 1},
                {"start": "t", "shard": 2},
            ],
        }],
    })
}

#[test]
fn embedded_routes_owner_bindings_and_remote_plain_peer_rejection() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let limits = volume::Limits::default();
    let config = native(temp.path(), embedded_layout(temp.path()), Value::Null)?;
    let routing = config.object_routing.as_ref().unwrap();
    let primary = pool::Pool::create_image(&config.devices()[0], 128 << 20, limits.clone())?;
    let local = primary.user_objects();
    let mut embedded_pools = BTreeMap::new();
    let mut embedded = BTreeMap::new();
    for placement in &routing.pools {
        let pool = pool::Pool::create_image(&placement.devices[0], 128 << 20, limits.clone())?;
        routing.validate_embedded_filesystems(&pool)?;
        embedded.insert(ShardId(placement.shard), pool.user_objects());
        embedded_pools.insert(ShardId(placement.shard), pool);
    }
    let embedded_refs: BTreeMap<_, _> = embedded_pools
        .iter()
        .map(|(&shard, pool)| (shard, pool))
        .collect();
    validate_bindings(Some(routing), &primary, &embedded_refs)?;
    assert!(matches!(
        validate_bindings(None, &primary, &BTreeMap::new()),
        Err(Error::Conflict(_))
    ));
    let mut changed_layout = embedded_layout(temp.path());
    changed_layout["epoch"] = json!(2);
    let changed = native(temp.path(), changed_layout, Value::Null)?;
    assert!(matches!(
        validate_bindings(changed.object_routing.as_ref(), &primary, &embedded_refs),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        routing.build_routes_with_embedded(&config, &primary, &local, &BTreeMap::new()),
        Err(Error::InvalidArgument(_))
    ));

    let routes = routing.build_routes_with_embedded(&config, &primary, &local, &embedded)?;
    let dataset = DatasetId(7);
    let route = &routes[&dataset];
    for (owner, key) in [
        (&local, "apple"),
        (&embedded[&ShardId(1)], "mango"),
        (&embedded[&ShardId(2)], "zebra"),
    ] {
        let expected =
            route.put_object_bytes(dataset, key, key.as_bytes(), ObjectCondition::Missing, &[])?;
        assert_eq!(owner.head_object(dataset, key)?, expected);
    }
    assert!(matches!(
        local.head_object(dataset, "mango"),
        Err(Error::NotFound)
    ));
    let listed = route.list_objects(dataset, "", None, 3)?;
    assert_eq!(
        listed
            .objects
            .iter()
            .map(|object| object.key.as_str())
            .collect::<Vec<_>>(),
        ["apple", "mango", "zebra"]
    );
    embedded[&ShardId(1)].put_object_bytes(
        dataset,
        "t",
        b"outside",
        ObjectCondition::Missing,
        &[],
    )?;
    assert!(matches!(
        routing.build_routes_with_embedded(&config, &primary, &local, &embedded),
        Err(Error::Conflict(_))
    ));

    // Reject plain non-loopback remote peers and shared NFS datasets.
    let token_file = temp.path().join("peer.token");
    let remote = |address: &str| {
        json!({
            "epoch": 1,
            "datasets": [{
                "dataset": 7,
                "ranges": [
                    {"start": "", "shard": 0},
                    {"start": "m", "shard": 1, "address": address, "token_file": token_file},
                ],
            }],
        })
    };
    assert!(native(temp.path(), remote("192.0.2.1:9400"), Value::Null).is_err());
    assert!(
        native(
            temp.path(),
            remote("127.0.0.1:9400"),
            json!({"bind": "127.0.0.1:0", "dataset": 7})
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn source_freeze_certifies_approved_data_retries_and_rejects_malformed_seals() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let limits = volume::Limits::default();
    let owner = settings(
        temp.path(),
        Value::Null,
        json!({"epoch": 7, "owner": {
            "bind": "127.0.0.1:0", "dataset": 7, "start": "m", "end": "t",
            "token_file": "peer.token",
        }}),
        Value::Null,
    )?;
    let routing = owner.object_routing.as_ref().unwrap();
    let pool = pool::Pool::create_image(&owner.devices()[0], 128 << 20, limits.clone())?;
    reject_offline_object_mutation(&pool)?;
    assert!(matches!(
        freeze_source(routing, &pool, 7),
        Err(Error::Conflict(_))
    ));
    validate_bindings(Some(routing), &pool, &BTreeMap::new())?;
    assert!(matches!(
        reject_offline_object_mutation(&pool),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        freeze_source(routing, &pool, 8),
        Err(Error::Conflict(_))
    ));

    let object = pool.user_objects().put_object_bytes(
        DatasetId(7),
        "mango",
        b"durable before freeze",
        ObjectCondition::Missing,
        &[],
    )?;
    let generation = pool.raw_store().generation()?;
    let receipt = freeze_source(routing, &pool, 7)?;
    assert_eq!(receipt.pool, pool.id());
    assert!(receipt.cut_generation > generation);
    let sealed_generation = pool.raw_store().generation()?;
    assert!(sealed_generation > receipt.cut_generation);
    drop(pool);

    let pool = pool::Pool::open(owner.devices(), limits.clone())?;
    assert_eq!(freeze_source(routing, &pool, 7)?, receipt);
    assert_eq!(pool.raw_store().generation()?, sealed_generation);
    let mut actual = Vec::new();
    pool.user_objects()
        .get_range(&object, 0, object.size, &mut actual)?;
    assert_eq!(actual, b"durable before freeze");
    assert!(
        matches!(ensure_unfrozen(&pool), Err(Error::Conflict(message)) if message == "object owner is durably frozen")
    );
    assert!(matches!(
        validate_bindings(None, &pool, &BTreeMap::new()),
        Err(Error::Conflict(_))
    ));

    // Malformed freeze records and freeze without binding must fail closed as Corruption.
    let corrupt_pool = pool::Pool::create_image(temp.path().join("corrupt.img"), 64 << 20, limits)?;
    let records = corrupt_pool.protocol_records(BINDING_SCOPE)?;
    records.save(FREEZE_KEY, b"malformed")?;
    assert!(matches!(
        ensure_unfrozen(&corrupt_pool),
        Err(Error::Corruption(_))
    ));
    let binding = encode_bindings(vec![Binding {
        dataset: 7,
        start: "m",
        end: Some("t"),
        shard: None,
        epoch: 7,
    }])?;
    records.save(BINDING_KEY, &binding)?;
    assert!(matches!(
        ensure_unfrozen(&corrupt_pool),
        Err(Error::Corruption(_))
    ));
    Ok(())
}
