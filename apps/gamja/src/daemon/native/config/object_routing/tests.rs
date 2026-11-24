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

fn layout(address: SocketAddr, token_file: &Path) -> Value {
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
fn embedded_routes_use_each_local_pool_and_reject_misplaced_objects() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let native = native(temp.path(), embedded_layout(temp.path()), Value::Null)?;
    let routing = native.object_routing.as_ref().unwrap();
    let primary =
        pool::Pool::create_image(&native.devices()[0], 128 << 20, volume::Limits::default())?;
    let local = primary.user_objects();
    let mut embedded = BTreeMap::new();
    for placement in &routing.pools {
        let pool =
            pool::Pool::create_image(&placement.devices[0], 128 << 20, volume::Limits::default())?;
        routing.validate_embedded_filesystems(&pool)?;
        embedded.insert(ShardId(placement.shard), pool.user_objects());
    }
    assert!(matches!(
        routing.build_routes_with_embedded(&native, &primary, &local, &BTreeMap::new()),
        Err(Error::InvalidArgument(_))
    ));
    let routes = routing.build_routes_with_embedded(&native, &primary, &local, &embedded)?;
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
    assert!(matches!(
        embedded[&ShardId(2)].head_object(dataset, "mango"),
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
        routing.build_routes_with_embedded(&native, &primary, &local, &embedded),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn embedded_placements_validate_routes_and_resolve_paths() {
    let temp = tempfile::tempdir().unwrap();
    let layout = embedded_layout(Path::new("stores"));
    let mut placement: Settings = serde_json::from_value(layout.clone()).unwrap();
    placement.resolve_paths(temp.path());
    assert_eq!(
        placement.pools[0].devices[0],
        temp.path().join("stores/embedded-1.img")
    );

    for bad in [
        ("/pools/1/shard", json!(1)),
        ("/pools/1/shard", json!(99)),
        ("/pools/1/devices", json!(["stores/embedded-1.img"])),
        ("/datasets/0/ranges/1/shard", json!(3)),
    ] {
        let mut candidate = layout.clone();
        *candidate.pointer_mut(bad.0).unwrap() = bad.1;
        assert!(
            native(temp.path(), candidate, Value::Null).is_err(),
            "{}",
            bad.0
        );
    }
    let mut remote = layout.clone();
    remote["datasets"][0]["ranges"][1]["address"] = json!("127.0.0.1:9400");
    remote["datasets"][0]["ranges"][1]["token_file"] = json!("peer.token");
    assert!(native(temp.path(), remote, Value::Null).is_err());
    let mut candidate = layout;
    candidate["owner"] = json!({
        "bind": "127.0.0.1:0", "dataset": 7, "start": "m", "end": "t",
        "token_file": "peer.token",
    });
    assert!(native(temp.path(), candidate, Value::Null).is_err());
}

#[test]
fn owner_bindings_are_durable_and_prevalidated_before_stamping_new_stores() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let limits = volume::Limits::default();
    let mut local_layout = embedded_layout(temp.path());
    local_layout["owner"] = json!({
        "bind": "127.0.0.1:0", "dataset": 7, "start": "", "end": "m",
        "token_file": "peer.token",
    });
    let config = native(temp.path(), local_layout.clone(), Value::Null)?;
    let routing = config.object_routing.as_ref().unwrap();
    let primary = pool::Pool::create_image(&config.devices()[0], 128 << 20, limits.clone())?;
    let embedded = routing
        .pools
        .iter()
        .map(|placement| {
            let store = pool::Pool::create_image(&placement.devices[0], 128 << 20, limits.clone())?;
            Ok((ShardId(placement.shard), Arc::new(store)))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let embedded_refs: BTreeMap<_, _> = embedded
        .iter()
        .map(|(&shard, pool)| (shard, pool.as_ref()))
        .collect();
    validate_bindings(Some(routing), &primary, &embedded_refs)?;
    let record = |store: &pool::Pool| store.protocol_records(BINDING_SCOPE)?.load(BINDING_KEY);
    let manifest = record(&primary)?.unwrap();
    let value: Value = serde_json::from_slice(&manifest).unwrap();
    // The listener and its advertised range name one scope with the known shard.
    assert_eq!(
        value,
        json!([1, [{"dataset":7,"start":"","end":"m","shard":0,"epoch":1}]])
    );

    assert!(matches!(
        validate_bindings(None, &primary, &BTreeMap::new()),
        Err(Error::Conflict(_))
    ));
    local_layout["epoch"] = json!(2);
    let changed = native(temp.path(), local_layout, Value::Null)?;
    assert!(matches!(
        validate_bindings(changed.object_routing.as_ref(), &primary, &embedded_refs),
        Err(Error::Conflict(_))
    ));
    let fresh = pool::Pool::create_image(temp.path().join("fresh.img"), 128 << 20, limits.clone())?;
    let moved = BTreeMap::from([
        (ShardId(1), embedded[&ShardId(2)].as_ref()),
        (ShardId(2), embedded[&ShardId(1)].as_ref()),
    ]);
    assert!(matches!(
        validate_bindings(Some(routing), &fresh, &moved),
        Err(Error::Conflict(_))
    ));
    assert!(record(&fresh)?.is_none());

    let token = temp.path().join("peer.token");
    let remote_address: SocketAddr = "127.0.0.1:9400".parse().unwrap();
    let mut remote_only = layout(remote_address, &token);
    remote_only["datasets"][0]["ranges"][0]["address"] = json!(remote_address);
    remote_only["datasets"][0]["ranges"][0]["token_file"] = json!(token);
    let remote_only = native(temp.path(), remote_only, Value::Null)?;
    assert!(matches!(
        validate_bindings(
            remote_only.object_routing.as_ref(),
            &primary,
            &BTreeMap::new()
        ),
        Err(Error::Conflict(_))
    ));
    validate_bindings(
        remote_only.object_routing.as_ref(),
        &fresh,
        &BTreeMap::new(),
    )?;
    assert!(record(&fresh)?.is_none());

    let generation = primary.raw_store().generation()?;
    drop((embedded_refs, moved));
    drop((primary, embedded));
    let primary = pool::Pool::open(config.devices(), limits.clone())?;
    let embedded = routing
        .pools
        .iter()
        .map(|placement| {
            let store = pool::Pool::open(&placement.devices, limits.clone())?;
            Ok((ShardId(placement.shard), Arc::new(store)))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let embedded_refs: BTreeMap<_, _> = embedded
        .iter()
        .map(|(&shard, pool)| (shard, pool.as_ref()))
        .collect();
    validate_bindings(Some(routing), &primary, &embedded_refs)?;
    assert_eq!(primary.raw_store().generation()?, generation);
    assert_eq!(record(&primary)?, Some(manifest));
    Ok(())
}

#[test]
fn source_freeze_certifies_approved_data_and_retries_without_another_commit() -> Result<()> {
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
    assert!(
        pool.protocol_records(BINDING_SCOPE)?
            .load(FREEZE_KEY)?
            .is_none()
    );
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

    let pool = pool::Pool::open(owner.devices(), limits)?;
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
    Ok(())
}

#[test]
fn source_freeze_recovers_active_or_frozen_at_the_seal_witness() -> Result<()> {
    use volume::device::{FaultAction, FaultInjection};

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
    let image = &owner.devices()[0];
    let pool = pool::Pool::create_image(image, 16 << 20, limits.clone())?;
    validate_bindings(Some(routing), &pool, &BTreeMap::new())?;
    let body = b"already durable before seal";
    let object = pool.user_objects().put_object_bytes(
        DatasetId(7),
        "mango",
        body,
        ObjectCondition::Missing,
        b"source metadata",
    )?;
    let base = pool.raw_store().generation()?;
    drop(pool);

    // Keep the Pool UUID and tree shape identical across fault arms.
    let seed = temp.path().join("seed.img");
    fs::copy(image, &seed)?;
    let restore = || {
        fs::copy(&seed, image)?;
        pool::Pool::open(owner.devices(), limits.clone())
    };
    let inject = |store: &volume::Store, event, action| -> Result<()> {
        let mut tx = store.begin_write()?;
        tx.inject_fault(Some(FaultInjection { event, action }))?;
        tx.abort()
    };
    let events = |store: &volume::Store| {
        let io = store.telemetry().commit.io;
        (io.write_calls + io.flush_calls) as usize
    };
    let (checkpoint_events, last_witness, receipt) = {
        let checkpoint = restore()?;
        let checkpoint_store = checkpoint.raw_store();
        // Use the fault-aware I/O path in both calibration runs and the fault arms.
        inject(&checkpoint_store, usize::MAX, FaultAction::FailBefore)?;
        let before = events(&checkpoint_store);
        assert_eq!(checkpoint.checkpoint()?, base + 1);
        let checkpoint_events = events(&checkpoint_store) - before;
        drop((checkpoint_store, checkpoint));

        let calibrated = restore()?;
        let store = calibrated.raw_store();
        inject(&store, usize::MAX, FaultAction::FailBefore)?;
        let before = store.telemetry().commit;
        let before_events = events(&store);
        let receipt = freeze_source(routing, &calibrated, 7)?;
        let after = store.telemetry().commit;
        assert_eq!(receipt.cut_generation, base + 1);
        assert_eq!(store.generation()?, base + 2);
        assert_eq!(after.device_commit.count - before.device_commit.count, 2);
        assert_eq!(after.witness_b.count - before.witness_b.count, 2);
        let last_witness = events(&store) - before_events;
        assert!(last_witness > checkpoint_events + 1);
        (checkpoint_events, last_witness, receipt)
    };

    // The first checkpoint is already durable at checkpoint_events + 1. That event
    // starts the seal CAS I/O, while the final event completes its second witness sync.
    for (event, action, sealed) in [
        (checkpoint_events + 1, FaultAction::FailBefore, false),
        (last_witness, FaultAction::FailAfter, true),
    ] {
        let pool = restore()?;
        let store = pool.raw_store();
        inject(&store, event, action)?;
        let result = freeze_source(routing, &pool, 7);
        assert!(result.is_err(), "{action:?} at event {event}");
        if sealed {
            assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
        }
        assert!(store.is_fenced());
        assert_eq!(store.generation()?, base + 1);
        drop((store, pool));

        let reopened = pool::Pool::open(owner.devices(), limits.clone())?;
        let generation = reopened.raw_store().generation()?;
        assert_eq!(generation, base + if sealed { 2 } else { 1 });
        assert_eq!(
            reopened.user_objects().head_object(DatasetId(7), "mango")?,
            object
        );
        let mut actual = Vec::new();
        reopened
            .user_objects()
            .get_range(&object, 0, object.size, &mut actual)?;
        assert_eq!(actual, body);
        if sealed {
            assert!(
                matches!(ensure_unfrozen(&reopened), Err(Error::Conflict(message)) if message == "object owner is durably frozen")
            );
            assert_eq!(freeze_source(routing, &reopened, 7)?, receipt);
            assert_eq!(reopened.raw_store().generation()?, generation);
        } else {
            ensure_unfrozen(&reopened)?;
            validate_bindings(Some(routing), &reopened, &BTreeMap::new())?;
            assert!(
                reopened
                    .protocol_records(BINDING_SCOPE)?
                    .load(FREEZE_KEY)?
                    .is_none()
            );
        }
    }
    Ok(())
}

#[test]
fn source_freeze_rejects_a_missing_binding_or_malformed_seal() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let pool = pool::Pool::create_image(
        temp.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )?;
    let records = pool.protocol_records(BINDING_SCOPE)?;
    records.save(FREEZE_KEY, b"malformed")?;
    assert!(
        matches!(ensure_unfrozen(&pool), Err(Error::Corruption(message)) if message == "object owner freeze has no durable binding")
    );
    assert!(matches!(
        reject_offline_object_mutation(&pool),
        Err(Error::Conflict(_))
    ));
    let binding = encode_bindings(vec![Binding {
        dataset: 7,
        start: "m",
        end: Some("t"),
        shard: None,
        epoch: 7,
    }])?;
    records.save(BINDING_KEY, &binding)?;
    assert!(
        matches!(ensure_unfrozen(&pool), Err(Error::Corruption(message)) if message == "invalid object owner freeze record")
    );
    assert!(matches!(
        validate_bindings(None, &pool, &BTreeMap::new()),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn prepared_copy_marker_checks_exact_source_and_keeps_both_owners_frozen() -> Result<()> {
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
    let source = pool::Pool::create_image(&owner.devices()[0], 64 << 20, limits.clone())?;
    validate_bindings(Some(routing), &source, &BTreeMap::new())?;
    let before = source.raw_store().generation()?;
    assert!(matches!(
        source_freeze_receipt(routing, &source, 7),
        Err(Error::Conflict(_))
    ));
    assert_eq!(source.raw_store().generation()?, before);
    let dataset = DatasetId(7);
    for key in ["mango", "orange"] {
        source.user_objects().put_object_bytes(
            dataset,
            key,
            key.as_bytes(),
            ObjectCondition::Missing,
            &[],
        )?;
    }
    let seal = freeze_source(routing, &source, 7)?;
    let source_generation = source.raw_store().generation()?;
    assert_eq!(source_freeze_receipt(routing, &source, 7)?, seal);
    assert_eq!(source.raw_store().generation()?, source_generation);
    drop(source);
    let source =
        pool::OfflinePool::open_for_object_owner_copy(owner.devices(), None, limits.clone())?;
    let image = source.prepare_object_owner_copy(&temp.path().join("destination"), |_| Ok(()))?;
    drop(source);
    let paths = std::slice::from_ref(&image);
    let destination =
        pool::OfflinePool::open_for_object_owner_transfer(paths, None, limits.clone())?;
    let mut wrong = seal;
    wrong.epoch += 1;
    assert!(matches!(
        mark_prepared_copy(&wrong, &destination),
        Err(Error::Conflict(_))
    ));
    assert!(
        destination
            .protocol_records(BINDING_SCOPE)?
            .load(PREPARED_COPY_KEY)?
            .is_none()
    );
    let objects = destination.user_objects();
    objects.put_object_bytes(dataset, "t", b"outside", ObjectCondition::Missing, &[])?;
    assert!(matches!(
        verify_owner_copy_payloads(routing, &destination),
        Err(Error::Corruption(_))
    ));
    objects.delete_object(dataset, "t", ObjectCondition::Any)?;
    verify_owner_copy_payloads(routing, &destination)?;

    let receipt = mark_prepared_copy(&seal, &destination)?;
    let destination_generation = destination.raw_store().generation()?;
    assert_eq!(receipt.source, seal);
    assert!(matches!(
        ensure_unfrozen(&destination),
        Err(Error::Conflict(_))
    ));
    drop((destination, objects));
    let destination =
        pool::OfflinePool::open_for_object_owner_transfer(paths, None, limits.clone())?;
    assert_eq!(mark_prepared_copy(&seal, &destination)?, receipt);
    assert_eq!(
        destination.raw_store().generation()?,
        destination_generation
    );

    let source = pool::Pool::open(owner.devices(), limits)?;
    assert!(matches!(ensure_unfrozen(&source), Err(Error::Conflict(_))));
    assert_eq!(source.raw_store().generation()?, source_generation);
    assert!(
        source
            .protocol_records(BINDING_SCOPE)?
            .load(PREPARED_COPY_KEY)?
            .is_none()
    );
    Ok(())
}

#[test]
fn routes_explicit_dataset_over_tcp_without_local_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let secret = "q".repeat(40);
    let token_file = temp.path().join("peer.token");
    fs::write(&token_file, format!("{secret}\n")).unwrap();
    let dataset = DatasetId(7);
    let remote = pool::Pool::create_image(
        temp.path().join("remote.img"),
        128 << 20,
        volume::Limits {
            cache_bytes: 0,
            ..Default::default()
        },
    )
    .unwrap();
    let peer = settings(
        temp.path(),
        Value::Null,
        json!({
            "epoch": 1,
            "owner": {
                "bind": "127.0.0.1:0",
                "token_file": token_file,
                "dataset": 7,
                "start": "m",
            },
        }),
        Value::Null,
    )
    .unwrap();
    let placement = peer.object_routing.as_ref().unwrap();
    let backing = remote.user_objects();
    validate_bindings(Some(placement), &remote, &BTreeMap::new()).unwrap();
    let manifest = remote
        .protocol_records(BINDING_SCOPE)
        .unwrap()
        .load(BINDING_KEY)
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&manifest).unwrap(),
        json!([1, [{"dataset":7,"start":"m","end":null,"shard":null,"epoch":1}]])
    );
    placement
        .build_routes_with_embedded(&peer, &remote, &backing, &BTreeMap::new())
        .unwrap();
    let server = placement
        .start_owner(&peer, backing, &remote)
        .unwrap()
        .unwrap();
    let native = native(
        temp.path(),
        layout(server.address(), &token_file),
        Value::Null,
    )
    .unwrap();
    let gateway =
        pool::Pool::create_image(&native.devices()[0], 128 << 20, volume::Limits::default())
            .unwrap();
    let local = gateway.user_objects();
    validate_bindings(native.object_routing.as_ref(), &gateway, &BTreeMap::new()).unwrap();
    let routed = native
        .object_routing
        .as_ref()
        .unwrap()
        .build_routes_with_embedded(&native, &gateway, &local, &BTreeMap::new())
        .unwrap();
    let objects = routed.get(&dataset).unwrap();
    objects
        .put_object_bytes(dataset, "apple", b"left", ObjectCondition::Missing, &[])
        .unwrap();
    let object = objects
        .put_object_bytes(dataset, "mango", b"right", ObjectCondition::Missing, &[])
        .unwrap();
    assert!(matches!(
        local.head_object(dataset, "mango"),
        Err(Error::NotFound)
    ));
    assert_eq!(
        remote.user_objects().head_object(dataset, "mango").unwrap(),
        object
    );
    let page = objects.list_objects(dataset, "", None, 2).unwrap();
    assert_eq!(
        page.objects
            .iter()
            .map(|object| object.key.as_str())
            .collect::<Vec<_>>(),
        ["apple", "mango"]
    );
    let mut bytes = Vec::new();
    objects
        .get_range(&object, 0, object.size, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"right");

    let mut updated_layout = layout(server.address(), &token_file);
    updated_layout["epoch"] = json!(2);
    for range in updated_layout["datasets"][0]["ranges"]
        .as_array_mut()
        .unwrap()
    {
        range["owner_epoch"] = json!(1);
    }
    let updated = self::native(temp.path(), updated_layout, Value::Null).unwrap();
    let updated_placement = updated.object_routing.as_ref().unwrap();
    validate_bindings(Some(updated_placement), &gateway, &BTreeMap::new()).unwrap();
    let updated_routes = updated_placement
        .build_routes_with_embedded(&updated, &gateway, &local, &BTreeMap::new())
        .unwrap();
    assert_eq!(
        updated_routes[&dataset]
            .head_object(dataset, "mango")
            .unwrap(),
        object
    );
    assert_eq!(
        updated_routes[&dataset]
            .head_object(dataset, "apple")
            .unwrap()
            .key,
        "apple"
    );

    let stale =
        ObjectClient::with_config(ClientConfig::new(server.address(), secret.clone()), 2).unwrap();
    assert!(matches!(stale.activation_digest(), Err(Error::Conflict(_))));
    assert!(matches!(
        stale.put_object_bytes(
            dataset,
            "moved",
            b"wrong epoch",
            ObjectCondition::Missing,
            &[]
        ),
        // The server rejects stale owner epochs before reading the upload body and
        // closes the socket, so the client may see either 409 Conflict or an early TCP close.
        Err(Error::Conflict(_) | Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        remote.user_objects().head_object(dataset, "moved"),
        Err(Error::NotFound)
    ));
    let bypass = ObjectClient::with_config(ClientConfig::new(server.address(), secret), 1).unwrap();
    assert!(matches!(
        bypass.head_object(dataset, "apple"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        bypass.put_object_bytes(dataset, "apple", b"wrong", ObjectCondition::Missing, &[]),
        Err(Error::NotFound | Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        remote.user_objects().head_object(dataset, "apple"),
        Err(Error::NotFound)
    ));
    server.shutdown().unwrap();
    assert!(objects.head_object(dataset, "mango").is_err());
    let local_object = objects
        .put_object_bytes(
            dataset,
            "berry",
            b"local route",
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let local_read = objects.open_read(dataset, "berry").unwrap().unwrap();
    assert_eq!(local_read.object, local_object);
    bytes.clear();
    local_read
        .body
        .copy(0, local_object.size, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"local route");
    assert!(matches!(
        local.head_object(dataset, "mango"),
        Err(Error::NotFound)
    ));
    local
        .put_object_bytes(dataset, "orange", b"unmoved", ObjectCondition::Missing, &[])
        .unwrap();
    assert!(matches!(
        native
            .object_routing
            .as_ref()
            .unwrap()
            .build_routes_with_embedded(&native, &gateway, &local, &BTreeMap::new()),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn rejects_plain_remote_peers_and_shared_nfs_datasets() {
    let temp = tempfile::tempdir().unwrap();
    let token_file = temp.path().join("peer.token");
    assert!(
        native(
            temp.path(),
            layout("192.0.2.1:9400".parse().unwrap(), &token_file),
            Value::Null
        )
        .is_err()
    );
    let local = layout("127.0.0.1:9400".parse().unwrap(), &token_file);
    assert!(
        native(
            temp.path(),
            local,
            json!({"bind": "127.0.0.1:0", "dataset": 7})
        )
        .is_err()
    );
}
