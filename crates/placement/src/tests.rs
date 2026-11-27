use super::*;
use serde_json::json;

fn fixture_store(id: u8, node: &str, device: &str, unavailable_bytes: u64) -> serde_json::Value {
    json!({
        "pool":format!("{id:032x}"),
        "node":node,
        "backing_devices":[device],
        "capacity_bytes":1048576,
        "unavailable_bytes":unavailable_bytes,
        "protocols":["s3","nfs","block"],
        "block_shards":[7,8]
    })
}

#[test]
fn same_node_store_growth_uses_the_resolved_union() -> Result<()> {
    let source = format!("{:032x}", 1);
    let added = format!("{:032x}", 2);
    let completed = format!("{:032x}", 3);
    let resource = (0..96)
        .map(|i| UnitId {
            kind: StorageKind::ObjectRange,
            resource: format!("bucket-{i}"),
            shard: 0,
        })
        .find(|unit| {
            let key = unit.rank_key(None);
            [source.as_str(), completed.as_str()]
                .into_iter()
                .all(|owner| {
                    score(key, pool_id(owner).unwrap(), 1) < score(key, pool_id(&added).unwrap(), 1)
                })
        })
        .unwrap();
    let mut group = fixture_store(1, "node-a", "ssd-a1", 0);
    group["backing_devices"] = json!(["ssd-a1", "ssd-a0"]);
    let mut inventory = json!({
        "revision":1,
        "pools":[group, fixture_store(2,"node-a","ssd-a2",0), fixture_store(3,"node-b","ssd-b",0)],
        "units":[{"id":resource,"bytes":4096,"current":{"pool":source,"epoch":1}}],
        "growth":{"joining_nodes":["node-b"],"joining_stores":[added,completed],"max_move_bytes":4096}
    });
    let plan = |inventory: &serde_json::Value| plan_bytes(&serde_json::to_vec(inventory).unwrap());
    let changes = plan(&inventory)?.changes;
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].target.pool, added);
    assert_eq!(changes[0].target.epoch, 2);
    assert!(changes[0].store_scoped);

    inventory["drain_nodes"] = json!(["node-a"]);
    assert!(matches!(plan(&inventory), Err(Error::InvalidArgument(_))));
    inventory["drain_nodes"] = json!([]);
    inventory["growth"]["joining_stores"] = json!([format!("{:032x}", 9)]);
    assert!(matches!(plan(&inventory), Err(Error::InvalidArgument(_))));
    Ok(())
}

#[test]
fn draining_one_store_preserves_sibling_stripe_reservations() -> Result<()> {
    let source = format!("{:032x}", 1);
    let sibling = format!("{:032x}", 2);
    let destination = format!("{:032x}", 3);
    let volume = format!("{:032x}", 15);
    let mut incompatible = fixture_store(5, "node-d", "ssd-d", 0);
    incompatible["block_shards"] = json!([8]);
    let mut inventory = json!({
        "revision":2,
        "pools":[fixture_store(1,"node-a","ssd-a1",0),fixture_store(2,"node-b","ssd-b",0),
                 fixture_store(3,"node-a","ssd-a2",524288),fixture_store(4,"node-c","ssd-b",0),
                 incompatible],
        "units":[
            {"id":{"protocol":"block","resource":volume,"shard":7},"lane":0,
             "bytes":4096,"current":{"pool":source,"epoch":5}},
            {"id":{"protocol":"block","resource":volume,"shard":8},"lane":1,
             "bytes":4096,"current":{"pool":sibling,"epoch":6}}
        ],
        "drain_stores":[source]
    });
    let plan = |inventory: &serde_json::Value| plan_bytes(&serde_json::to_vec(inventory).unwrap());
    let changes = plan(&inventory)?.changes;
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].id.shard, 7);
    assert_eq!(changes[0].target.pool, destination);
    assert_eq!(changes[0].target.epoch, 6);
    assert!(changes[0].store_scoped);

    inventory["pools"][2]["backing_devices"] = json!([]);
    assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
    inventory["pools"][2]["backing_devices"] = json!(["ssd-a1"]);
    assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
    inventory["pools"][2]["backing_devices"] = json!(["ssd-a2"]);
    inventory["pools"][1]["backing_devices"] = json!(["ssd-b", "ssd-a2"]);
    assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));
    inventory["pools"][1]["backing_devices"] = json!(["ssd-b", "ssd-b2"]);

    // Even an inventory with both original owners on one node must retain
    // the sibling's reservation when it excludes the moving lane's source.
    inventory["pools"][1]["node"] = json!("node-a");
    assert!(matches!(plan(&inventory), Err(Error::ResourceExhausted(_))));

    // Same-node files drain requires two distinct declared backing devices.
    let mut files_inv = json!({
        "revision":3,
        "pools":[fixture_store(1,"node-a","ssd-a1",0),fixture_store(2,"node-a","ssd-a2",0)],
        "units":[{"id":{"protocol":"nfs","resource":"7","shard":0},
                  "bytes":4096,"current":{"pool":source,"epoch":4}}],
        "drain_stores":[source]
    });
    assert_eq!(
        plan(&files_inv)?.changes[0].target.pool,
        format!("{:032x}", 2)
    );
    files_inv["pools"][0]["backing_devices"] = json!(["ssd-a1", "ssd-a2"]);
    assert!(matches!(plan(&files_inv), Err(Error::ResourceExhausted(_))));
    files_inv["pools"][0]["backing_devices"] = json!(["ssd-a1", "ssd-a1"]);
    assert!(matches!(plan(&files_inv), Err(Error::InvalidArgument(_))));
    Ok(())
}

#[test]
fn joining_pool_only_takes_higher_ranked_shards_within_budget() -> Result<()> {
    let a = format!("{:032x}", 1);
    let b = format!("{:032x}", 2);
    let c = format!("{:032x}", 3);
    let mut expected = BTreeSet::new();
    let units = (0..96)
        .map(|i| {
            let (kind, resource, shard, lane) = match i % 3 {
                0 => (StorageKind::ObjectRange, format!("bucket-{i}"), 0, None),
                1 => (StorageKind::Filesystem, i.to_string(), 0, None),
                _ => (
                    StorageKind::BlockStripe,
                    format!("{:032x}", i + 1),
                    7,
                    Some(0),
                ),
            };
            let id = UnitId {
                kind,
                resource,
                shard,
            };
            let key = id.rank_key(lane);
            let ranked = |pool: &str| {
                (
                    score(key, pool_id(pool).unwrap(), 1),
                    pool_id(pool).unwrap(),
                )
            };
            let current = if ranked(&a) > ranked(&b) { &a } else { &b };
            if ranked(&c) > ranked(current) {
                expected.insert(id.clone());
            }
            json!({"id":id,"bytes":4096,"current":{"pool":current,"epoch":4},"lane":lane})
        })
        .collect::<Vec<_>>();
    let pool = |id: &str, node: &str| {
        json!({
            "pool":id,"node":node,"capacity_bytes":1048576,"unavailable_bytes":0,
            "protocols":["s3","nfs","block"],"block_shards":[7],
        })
    };
    let mut inventory = json!({
        "revision":4, "pools":[pool(&a,"a"),pool(&b,"b"),pool(&c,"c")], "units":units,
        "growth":{"joining_nodes":["c"],"max_move_bytes":1048576},
    });
    let plan = plan_bytes(&serde_json::to_vec(&inventory).unwrap())?;
    assert!(expected.len() > 4 && expected.len() < 96);
    assert_eq!(
        plan.changes
            .iter()
            .map(|change| change.id.clone())
            .collect::<BTreeSet<_>>(),
        expected
    );
    assert!(
        plan.changes
            .iter()
            .all(|change| change.target.pool == c && change.target.epoch == 5)
    );
    inventory["growth"]["max_move_bytes"] = json!(4096 * 2);
    let limited = plan_bytes(&serde_json::to_vec(&inventory).unwrap())?;
    assert_eq!(limited.changes.len(), 2);
    inventory["pools"].as_array_mut().unwrap().reverse();
    inventory["units"].as_array_mut().unwrap().reverse();
    assert_eq!(
        serde_json::to_value(limited).unwrap(),
        serde_json::to_value(plan_bytes(&serde_json::to_vec(&inventory).unwrap())?).unwrap(),
    );
    Ok(())
}
