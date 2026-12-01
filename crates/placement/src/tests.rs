use super::*;
use serde_json::json;

fn store(id: u8, node: &str, devs: &[&str], unavail: u64, shards: &[u64]) -> serde_json::Value {
    json!({
        "pool": format!("{id:032x}"), "node": node, "backing_devices": devs,
        "capacity_bytes": 1048576, "unavailable_bytes": unavail,
        "protocols": ["s3", "nfs", "block"], "block_shards": shards
    })
}

fn plan(inv: &serde_json::Value) -> Result<Plan> {
    plan_bytes(&serde_json::to_vec(inv).unwrap())
}

#[test]
fn store_growth_and_drain_preserve_union_and_sibling_stripe_reservations() -> Result<()> {
    let (s1, s2, s3) = (
        format!("{:032x}", 1),
        format!("{:032x}", 2),
        format!("{:032x}", 3),
    );
    let res = (0..96)
        .map(|i| UnitId {
            kind: StorageKind::ObjectRange,
            resource: format!("bucket-{i}"),
            shard: 0,
        })
        .find(|u| {
            let k = u.rank_key(None);
            [&s1, &s3]
                .into_iter()
                .all(|o| score(k, pool_id(o).unwrap(), 1) < score(k, pool_id(&s2).unwrap(), 1))
        })
        .unwrap();
    let mut inv = json!({
        "revision": 1,
        "pools": [store(1, "node-a", &["ssd-a1", "ssd-a0"], 0, &[7, 8]), store(2, "node-a", &["ssd-a2"], 0, &[7, 8]), store(3, "node-b", &["ssd-b"], 0, &[7, 8])],
        "units": [{"id": res, "bytes": 4096, "current": {"pool": s1, "epoch": 1}}],
        "growth": {"joining_nodes": ["node-b"], "joining_stores": [s2, s3], "max_move_bytes": 4096}
    });
    let ch = plan(&inv)?.changes;
    assert_eq!(
        (
            ch.len(),
            ch[0].target.pool.as_str(),
            ch[0].target.epoch,
            ch[0].store_scoped
        ),
        (1, s2.as_str(), 2, true)
    );
    inv["drain_nodes"] = json!(["node-a"]);
    assert!(matches!(plan(&inv), Err(Error::InvalidArgument(_))));
    inv["drain_nodes"] = json!([]);
    inv["growth"]["joining_stores"] = json!([format!("{:032x}", 9)]);
    assert!(matches!(plan(&inv), Err(Error::InvalidArgument(_))));

    // Drain preserves sibling stripe reservations and rejects device/node collisions.
    let vol = format!("{:032x}", 15);
    let mut inv = json!({
        "revision": 2,
        "pools": [
            store(1, "node-a", &["ssd-a1"], 0, &[7, 8]),
            store(2, "node-b", &["ssd-b"], 0, &[7, 8]),
            store(3, "node-a", &["ssd-a2"], 524288, &[7, 8]),
            store(4, "node-c", &["ssd-b"], 0, &[7, 8]),
            store(5, "node-d", &["ssd-d"], 0, &[8])
        ],
        "units": [
            {"id": {"protocol": "block", "resource": vol, "shard": 7}, "lane": 0, "bytes": 4096, "current": {"pool": s1, "epoch": 5}},
            {"id": {"protocol": "block", "resource": vol, "shard": 8}, "lane": 1, "bytes": 4096, "current": {"pool": s2, "epoch": 6}}
        ],
        "drain_stores": [s1]
    });
    let ch = plan(&inv)?.changes;
    assert_eq!(
        (
            ch.len(),
            ch[0].id.shard,
            ch[0].target.pool.as_str(),
            ch[0].target.epoch,
            ch[0].store_scoped
        ),
        (1, 7, s3.as_str(), 6, true)
    );
    for (pidx, field, val) in [
        (2, "backing_devices", json!([])),
        (2, "backing_devices", json!(["ssd-a1"])),
        (1, "backing_devices", json!(["ssd-b", "ssd-a2"])),
        (1, "node", json!("node-a")),
    ] {
        if pidx == 1 && field == "backing_devices" {
            inv["pools"][2]["backing_devices"] = json!(["ssd-a2"]);
        }
        if field == "node" {
            inv["pools"][1]["backing_devices"] = json!(["ssd-b", "ssd-b2"]);
        }
        inv["pools"][pidx][field] = val;
        assert!(matches!(plan(&inv), Err(Error::ResourceExhausted(_))));
    }

    // Same-node files drain requires distinct declared backing devices.
    let mut finv = json!({
        "revision": 3,
        "pools": [store(1, "node-a", &["ssd-a1"], 0, &[7, 8]), store(2, "node-a", &["ssd-a2"], 0, &[7, 8])],
        "units": [{"id": {"protocol": "nfs", "resource": "7", "shard": 0}, "bytes": 4096, "current": {"pool": s1, "epoch": 4}}],
        "drain_stores": [s1]
    });
    assert_eq!(plan(&finv)?.changes[0].target.pool, s2);
    finv["pools"][0]["backing_devices"] = json!(["ssd-a1", "ssd-a2"]);
    assert!(matches!(plan(&finv), Err(Error::ResourceExhausted(_))));
    finv["pools"][0]["backing_devices"] = json!(["ssd-a1", "ssd-a1"]);
    assert!(matches!(plan(&finv), Err(Error::InvalidArgument(_))));
    Ok(())
}

#[test]
fn joining_pool_only_takes_higher_ranked_shards_within_budget() -> Result<()> {
    let (a, b, c) = (
        format!("{:032x}", 1),
        format!("{:032x}", 2),
        format!("{:032x}", 3),
    );
    let mut expected = BTreeSet::new();
    let units: Vec<_> = (0..96)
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
            let rank = |p: &str| (score(key, pool_id(p).unwrap(), 1), pool_id(p).unwrap());
            let cur = if rank(&a) > rank(&b) { &a } else { &b };
            if rank(&c) > rank(cur) {
                expected.insert(id.clone());
            }
            json!({"id": id, "bytes": 4096, "current": {"pool": cur, "epoch": 4}, "lane": lane})
        })
        .collect();
    let pool = |id: &str, node: &str| json!({"pool": id, "node": node, "capacity_bytes": 1048576, "unavailable_bytes": 0, "protocols": ["s3", "nfs", "block"], "block_shards": [7]});
    let mut inv = json!({"revision": 4, "pools": [pool(&a, "a"), pool(&b, "b"), pool(&c, "c")], "units": units, "growth": {"joining_nodes": ["c"], "max_move_bytes": 1048576}});
    let pl = plan(&inv)?;
    assert!(expected.len() > 4 && expected.len() < 96);
    assert_eq!(
        pl.changes
            .iter()
            .map(|ch| ch.id.clone())
            .collect::<BTreeSet<_>>(),
        expected
    );
    assert!(
        pl.changes
            .iter()
            .all(|ch| ch.target.pool == c && ch.target.epoch == 5)
    );
    inv["growth"]["max_move_bytes"] = json!(8192);
    let lim = plan(&inv)?;
    assert_eq!(lim.changes.len(), 2);
    inv["pools"].as_array_mut().unwrap().reverse();
    inv["units"].as_array_mut().unwrap().reverse();
    assert_eq!(
        serde_json::to_value(lim).unwrap(),
        serde_json::to_value(plan(&inv)?).unwrap()
    );
    Ok(())
}
