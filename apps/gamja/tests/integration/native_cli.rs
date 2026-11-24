use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn command(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gamja"))
        .arg("native")
        .args(args)
        .output()
        .unwrap()
}

fn success(args: &[&str]) -> Output {
    let result = command(args);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn string(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn block_cli_executes_planned_placement_between_two_pools() -> model::Result<()> {
    use contracts::{
        block::{Access, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
        routing::{OwnerEpoch, ShardId},
    };
    use pool::block::NativeBlockShard;

    let directory = tempfile::tempdir()?;
    let source = directory.path().join("source.img");
    let target = directory.path().join("target.img");
    let source_config = directory.path().join("source.toml");
    let target_config = directory.path().join("target.toml");
    let capacity = 16 << 20;
    let limits = volume::Limits::default();
    let source_pool = pool::Pool::create_image(&source, capacity, limits.clone())?;
    let target_pool = pool::Pool::create_image(&target, capacity, limits.clone())?;
    let [source_id, target_id] = [source_pool.id(), target_pool.id()];
    let [from, to] = [source_id, target_id].map(|id| format!("{:032x}", u128::from_be_bytes(id)));
    drop((source_pool, target_pool));

    let member = directory.path().join("source-member.img");
    let mut source_devices = vec![source.clone()];
    volume::device::Group::open(&source_devices)?.join_image(&member, capacity)?;
    source_devices.push(member);

    let target_devices = [target.clone()];
    for (config, devices) in [
        (&source_config, source_devices.as_slice()),
        (&target_config, target_devices.as_slice()),
    ] {
        let paths: Vec<_> = devices.iter().map(|path| string(path)).collect();
        fs::write(config, format!("shard = 4\ndevices = {paths:?}\n"))?;
    }

    let shard = ShardId(4);
    let volume = VolumeId([21; 16]);
    let volume_key = format!("{:032x}", u128::from_be_bytes(volume.0));
    let owner_epoch = OwnerEpoch(1);
    let attachment = Attachment {
        generation: 1,
        writer: [1; 16],
    };
    let access = Access {
        volume,
        shard,
        owner_epoch,
        attachment,
    };
    let source_pool = pool::Pool::open(&source_devices, limits.clone())?;
    assert_eq!(source_pool.id(), source_id);
    let owner = NativeBlockShard::new(source_pool.raw_store(), shard);
    owner.create_volume(volume, owner_epoch, capacity)?;
    owner.attach(volume, owner_epoch, attachment)?;
    let data = [0x3a; SECTOR_BYTES];
    owner.write_and_flush(access, SECTOR_BYTES as u64, &data)?;
    owner.detach(volume, owner_epoch, attachment)?;
    drop((owner, source_pool));

    let inventory = directory.path().join("inventory.json");
    let approval = directory.path().join("approval.json");
    let id = serde_json::json!({"protocol":"block", "resource":&volume_key, "shard":4});
    let mut planned = serde_json::json!({
        "revision":1,
        "pools":[
            {"pool":from,"node":"storage","backing_devices":["ssd-source","ssd-member"],"capacity_bytes":2 * capacity,"unavailable_bytes":0,"protocols":["block"],"block_shards":[4]},
            {"pool":to,"node":"storage","backing_devices":["ssd-target"],"capacity_bytes":capacity,"unavailable_bytes":0,"protocols":["block"],"block_shards":[4]}
        ],
        "units":[{"id":id, "lane":0, "bytes":capacity, "current":{"pool":from,"epoch":1}}],
        "drain_stores":[from]
    });
    fs::write(&inventory, planned.to_string())?;
    let mut approved = serde_json::json!({
        "revision":1,
        "moves":[{
            "id":id,
            "source_config":"source.toml",
            "target_config":"target.toml"
        }]
    });
    fs::write(&approval, approved.to_string())?;
    let result = command(&["execute-placement", string(&inventory), string(&approval)]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("exact source and successor"));

    approved["moves"][0]["source"] = serde_json::json!({"pool":from,"epoch":1});
    approved["moves"][0]["destination"] = serde_json::json!({"pool":to,"epoch":2});
    fs::write(&approval, approved.to_string())?;
    let result = command(&["execute-placement", string(&inventory), string(&approval)]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("planned Store backing devices"));

    approved["backing_devices"] = serde_json::json!({
        (&from): ["ssd-source", "ssd-member"],
        (&to): ["ssd-target"]
    });
    fs::write(&approval, approved.to_string())?;
    let result = command(&["execute-placement", string(&inventory), string(&approval)]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("opened Store backing devices"));

    // File fixtures on one disk exercise the logical node-drain path.
    planned.as_object_mut().unwrap().remove("drain_stores");
    planned["drain_nodes"] = serde_json::json!(["storage"]);
    planned["pools"][1]["node"] = serde_json::json!("destination");
    approved.as_object_mut().unwrap().remove("backing_devices");
    fs::write(&inventory, planned.to_string())?;
    fs::write(&approval, approved.to_string())?;
    let outcome: serde_json::Value = serde_json::from_slice(
        &success(&["execute-placement", string(&inventory), string(&approval)]).stdout,
    )
    .unwrap();
    assert_eq!(outcome["block_successor_epoch"], 2);
    assert_eq!(outcome["destination_pool"], to);

    let move_args = [
        "block",
        "move-volume",
        string(&source_config),
        string(&target_config),
        &volume_key,
        "1",
    ];
    assert_eq!(success(&move_args).stdout, b"2\n");

    let retired = pool::Pool::open(&source_devices, limits.clone())?;
    assert_eq!(retired.id(), source_id);
    let retired_owner = NativeBlockShard::new(retired.raw_store(), shard);
    assert!(retired_owner.flush(access).is_err());
    assert!(retired_owner.write(access, 0, &data).is_err());
    let attachment = Attachment {
        generation: 2,
        writer: [2; 16],
    };
    assert!(matches!(
        retired_owner.attach(volume, owner_epoch, attachment),
        Err(model::Error::Conflict(message)) if message == "stale or retired block owner"
    ));
    drop((retired_owner, retired));

    let target_pool = pool::Pool::open(&[target], limits)?;
    let owner = NativeBlockShard::new(target_pool.raw_store(), shard);
    let owner_epoch = OwnerEpoch(2);
    owner.attach(volume, owner_epoch, attachment)?;
    let mut read = [0; SECTOR_BYTES];
    owner.read(
        Access {
            owner_epoch,
            attachment,
            ..access
        },
        SECTOR_BYTES as u64,
        &mut read,
    )?;
    assert_eq!(read, data);
    Ok(())
}
