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
fn cluster_plan_keeps_live_routes_and_reserves_drain_destinations() {
    use serde_json::{Value, json};

    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("inventory.json");
    let west = "01000000000000000000000000000000";
    let east = "02000000000000000000000000000000";
    let south = "03000000000000000000000000000000";
    let mut inventory = json!({
        "revision": 7,
        "pools": [
            {"pool": west, "node": "west", "capacity_bytes": 200, "unavailable_bytes": 0,
             "protocols": ["s3", "nfs", "block"]},
            {"pool": east, "node": "east", "capacity_bytes": 200, "unavailable_bytes": 0,
             "protocols": ["s3", "block"]},
            {"pool": south, "node": "south", "capacity_bytes": 200, "unavailable_bytes": 0,
             "protocols": ["nfs"]}
        ],
        "units": [
            {"id": {"protocol": "s3", "resource": "photos", "shard": 4}, "bytes": 100,
             "current": {"pool": west, "epoch": 9}},
            {"id": {"protocol": "nfs", "resource": "team", "shard": 0}, "bytes": 80,
             "current": {"pool": west, "epoch": 4}},
            {"id": {"protocol": "block", "resource": "pvc-one", "shard": 1}, "bytes": 60}
        ]
    });
    let write = |value: &Value| fs::write(&input, serde_json::to_vec(value).unwrap()).unwrap();
    let plan = || {
        serde_json::from_slice::<Value>(&success(&["plan-placement", string(&input)]).stdout)
            .unwrap()
    };
    write(&inventory);
    let growth = plan();
    assert_eq!(growth["revision"], 7);
    assert_eq!(growth["changes"].as_array().unwrap().len(), 1);
    assert_eq!(
        growth["changes"][0]["target"],
        json!({"pool": east, "epoch": 1})
    );

    inventory["drain_nodes"] = json!(["west"]);
    write(&inventory);
    let drain = plan();
    let changes = drain["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 3);
    assert_eq!(changes[0]["source"], json!({"pool": west, "epoch": 9}));
    assert_eq!(changes[0]["target"], json!({"pool": east, "epoch": 10}));
    assert_eq!(changes[1]["target"], json!({"pool": south, "epoch": 5}));
    assert_eq!(changes[2]["target"], json!({"pool": east, "epoch": 1}));

    inventory["pools"].as_array_mut().unwrap().reverse();
    inventory["units"].as_array_mut().unwrap().reverse();
    write(&inventory);
    assert_eq!(plan(), drain);

    inventory["pools"][1]["capacity_bytes"] = json!(150);
    write(&inventory);
    let rejected = command(&["plan-placement", string(&input)]);
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("no eligible Pool"));
}

#[test]
fn block_cli_moves_a_flushed_shard_between_two_pools() -> model::Result<()> {
    block_cli_moves_shard(false)
}

#[test]
fn block_cli_moves_a_sector_journal_shard() -> model::Result<()> {
    block_cli_moves_shard(true)
}

fn block_cli_moves_shard(journaled: bool) -> model::Result<()> {
    use contracts::{
        block::{Access, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
        routing::{OwnerEpoch, ShardId},
    };
    use pool::block::{JournalChoice, NativeBlockShard};

    let directory = tempfile::tempdir()?;
    let source = directory.path().join("source.img");
    let target = directory.path().join("target.img");
    let source_config = directory.path().join("source.toml");
    let target_config = directory.path().join("target.toml");
    let source_journal = directory.path().join("source-journal");
    let target_journal = directory.path().join("target-journal");
    let capacity = 16 << 20;
    let limits = volume::Limits::default();
    let source_pool = pool::Pool::create_image(&source, capacity, limits.clone())?;
    let target_pool = pool::Pool::create_image(&target, capacity, limits.clone())?;
    let [source_id, target_id] = [source_pool.id(), target_pool.id()];
    let [from, to] = [source_id, target_id].map(|id| format!("{:032x}", u128::from_be_bytes(id)));
    drop((source_pool, target_pool));
    let mut source_devices = vec![source.clone()];
    if journaled {
        let member = directory.path().join("source-member.img");
        volume::device::Group::open(&source_devices)?.join_image(&member, capacity)?;
        source_devices.push(member);
    }
    let target_devices = [target.clone()];
    for (config, devices, journal) in [
        (&source_config, source_devices.as_slice(), &source_journal),
        (&target_config, target_devices.as_slice(), &target_journal),
    ] {
        let paths: Vec<_> = devices.iter().map(|path| string(path)).collect();
        let mut settings = format!("shard = 4\ndevices = {paths:?}\n");
        if journaled {
            settings.push_str(&format!("journal_directory = {:?}\n", string(journal)));
        }
        fs::write(config, settings)?;
    }
    let mode = |path| {
        if journaled {
            JournalChoice::Sector(path)
        } else {
            JournalChoice::Direct
        }
    };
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
    let owner = NativeBlockShard::open(source_pool.raw_store(), shard, mode(&source_journal))?;
    owner.create_volume(volume, owner_epoch, capacity)?;
    owner.attach(volume, owner_epoch, attachment)?;
    let data = [0x3a; SECTOR_BYTES];
    owner.write_and_flush(access, SECTOR_BYTES as u64, &data)?;
    owner.detach(volume, owner_epoch, attachment)?;
    drop((owner, source_pool));
    let args = [
        "block",
        if journaled {
            "move-volume"
        } else {
            "move-cow-volume"
        },
        string(&source_config),
        string(&target_config),
        &volume_key,
        "1",
    ];
    if journaled {
        let inventory = directory.path().join("inventory.json");
        let approval = directory.path().join("approval.json");
        let id = serde_json::json!({"protocol":"block", "resource":args[4], "shard":4});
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
        planned["pools"][1]["backing_devices"] = serde_json::json!(["ssd-replaced"]);
        fs::write(&inventory, planned.to_string())?;
        let result = command(&["execute-placement", string(&inventory), string(&approval)]);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("planned Store backing devices"));
        planned["pools"][1]["backing_devices"] = serde_json::json!(["ssd-target"]);
        fs::write(&inventory, planned.to_string())?;
        let result = command(&["execute-placement", string(&inventory), string(&approval)]);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("opened Store backing devices"));
        assert!(!target_journal.exists());

        // File fixtures on one disk can exercise the logical node-drain path.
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
    } else {
        assert_eq!(success(&args).stdout, b"2\n");
    }
    assert_eq!(success(&args).stdout, b"2\n");
    let retired = pool::Pool::open(&source_devices, limits.clone())?;
    assert_eq!(retired.id(), source_id);
    let retired_owner = NativeBlockShard::open(retired.raw_store(), shard, mode(&source_journal))?;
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
    let owner = NativeBlockShard::open(target_pool.raw_store(), shard, mode(&target_journal))?;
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

#[test]
fn placement_provisions_the_selected_block_owner() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("data.img");
    let pool = pool::Pool::create_image(&image, 16 << 20, volume::Limits::default())?;
    let id = format!("{:032x}", u128::from_be_bytes(pool.id()));
    drop(pool);
    let config = dir.path().join("block.toml");
    fs::write(
        &config,
        format!("shard=4\ndevices=[{:?}]\n", string(&image)),
    )?;
    let inventory = dir.path().join("inventory.json");
    let approval = dir.path().join("approval.json");
    let volume = "01010101010101010101010101010101";
    let unit = serde_json::json!({"protocol":"block","resource":volume,"shard":4});
    fs::write(&inventory, serde_json::json!({
        "revision":2,
        "pools":[{"pool":id,"node":"new","capacity_bytes":1048576,"unavailable_bytes":0,"protocols":["block"]}],
        "units":[{"id":unit,"bytes":1048576}]
    }).to_string())?;
    fs::write(
        &approval,
        serde_json::json!({
            "revision":2,
            "moves":[{"id":unit,"target_config":"block.toml"}]
        })
        .to_string(),
    )?;
    let apply = || success(&["execute-placement", string(&inventory), string(&approval)]);
    let provisioned: serde_json::Value = serde_json::from_slice(&apply().stdout).unwrap();
    assert_eq!(provisioned["destination_pool"], id);
    assert_eq!(provisioned["block_successor_epoch"], 1);
    success(&[
        "block",
        "attach",
        string(&config),
        volume,
        "1",
        "1",
        "12121212121212121212121212121212",
    ]);
    apply();
    Ok(())
}

#[test]
fn explicit_images_offline_objects_and_drained_expansion() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("pool.img");
    let second = directory.path().join("second.img");
    let config = directory.path().join("native.toml");
    let body = directory.path().join("body");
    fs::write(&body, b"native CLI payload").unwrap();
    success(&["create-image", string(&image), "268435456"]);
    {
        use std::io::Read;
        let mut header = [0; volume::PAGE_BYTES];
        fs::File::open(&image)
            .unwrap()
            .read_exact(&mut header)
            .unwrap();
        let header = volume::format::DeviceHeader::decode(&header).unwrap();
        assert!(header.packed_tree_pages && header.banked_witnesses);
    }
    assert!(
        !command(&["create-image", string(&image), "268435456"])
            .status
            .success()
    );
    let settings = "devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1\"\nallow_insecure_loopback=true\n";
    fs::write(&config, settings).unwrap();
    let info = success(&["info", string(&config)]);
    let info = std::str::from_utf8(&info.stdout).unwrap();
    let backing = info
        .lines()
        .find_map(|line| line.strip_prefix("kernel_backing_devices="))
        .unwrap();
    let devices: Option<Vec<String>> = serde_json::from_str(backing).unwrap();
    if let Some(devices) = devices {
        assert_eq!(devices.len(), 1);
        assert!(devices[0].starts_with("wwid-"));
    }
    success(&["put", string(&config), "1", "original", string(&body)]);
    assert_eq!(
        success(&["get", string(&config), "1", "original", "7", "3"]).stdout,
        b"CLI"
    );
    success(&["rename", string(&config), "1", "original", "renamed"]);
    assert!(
        !command(&["head", string(&config), "1", "original"])
            .status
            .success()
    );
    assert!(
        String::from_utf8(success(&["list", string(&config), "1", "ren"]).stdout)
            .unwrap()
            .contains("renamed")
    );
    success(&["join-image", string(&config), string(&second), "268435456"]);
    fs::write(
        &config,
        settings.replace("[\"pool.img\"]", "[\"second.img\",\"pool.img\"]"),
    )
    .unwrap();
    success(&["grow-image", string(&config), "1", "335544320"]);
    success(&["gc-physical", string(&config)]);
    success(&["gc", string(&config)]);
    assert_eq!(
        success(&["get", string(&config), "1", "renamed"]).stdout,
        b"native CLI payload"
    );
    success(&["delete", string(&config), "1", "renamed"]);
    assert!(
        !command(&["get", string(&config), "1", "renamed"])
            .status
            .success()
    );
    // Device initialization requires a separate exact destructive flag; no path is opened here.
    assert!(
        !command(&["format-device", "/must-not-be-opened"])
            .status
            .success()
    );
    assert!(
        !command(&["serve", string(&config), &"g".repeat(128)])
            .status
            .success()
    );
}

#[test]
fn store_growth_combined_with_node_drain_requires_s3_destination_proof() {
    use serde_json::json;

    let dir = tempfile::tempdir().unwrap();
    let inventory = dir.path().join("inventory.json");
    let approval = dir.path().join("approval.json");
    let from = format!("{:032x}", 1);
    let to = format!("{:032x}", 2);
    let id = json!({"protocol":"s3","resource":"7","shard":0});
    fs::write(
        &inventory,
        json!({
            "revision":5,
            "pools":[
                {"pool":from,"node":"retiring","backing_devices":["ssd-source"],"capacity_bytes":100,"unavailable_bytes":0,"protocols":["s3"]},
                {"pool":to,"node":"active","backing_devices":["ssd-target"],"capacity_bytes":100,"unavailable_bytes":0,"protocols":["s3"]}
            ],
            "units":[{"id":id,"bytes":50,"current":{"pool":from,"epoch":1}}],
            "drain_nodes":["retiring"],
            "growth":{"joining_stores":[to],"max_move_bytes":1}
        })
        .to_string(),
    )
    .unwrap();
    let planned: serde_json::Value =
        serde_json::from_slice(&success(&["plan-placement", string(&inventory)]).stdout).unwrap();
    assert_eq!(
        planned["changes"][0]["target"],
        json!({"pool":to,"epoch":2})
    );
    assert_eq!(planned["changes"][0]["store_scoped"], true);

    fs::write(
        &approval,
        json!({
            "revision":5,
            "moves":[{
                "id":id,
                "target_config":"target.toml",
                "source":{"pool":from,"epoch":1},
                "destination":{"pool":to,"epoch":2}
            }]
        })
        .to_string(),
    )
    .unwrap();
    let result = command(&["execute-placement", string(&inventory), string(&approval)]);
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("verified destination Store identity")
    );
}
