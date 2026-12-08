use super::*;
use crate::test_support::DispatchWorkers;
use model::ObjectCondition;
use std::{fs, thread, time::Instant};

fn spec(id: &str, path: PathBuf, media_class: MediaClass, shards: Option<usize>) -> DiskSpec {
    DiskSpec {
        disk_id: id.into(),
        control_path: path,
        devices: vec![],
        media_class,
        shards_override: shards,
    }
}

fn put(shard: &MicroStoreShard, ds: DatasetId, key: &str, data: &[u8]) -> Result<()> {
    shard
        .user_objects()
        .put_object_bytes(ds, key, data, ObjectCondition::Missing, &[])?;
    Ok(())
}

fn check_obj(shard: &MicroStoreShard, ds: DatasetId, key: &str, expected: &[u8]) -> Result<()> {
    let objs = shard.user_objects();
    let info = objs.head_object(ds, key)?;
    let mut out = Vec::new();
    objs.get_range(&info, 0, info.size, &mut out)?;
    assert_eq!(out, expected);
    Ok(())
}

#[test]
fn hdd_enforces_single_shard_and_nvme_scales_single_and_multi_shard() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path();

    let hdd_router = MicroStoreRouter::open(
        MicroStoreConfig {
            nvme_shards_per_disk: 4,
            ssd_shards_per_disk: 2,
            ..Default::default()
        },
        vec![spec("hdd-0", p.join("hdd0.img"), MediaClass::Hdd, Some(4))],
    )?;
    assert_eq!(
        (
            hdd_router.shards().len(),
            hdd_router.shards()[0].media_class,
            p.join("hdd0.img").is_file()
        ),
        (1, MediaClass::Hdd, true)
    );
    drop(hdd_router);

    let single_path = p.join("nvme-single.img");
    let make_single = || DiskSpec {
        devices: vec![single_path.clone()],
        ..spec("nvme-1x", single_path.clone(), MediaClass::Nvme, Some(1))
    };
    let single = MicroStoreRouter::open(MicroStoreConfig::default(), vec![make_single()])?;
    assert_eq!(single.shards().len(), 1);
    let w = DispatchWorkers::start(single.shards()[0].runtime(), 1);
    put(
        &single.shards()[0],
        DatasetId(7),
        "parity-key",
        b"single-path-ok",
    )?;
    w.shutdown()?;
    drop(single);
    let reopened = MicroStoreRouter::open(MicroStoreConfig::default(), vec![make_single()])?;
    assert_eq!(reopened.shards().len(), 1);
    check_obj(
        &reopened.shards()[0],
        DatasetId(7),
        "parity-key",
        b"single-path-ok",
    )?;
    drop(reopened);

    let multi = MicroStoreRouter::open(
        MicroStoreConfig {
            approval_root: Some(p.join("approval")),
            nvme_shards_per_disk: 4,
            ..Default::default()
        },
        vec![spec(
            "nvme-3x",
            p.join("nvme-3x"),
            MediaClass::Nvme,
            Some(3),
        )],
    )?;
    let shards = multi.shards();
    assert_eq!(shards.len(), 3);
    assert_eq!(
        shards
            .iter()
            .map(|s| s.store.id())
            .collect::<BTreeSet<_>>()
            .len(),
        3
    );
    assert_eq!(
        multi.shard_for_key(b"object-alpha").shard_id,
        multi.shard_for_key(b"object-alpha").shard_id
    );
    assert_eq!(
        multi.shard_for_dataset(DatasetId(42)).shard_id,
        multi.shard_for_dataset(DatasetId(42)).shard_id
    );
    Ok(())
}

#[test]
fn four_parallel_disk_microstores_scale_writes_and_support_live_hot_disk_add() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path();
    let disks: Vec<_> = (0..4u8)
        .map(|i| {
            spec(
                &format!("nvme-{i}"),
                p.join(format!("nvme-{i}.img")),
                MediaClass::Nvme,
                Some(1),
            )
        })
        .collect();
    let router = Arc::new(MicroStoreRouter::open(MicroStoreConfig::default(), disks)?);
    assert_eq!(router.shards().len(), 4);

    let start = Instant::now();
    let shards = router.shards();
    let workers: Vec<_> = shards
        .iter()
        .map(|s| DispatchWorkers::start(s.runtime(), 1))
        .collect();
    thread::scope(|scope| -> Result<()> {
        let handles: Vec<_> = shards
            .iter()
            .enumerate()
            .map(|(w, shard)| {
                scope.spawn(move || -> Result<()> {
                    let payload = vec![0xA0u8.wrapping_add(w as u8); 4096];
                    for op in 0..12u32 {
                        put(
                            shard,
                            DatasetId(100 + w as u64),
                            &format!("w{w}/obj-{op:03}"),
                            &payload,
                        )?;
                    }
                    shard.runtime().checkpoint(64)?;
                    Ok(())
                })
            })
            .collect();
        for h in handles {
            h.join().expect("parallel microstore writer panicked")?;
        }
        Ok(())
    })?;
    for w in workers {
        w.shutdown()?;
    }
    assert!(
        start.elapsed().as_secs() < 30,
        "4-shard parallel writes took unexpectedly long"
    );

    let mut pre_counts = std::collections::BTreeMap::<u32, usize>::new();
    for i in 0..400u32 {
        *pre_counts
            .entry(router.shard_for_key(&i.to_be_bytes()).shard_id)
            .or_default() += 1;
    }
    assert_eq!(pre_counts.len(), 4);

    let reader = thread::spawn({
        let r = Arc::clone(&router);
        move || -> Result<()> {
            for i in 0..50u32 {
                assert!(
                    r.shard_for_key(format!("live-{i}").as_bytes())
                        .store
                        .generation()?
                        >= 1
                );
            }
            Ok(())
        }
    });
    let hot_ids = router.add_disk(spec(
        "nvme-hot-4",
        p.join("nvme-hot-4"),
        MediaClass::Nvme,
        Some(2),
    ))?;
    reader.join().expect("reader thread panicked")?;
    assert_eq!(hot_ids, vec![4, 5]);
    let live_shards = router.shards();
    assert_eq!(live_shards.len(), 6);
    check_obj(
        &live_shards[0],
        DatasetId(100),
        "w0/obj-000",
        &[0xA0u8; 4096],
    )?;
    let hot_shard = live_shards.iter().find(|s| s.shard_id == 4).unwrap();
    let hot_w = DispatchWorkers::start(hot_shard.runtime(), 1);
    put(
        hot_shard,
        DatasetId(200),
        "hot-disk-obj",
        b"live-capacity-added",
    )?;
    check_obj(
        hot_shard,
        DatasetId(200),
        "hot-disk-obj",
        b"live-capacity-added",
    )?;
    hot_w.shutdown()?;
    Ok(())
}

#[test]
fn self_contained_microstores_have_zero_sidecars_and_share_fabric_and_fence_isolation() -> Result<()>
{
    use replication::slab::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};

    let dir = tempfile::tempdir()?;
    let p = dir.path();
    let img0 = p.join("sc-0.img");
    let img1 = p.join("sc-1.img");

    let transport = Arc::new(BlockTransport::new());
    let tmp_targets = vec![
        placement::replication::ReplicaTarget {
            replica: ReplicaId([0x11; 16]),
            pool: format!("{:032x}", 1u128),
            node: "node-local".into(),
            zone: None,
            rack: None,
            backing_devices: vec![],
            capacity_bytes: 64 << 20,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Nvme,
            tier_role: placement::TierRole::Hot,
            labels: Default::default(),
            primary_affinity: 100,
            draining: false,
            unhealthy: false,
        },
        placement::replication::ReplicaTarget {
            replica: ReplicaId([0x22; 16]),
            pool: format!("{:032x}", 2u128),
            node: "node-remote".into(),
            zone: None,
            rack: None,
            backing_devices: vec![],
            capacity_bytes: 64 << 20,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Nvme,
            tier_role: placement::TierRole::Hot,
            labels: Default::default(),
            primary_affinity: 50,
            draining: false,
            unhealthy: false,
        },
    ];
    let mut cfg = SlabConfig::new(tmp_targets);
    cfg.fault_tolerance = 0;
    let shared_fabric = Arc::new(SlabFabric::new(
        cfg,
        Arc::clone(&transport) as Arc<dyn ShardTransport>,
    )?);

    let router = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![
            spec("disk-0", img0.clone(), MediaClass::Nvme, Some(1)),
            spec("disk-1", img1.clone(), MediaClass::Nvme, Some(1)),
        ],
        DEFAULT_SHARD_IMAGE_CAPACITY,
        Some(Arc::clone(&shared_fabric)),
    )?;
    assert_eq!(router.shards().len(), 2);
    for shard in router.shards().iter() {
        assert_eq!(
            shard.store.block_container().replica_id(),
            shard.replica_id.0
        );
        assert!(Arc::ptr_eq(
            shard.pool().blob().inner.fabric.as_ref().unwrap(),
            &shared_fabric
        ));
    }

    // Zero sidecar files anywhere under tempdir.
    for entry in fs::read_dir(p)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(
            name == "sc-0.img" || name == "sc-1.img",
            "unexpected sidecar {name}"
        );
    }

    let r0 = router.shards()[0].replica_id;
    let r1 = router.shards()[1].replica_id;
    assert_eq!(router.shard_by_replica(r0).unwrap().disk_id, "disk-0");

    // Per-disk fencing isolates disk-0 while disk-1 stays healthy & routable.
    let fenced = router.fence_disk("disk-0", "simulated EIO");
    assert_eq!(fenced, vec![r0]);
    assert!(router.shards()[0].is_fenced());
    assert!(router.shards()[0].check_healthy().is_err());
    assert!(!router.shards()[1].is_fenced());
    assert_eq!(router.healthy_shards().len(), 1);
    assert_eq!(
        router.shard_for_dataset_healthy(DatasetId(99))?.replica_id,
        r1
    );

    assert!(router.fence_replica(r1, "disk-1 fault"));
    assert!(router.shard_for_dataset_healthy(DatasetId(99)).is_err());
    drop(router);

    // Reopen self-contained images cleanly with approval_root == None.
    let reopened = MicroStoreRouter::open(
        MicroStoreConfig::default(),
        vec![
            spec("disk-0", img0, MediaClass::Nvme, Some(1)),
            spec("disk-1", img1, MediaClass::Nvme, Some(1)),
        ],
    )?;
    assert_eq!(reopened.shards().len(), 2);
    Ok(())
}
