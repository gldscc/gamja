use super::*;
use model::ObjectCondition;
use std::{thread, time::Instant};

fn spec(id: &str, path: PathBuf, media_class: MediaClass, shards: Option<usize>) -> DiskSpec {
    DiskSpec {
        disk_id: id.into(),
        control_path: path,
        devices: vec![],
        media_class,
        shards_override: shards,
    }
}

fn put(pool: &Pool, ds: DatasetId, key: &str, data: &[u8]) -> Result<()> {
    pool.user_objects()
        .put_object_bytes(ds, key, data, ObjectCondition::Missing, &[])?;
    Ok(())
}

fn check_obj(pool: &Pool, ds: DatasetId, key: &str, expected: &[u8]) -> Result<()> {
    let objs = pool.user_objects();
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
    put(
        &single.shards()[0].pool,
        DatasetId(7),
        "parity-key",
        b"single-path-ok",
    )?;
    drop(single);
    let reopened = MicroStoreRouter::open(MicroStoreConfig::default(), vec![make_single()])?;
    assert_eq!(reopened.shards().len(), 1);
    check_obj(
        &reopened.shards()[0].pool,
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
    thread::scope(|scope| -> Result<()> {
        let handles: Vec<_> = shards
            .iter()
            .enumerate()
            .map(|(w, shard)| {
                scope.spawn(move || -> Result<()> {
                    let payload = vec![0xA0u8.wrapping_add(w as u8); 4096];
                    for op in 0..12u32 {
                        put(
                            &shard.pool,
                            DatasetId(100 + w as u64),
                            &format!("w{w}/obj-{op:03}"),
                            &payload,
                        )?;
                    }
                    shard.pool.checkpoint()?;
                    Ok(())
                })
            })
            .collect();
        for h in handles {
            h.join().expect("parallel microstore writer panicked")?;
        }
        Ok(())
    })?;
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
        &live_shards[0].pool,
        DatasetId(100),
        "w0/obj-000",
        &[0xA0u8; 4096],
    )?;
    let hot_shard = live_shards.iter().find(|s| s.shard_id == 4).unwrap();
    put(
        &hot_shard.pool,
        DatasetId(200),
        "hot-disk-obj",
        b"live-capacity-added",
    )?;
    check_obj(
        &hot_shard.pool,
        DatasetId(200),
        "hot-disk-obj",
        b"live-capacity-added",
    )
}
